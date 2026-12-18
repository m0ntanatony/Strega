"""Agent transcripts for the web UI, read incrementally from the engine's files.

A transcript is the engine's own projection (``TuiLiveView``) of a run's
``agents.json`` and ``agents.db``. Building it from scratch reads every message
the scan ever stored: seconds of CPU and tens of MB of reads on a long scan, and
the UI polls it while the scan runs.

Each run therefore keeps one live view. When the run's files change, only the
rows added to ``agents.db`` since the last read are fed into the view, the way
the view itself replays history. A poller that passes back the ``cursor`` of
its last answer gets only the events that are new or changed since then.

The engine sometimes rewrites an agent's session (context compaction clears it
and stores a summary). That shows up as a session whose first row or row count
moved, and the run is then rebuilt in full. So is any error from the view's
internals, which this module uses but does not own: if upstream changes them,
transcripts fall back to the full rebuild (``build_run_state``), slower but
correct.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
import sqlite3
import threading
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_record_path, runtime_state_dir
from strix.core.sessions import message_source
from strix.interface.tui.approval_history import _history_path, read_approval_history
from strix.interface.tui.history import _sqlite_timestamp_to_iso
from strix.interface.tui.live_view import TuiLiveView
from strix.interface.viewer.transcript import build_run_state


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


logger = logging.getLogger(__name__)

# Cursors from before a server restart mean nothing to this process.
_BOOT = secrets.token_hex(4)
_MIN_REBUILD_SECONDS = 1.0
_MAX_RUNS = 8
# What one tool result may weigh in the transcript the browser loads. A deep
# scan's results run to tens of MB (page bodies, command output, screenshots),
# and the activity feed shows a result only when its row is opened. Past this
# a result travels as a preview -- the start and the end of each long string,
# which is where an exit code or an error sits -- and the row fetches the
# whole thing when it is opened (``event_result``).
RESULT_LIMIT = 1_500
# How much of a thought comes with the transcript: enough for its folded line
# and a first look; models write thousands of words before a single step.
THOUGHT_LIMIT = 1_200
_KEEP_HEAD = 400
_KEEP_TAIL = 300
_KEEP_ITEMS = 200

Signature = tuple[tuple[str, int, int], ...]
# session -> (first row id, last row id, row count)
Marks = dict[str, tuple[int, int, int]]


def _signature(run_dir: Path) -> Signature:
    """Size and mtime of every file a transcript is built from."""
    state = runtime_state_dir(run_dir)
    paths = (
        run_record_path(run_dir),
        state / "agents.json",
        state / "agents.db",
        state / "agents.db-wal",
        _history_path(run_dir),
    )
    parts = []
    for path in paths:
        try:
            st = path.stat()
        except OSError:
            parts.append((path.name, -1, -1))
        else:
            parts.append((path.name, st.st_mtime_ns, st.st_size))
    return tuple(parts)


def _fingerprint(event: Any) -> str:
    raw = json.dumps(event, sort_keys=True, default=str).encode("utf-8")
    return hashlib.blake2b(raw, digest_size=12).hexdigest()


class _Rewritten(Exception):  # noqa: N818 - a signal, not an error
    """A session was rewritten (compaction): rebuild the run in full."""


# -- reading the engine's files ----------------------------------------------------


def _read_agents(run_dir: Path) -> dict[str, dict[str, Any]]:
    """``agents.json`` as {agent_id: {name, parent_id, status, error}}."""
    try:
        data = json.loads((runtime_state_dir(run_dir) / "agents.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    statuses = data.get("statuses") if isinstance(data, dict) else None
    if not isinstance(statuses, dict):
        return {}

    def lookup(key: str) -> dict[str, Any]:
        value = data.get(key)
        return value if isinstance(value, dict) else {}

    names, parents, errors = lookup("names"), lookup("parent_of"), lookup("errors")
    return {
        agent_id: {
            "name": names.get(agent_id, agent_id),
            "parent_id": parents.get(agent_id),
            "status": str(status),
            "error": errors.get(agent_id),
        }
        for agent_id, status in statuses.items()
        if isinstance(agent_id, str)
    }


def _connect(run_dir: Path) -> sqlite3.Connection | None:
    db = runtime_state_dir(run_dir) / "agents.db"
    if not db.exists():
        return None
    # Read-only, as the engine's own reader does: the scan writes this WAL
    # database from another process, and a reader must never lock it.
    return sqlite3.connect(f"file:{db}?mode=ro", uri=True, check_same_thread=False)


def _session_marks(conn: sqlite3.Connection) -> Marks:
    rows = conn.execute(
        "select session_id, min(id), max(id), count(*) from agent_messages group by session_id"
    ).fetchall()
    return {str(s): (int(lo), int(hi), int(n)) for s, lo, hi, n in rows}


# -- one run ----------------------------------------------------------------------


@dataclass
class _Run:
    lock: threading.Lock = field(default_factory=threading.Lock)
    signature: Signature | None = None
    built_at: float = 0.0
    epoch: int = 0
    generation: int = 0
    # Incremental mode: the engine's live view and how far into agents.db it is.
    view: TuiLiveView | None = None
    marks: Marks = field(default_factory=dict)
    tasked: set[str] = field(default_factory=set)
    agents_seen: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Fallback mode: the last full build.
    state: dict[str, Any] = field(default_factory=dict)
    # event id -> (fingerprint or version, generation it last changed in)
    changed: dict[str, tuple[Any, int]] = field(default_factory=dict)
    approvals: list[Any] = field(default_factory=list)
    full_body: tuple[int, int, bytes] | None = None
    light_body: tuple[int, int, bytes] | None = None


class TranscriptCache:
    def __init__(self, build: Callable[[Path], dict[str, Any]] | None = None) -> None:
        # A custom builder (tests, fixtures) always uses the full-rebuild path.
        self._build = build
        self._lock = threading.Lock()
        self._runs: OrderedDict[str, _Run] = OrderedDict()
        self._warned = False

    def _run(self, key: str) -> _Run:
        with self._lock:
            run = self._runs.get(key)
            if run is None:
                run = self._runs[key] = _Run()
            self._runs.move_to_end(key)
            while len(self._runs) > _MAX_RUNS:
                self._runs.popitem(last=False)
            return run

    # -- refresh ----------------------------------------------------------------

    def _refresh(self, run_dir: Path, run: _Run) -> None:
        signature = _signature(run_dir)
        if run.signature == signature:
            return
        if run.signature is not None and time.monotonic() - run.built_at < _MIN_REBUILD_SECONDS:
            return
        if self._build is None:
            try:
                if run.view is None:
                    self._hydrate(run_dir, run)
                else:
                    try:
                        self._advance(run_dir, run)
                    except _Rewritten:
                        self._hydrate(run_dir, run)
                run.approvals = read_approval_history(run_dir)
            except Exception:
                if not self._warned:
                    self._warned = True
                    logger.exception("incremental transcript failed; rebuilding in full instead")
                run.view = None
                self._full(run_dir, run, build_run_state)
        else:
            self._full(run_dir, run, self._build)
        run.signature = signature
        run.built_at = time.monotonic()

    def _hydrate(self, run_dir: Path, run: _Run) -> None:
        """Build the view from scratch, in the order the engine's own hydration uses.

        ``TuiLiveView.hydrate_from_run_dir`` does the same steps, but it reads
        the database in a snapshot of its own; here the rows and the record of
        how far they go come from one snapshot, so none is lost or read twice.
        The tests compare this with ``build_run_state`` to catch any drift.
        """
        view = TuiLiveView()
        view._load_run_record(run_dir)  # the user's opening message (a private step of the view)
        run.view = view
        run.marks = {}
        run.tasked = set()
        run.agents_seen = {}
        self._sync_agents(run_dir, run)
        view.flush_user_instruction()
        self._ingest(run_dir, run)
        run.epoch += 1
        run.generation += 1
        run.changed = {str(e["id"]): (None, run.generation) for e in view.events}
        run.state = {}
        run.full_body = None
        run.light_body = None

    def _advance(self, run_dir: Path, run: _Run) -> None:
        """Feed the view only what was added since the last read."""
        view = run.view
        assert view is not None
        before = {str(e["id"]): e.get("version") for e in view.events}
        agents_changed = self._sync_agents(run_dir, run)
        self._ingest(run_dir, run)
        changed = [
            str(e["id"])
            for e in view.events
            if str(e["id"]) not in before or before[str(e["id"])] != e.get("version")
        ]
        if changed or agents_changed:
            run.generation += 1
            for event_id in changed:
                run.changed[event_id] = (None, run.generation)
            run.full_body = None
            run.light_body = None

    @staticmethod
    def _sync_agents(run_dir: Path, run: _Run) -> bool:
        """Apply ``agents.json`` to the view; True when anything changed."""
        view = run.view
        assert view is not None
        agents = _read_agents(run_dir)
        changed = False
        for agent_id, info in agents.items():
            if run.agents_seen.get(agent_id) == info:
                continue
            changed = True
            if agent_id not in view.agents:
                view.upsert_agent(
                    agent_id,
                    name=info["name"],
                    parent_id=info["parent_id"],
                    status=info["status"],
                    error_message=info["error"],
                )
            else:
                view.upsert_agent(agent_id, status=info["status"], error_message=info["error"])
        run.agents_seen = agents
        return changed

    def _ingest(self, run_dir: Path, run: _Run) -> None:
        """Replay the rows of known agents that the view has not seen yet."""
        view = run.view
        assert view is not None
        conn = _connect(run_dir)
        if conn is None:
            return
        try:
            # One read transaction: the row counts and the rows agree.
            conn.execute("BEGIN")
            marks = _session_marks(conn)
            for session, (first, last, count) in run.marks.items():
                now = marks.get(session)
                # Ids are AUTOINCREMENT: a rewritten session starts at a new id.
                if now is None or now[0] != first or now[1] < last or now[2] < count:
                    raise _Rewritten
            known = set(view.agents)
            rows = self._new_rows(conn, run, marks, known)
        finally:
            conn.close()
        for _, session, data, created in rows:
            try:
                item = json.loads(data)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(item, dict):
                continue
            # As the engine's replay does: an agent's first user turn is its task.
            first_user_turn = session not in run.tasked
            if item.get("role") == "user" and item.get("type") in {None, "message"}:
                run.tasked.add(session)
            view._ingest_session_history_item(  # the view's own replay step
                session,
                item,
                timestamp=_sqlite_timestamp_to_iso(created),
                first_user_turn=first_user_turn,
            )
        run.marks = {s: m for s, m in marks.items() if s in known}

    @staticmethod
    def _new_rows(
        conn: sqlite3.Connection, run: _Run, marks: Marks, known: set[str]
    ) -> list[tuple[int, str, Any, Any]]:
        """Rows of known agents past what was read, in the order the engine wrote them."""
        rows: list[tuple[int, str, Any, Any]] = []
        followed = {s for s in known if s in run.marks}
        if any(marks[s][1] > run.marks[s][1] for s in followed if s in marks):
            # Ids only grow, so every new row of a followed agent is past the
            # newest row read so far.
            since = max(run.marks[s][1] for s in followed)
            rows.extend(
                (int(r[0]), str(r[1]), r[2], r[3])
                for r in conn.execute(
                    "select id, session_id, message_data, created_at from agent_messages "
                    "where id > ? order by id",
                    (since,),
                )
                if str(r[1]) in followed
            )
        # Agents seen for the first time: all of their rows.
        source = message_source(conn)
        for session in known - followed:
            if session not in marks:
                continue
            rows.extend(
                (int(r[0]), session, r[2], r[3])
                for r in conn.execute(
                    # With the rows compaction took out: the whole conversation.
                    f"select id, session_id, message_data, created_at from {source} "  # noqa: S608 - fixed SQL
                    "where session_id = ? order by id",
                    (session,),
                )
            )
        rows.sort(key=lambda r: r[0])
        return rows

    def _full(self, run_dir: Path, run: _Run, build: Callable[[Path], dict[str, Any]]) -> None:
        """Fallback: the engine's full rebuild, with changes found by fingerprint."""
        state = build(run_dir)
        generation = run.generation + 1
        changed: dict[str, tuple[Any, int]] = {}
        any_change = False
        for event in state.get("events") or []:
            event_id = str(event.get("id")) if isinstance(event, dict) else ""
            fingerprint = _fingerprint(event)
            previous = run.changed.get(event_id)
            if previous is not None and previous[0] == fingerprint:
                changed[event_id] = previous
            else:
                changed[event_id] = (fingerprint, generation)
                any_change = True
        if any_change or len(changed) != len(run.changed) or not run.state:
            run.generation = generation
            run.full_body = None
            run.light_body = None
        if not run.state:
            run.epoch += 1
        run.state = state
        run.changed = changed
        run.approvals = list(state.get("approval_history") or [])

    # -- answers ----------------------------------------------------------------

    def _snapshot(self, run: _Run) -> tuple[list[Any], list[Any]]:
        if run.view is not None:
            return list(run.view.agents.values()), run.view.events
        return list(run.state.get("agents") or []), list(run.state.get("events") or [])

    def body(self, run_dir: Path, cursor: str | None = None, *, light: bool = False) -> bytes:
        """The transcript as JSON, or only what changed since ``cursor`` when still valid.

        ``light`` is what the browser gets: tool results over ``RESULT_LIMIT``
        cut down, and images replaced by a link (see :func:`lighten`).

        Serialized under the run's lock: the live view changes its events in place.
        """
        key = str(run_dir.resolve())
        run = self._run(key)
        with run.lock:
            self._refresh(run_dir, run)
            since = self._since(cursor, key, run)
            new_cursor = f"{_BOOT}.{_run_tag(key)}.{run.epoch}.{run.generation}"
            held = run.light_body if light else run.full_body
            if since is None and held and held[:2] == (run.epoch, run.generation):
                return held[2]
            agents, events = self._snapshot(run)
            if since is not None:
                marks = run.changed
                events = [e for e in events if marks.get(str(e.get("id")), (None, 0))[1] > since]
            if light:
                events = [lighten(e, run_dir.name) for e in events]
            body = json.dumps(
                {
                    "agents": agents,
                    "events": events,
                    "approval_history": run.approvals,
                    "cursor": new_cursor,
                    "delta": since is not None,
                },
                default=str,
            ).encode("utf-8")
            if since is None:
                if light:
                    run.light_body = (run.epoch, run.generation, body)
                else:
                    run.full_body = (run.epoch, run.generation, body)
            return body

    def event_result(self, run_dir: Path, event_id: str) -> Any:
        """One tool event's whole result, for the card the operator expanded."""
        key = str(run_dir.resolve())
        run = self._run(key)
        with run.lock:
            self._refresh(run_dir, run)
            for event in self._snapshot(run)[1]:
                if str(event.get("id")) == event_id:
                    if event.get("type") == "thinking":
                        return str((event.get("data") or {}).get("content") or "")
                    result = (event.get("data") or {}).get("result")
                    return json.loads(json.dumps(result, default=str))
        raise KeyError(event_id)

    def payload(self, run_dir: Path, cursor: str | None = None) -> dict[str, Any]:
        result: dict[str, Any] = json.loads(self.body(run_dir, cursor))
        return result

    def agents(self, run_dir: Path) -> list[dict[str, Any]]:
        key = str(run_dir.resolve())
        run = self._run(key)
        with run.lock:
            self._refresh(run_dir, run)
            return [dict(a) for a in self._snapshot(run)[0]]

    @staticmethod
    def _since(cursor: str | None, key: str, run: _Run) -> int | None:
        if not cursor:
            return None
        parts = cursor.split(".")
        if len(parts) != 4 or parts[0] != _BOOT or parts[1] != _run_tag(key):
            return None
        try:
            epoch, since = int(parts[2]), int(parts[3])
        except ValueError:
            return None
        if epoch != run.epoch or not 0 <= since <= run.generation:
            return None
        return since


def lighten(event: dict[str, Any], run_name: str) -> dict[str, Any]:
    """The event as the browser gets it: a big tool result cut down.

    Long strings keep their beginning and say how much was left out; long
    lists keep their first items; an image (a ``data:`` URL, often hundreds of
    KB) becomes a link the browser loads only when it shows it. ``data.cut``
    is the full result's size and ``data.full`` where to fetch it. The event
    itself is never changed: the live view still holds it.
    """
    data = event.get("data")
    if event.get("type") == "thinking" and isinstance(data, dict):
        return _lighten_thought(event, data, run_name)
    if event.get("type") != "tool" or not isinstance(data, dict) or data.get("result") is None:
        return event
    result = data["result"]
    size = len(json.dumps(result, default=str))
    if size <= RESULT_LIMIT:
        return event
    query = urllib.parse.urlencode({"run": run_name, "event": str(event.get("id") or "")})
    image = f"/api/transcript/image?{query}"
    return {
        **event,
        "data": {
            **data,
            "result": _cut(result, image, ""),
            "cut": size,
            "full": f"/api/transcript/event?{query}",
        },
    }


def _lighten_thought(event: dict[str, Any], data: dict[str, Any], run_name: str) -> dict[str, Any]:
    """A long thought's beginning; the rest is fetched when someone opens it."""
    text = str(data.get("content") or "")
    if len(text) <= THOUGHT_LIMIT:
        return event
    query = urllib.parse.urlencode({"run": run_name, "event": str(event.get("id") or "")})
    return {
        **event,
        "data": {
            **data,
            "content": text[:THOUGHT_LIMIT],
            "cut": len(text),
            "full": f"/api/transcript/event?{query}",
        },
    }


def _cut(value: Any, image: str, path: str) -> Any:
    if isinstance(value, str):
        if value.startswith("data:image/"):
            return f"{image}&path={urllib.parse.quote(path)}"
        if len(value) > _KEEP_HEAD + _KEEP_TAIL + 200:
            left = len(value) - _KEEP_HEAD - _KEEP_TAIL
            head, tail = value[:_KEEP_HEAD], value[-_KEEP_TAIL:]
            return f"{head}\n… [{left:,} characters not loaded] …\n{tail}"
        return value
    if isinstance(value, dict):
        return {k: _cut(v, image, f"{path}.{k}" if path else str(k)) for k, v in value.items()}
    if isinstance(value, list):
        kept = [
            _cut(v, image, f"{path}.{i}" if path else str(i))
            for i, v in enumerate(value[:_KEEP_ITEMS])
        ]
        if len(value) > _KEEP_ITEMS:
            kept.append(f"… [{len(value) - _KEEP_ITEMS:,} more items: open the full output]")
        return kept
    return value


def image_at(result: Any, path: str) -> tuple[str, bytes] | None:
    """The image a lightened result links to: its type and bytes."""
    node = result
    for part in [p for p in path.split(".") if p] if path else []:
        if isinstance(node, dict):
            node = node.get(part)
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    if not isinstance(node, str) or not node.startswith("data:image/") or ";base64," not in node:
        return None
    head, _, payload = node.partition(";base64,")
    kind = head.removeprefix("data:")
    if kind not in {"image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp"}:
        return None
    try:
        return kind, base64.b64decode(payload, validate=False)
    except ValueError:
        return None


def _run_tag(key: str) -> str:
    return hashlib.blake2b(key.encode("utf-8"), digest_size=4).hexdigest()


__all__ = ["TranscriptCache"]
