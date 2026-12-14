"""Home as a conversation: say what you want tested, not fill in a form.

A thread is one line of work. You type what you want; a planner turns that into
either a question (when it does not yet know enough) or a **launch card** --
the target, depth and brief laid out for you to approve. Nothing starts without
that click: a scan reaches a real host and costs real money, so the planner
proposes and the operator decides.

Once a thread has launched a scan, the thread *is* that scan. Further messages
go to its root agent through the control channel instead of back to the
planner, so the same box you used to describe the job is the one you use to
redirect it mid-run.

The engine is untouched. This layer only ever calls `JobManager.launch` and the
control channel's `/steer`, exactly as the goals loop does.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.interface.web import llm
from strix.interface.web.control import ControlUnavailableError, call_control


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from strix.interface.web.jobs import JobManager


logger = logging.getLogger(__name__)

MAX_MESSAGE_CHARS = 8_000
MAX_MESSAGES = 400
HISTORY_TURNS = 12
MAX_TITLE_CHARS = 60
RECENT_RUNS = 8

# The engine's own vocabulary, so a proposal maps straight onto a launch.
SCAN_MODES = ("quick", "standard", "deep")
DEFAULT_MODE = "deep"

Ask = "Callable[..., str]"


def _now() -> str:
    # Microseconds, not seconds: the sidebar orders by this, and two threads
    # touched in the same second -- or the same millisecond -- would otherwise
    # tie and sort arbitrarily. Each save writes a file, so a microsecond is
    # finer than two saves can ever be.
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _new_id(prefix: str) -> str:
    return f"{prefix}{uuid.uuid4().hex[:12]}"


def clean_message(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        msg = "Say what you'd like tested."
        raise ValueError(msg)
    if len(text) > MAX_MESSAGE_CHARS:
        msg = f"That message is longer than {MAX_MESSAGE_CHARS} characters."
        raise ValueError(msg)
    return text


def clean_mode(raw: Any) -> str:
    mode = str(raw or "").strip().lower()
    return mode if mode in SCAN_MODES else DEFAULT_MODE


def title_from(text: str) -> str:
    """A thread's name is the first thing you said, trimmed to fit a sidebar."""
    line = " ".join(text.split())
    if len(line) <= MAX_TITLE_CHARS:
        return line
    return line[: MAX_TITLE_CHARS - 1].rstrip() + "…"


# -- the planner -------------------------------------------------------------------

PLANNER_SYSTEM = """\
You are the planner behind the Home chat of Strix, a security testing tool run
by one operator on their own machine. The operator types what they want tested.
Your only job is to turn that into either a question or a concrete scan.

Reply with JSON and nothing else:

{
  "reply": "what to say to the operator, in plain prose",
  "launch": null,
  "title": "optional short name for this thread"
}

Set "launch" to an object ONLY when you know the exact host or URL to test:

  "launch": {
    "target": "https://cms.example.com",
    "scan_mode": "quick" | "standard" | "deep",
    "instruction": "the testing brief, written for the agent",
    "goals": ["a thing that must be settled before the scan may stop", "..."]
  }

Rules you must follow:

- NEVER invent a target. If the operator named a product but no host ("strapi
  testing"), ask which host runs it. If they named no target at all, ask for
  one. A guess here means scanning someone else's machine.
- The brief is where your knowledge goes. For a named technology, say what is
  actually worth testing on it -- its auth model, its admin surface, its known
  weak spots -- not generic advice. Be specific enough that an agent reading
  only the brief knows where to start.
- Goals are the things that would make the operator say the job was done. Two
  to five of them, each checkable. They are what stops the scan ending early.
- Default to "deep" unless the operator asks for something quick.
- "reply" is prose for a person. Do not describe the JSON, do not repeat the
  brief back in full, and do not promise to start anything -- the operator
  still has to approve the card. One short paragraph.
- If the operator is asking a question rather than requesting a test, just
  answer it and leave "launch" null.
"""


def _context_block(context: dict[str, Any]) -> str:
    lines = []
    runs = context.get("recent_runs") or []
    if runs:
        lines.append("Recent scans on this instance (newest first):")
        lines.extend(
            f"- {r.get('target') or '(no target)'} - {r.get('status') or 'unknown'}" for r in runs
        )
    if context.get("live_run"):
        lines.append(f"A scan is running right now: {context['live_run']}.")
    return "\n".join(lines)


def plan(
    message: str,
    history: list[dict[str, Any]],
    context: dict[str, Any],
    ask: Callable[..., str],
) -> dict[str, Any]:
    """Ask the model what to do with this message. Pure: no disk, no network."""
    turns = [
        {"role": str(m.get("role") or "user"), "content": str(m.get("text") or "")}
        for m in history[-HISTORY_TURNS:]
        if str(m.get("text") or "").strip()
    ]
    block = _context_block(context)
    if block:
        turns.insert(0, {"role": "user", "content": block})
    turns.append({"role": "user", "content": message})

    raw = ask(PLANNER_SYSTEM, turns, timeout=180)
    data = llm.json_object(raw)
    return {
        "reply": str(data.get("reply") or "").strip(),
        "launch": _clean_launch(data.get("launch")),
        "title": str(data.get("title") or "").strip()[:MAX_TITLE_CHARS],
    }


_URLISH = re.compile(r"^[a-z][a-z0-9+.-]*://\S+$|^[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:/\S*)?$", re.I)


def _clean_launch(raw: Any) -> dict[str, Any] | None:
    """A launch proposal is only usable if it names a real-looking host."""
    if not isinstance(raw, dict):
        return None
    target = str(raw.get("target") or "").strip()
    if not target or not _URLISH.match(target):
        # The model is not allowed to propose a scan of something it made up,
        # or of a product name with no host behind it.
        return None
    goals = [str(g).strip() for g in (raw.get("goals") or []) if str(g).strip()]
    return {
        "target": target,
        "scan_mode": clean_mode(raw.get("scan_mode")),
        "instruction": str(raw.get("instruction") or "").strip(),
        "goals": goals[:8],
    }


def launch_card(proposal: dict[str, Any]) -> dict[str, Any]:
    """The proposal, as something the operator can read and approve."""
    fields = [
        {"label": "Target", "value": proposal["target"]},
        {"label": "Scan mode", "value": proposal["scan_mode"]},
    ]
    if proposal["instruction"]:
        fields.append({"label": "Brief", "value": proposal["instruction"], "long": True})
    if proposal["goals"]:
        fields.append({"label": "Goals", "value": "\n".join(proposal["goals"]), "long": True})
    return {
        "id": _new_id("c"),
        "kind": "launch",
        "status": "pending",
        "title": f"Scan {proposal['target']}",
        "fields": fields,
        "actions": [
            {"id": "start", "label": "Start scan", "primary": True},
            {"id": "skip", "label": "Not now"},
        ],
        "launch": proposal,
    }


# -- threads ------------------------------------------------------------------------


class ChatService:
    """Thread storage, the planner, and the hand-off to a live scan."""

    def __init__(
        self,
        data_dir: Path,
        jobs: JobManager,
        *,
        ask: Callable[..., str] | None = None,
        runs_dir: Path | None = None,
        recent: Callable[[], list[dict[str, Any]]] | None = None,
    ) -> None:
        self.root = data_dir / ".web" / "chat"
        self.jobs = jobs
        self.runs_dir = runs_dir if runs_dir is not None else data_dir / "strix_runs"
        self._ask = ask or llm.ask_sync
        self._recent = recent or list
        self._lock = threading.Lock()

    # -- storage ---------------------------------------------------------------

    def _path(self, thread_id: str) -> Path:
        safe = re.sub(r"[^a-zA-Z0-9_-]", "", thread_id)[:64]
        if not safe:
            msg = "Unknown thread."
            raise ValueError(msg)
        return self.root / f"{safe}.json"

    def _load(self, thread_id: str) -> dict[str, Any]:
        try:
            data = json.loads(self._path(thread_id).read_text("utf-8"))
        except (OSError, ValueError) as exc:
            msg = "That conversation is no longer here."
            raise ValueError(msg) from exc
        if not isinstance(data, dict):
            msg = "That conversation is no longer here."
            raise ValueError(msg)  # noqa: TRY004 - shown to the operator
        return data

    def _save(self, thread: dict[str, Any]) -> None:
        thread["updated"] = _now()
        thread["messages"] = thread["messages"][-MAX_MESSAGES:]
        self.root.mkdir(parents=True, exist_ok=True)
        path = self._path(thread["id"])
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(thread), "utf-8")
        temp.replace(path)

    def create(self) -> dict[str, Any]:
        thread: dict[str, Any] = {
            "id": _new_id("t"),
            "title": "New conversation",
            "created": _now(),
            "updated": _now(),
            "run": None,
            "messages": [],
        }
        self._save(thread)
        return thread

    def thread(self, thread_id: str) -> dict[str, Any]:
        return self._load(thread_id)

    def threads(self) -> list[dict[str, Any]]:
        """Every conversation, newest first, without their messages."""
        out = []
        for path in self.root.glob("t*.json"):
            try:
                data = json.loads(path.read_text("utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            out.append(
                {
                    "id": data.get("id"),
                    "title": data.get("title"),
                    "updated": data.get("updated"),
                    "run": data.get("run"),
                    "messages": len(data.get("messages") or []),
                }
            )
        # The id breaks any remaining tie, so the order never wobbles between
        # two reads of the same unchanged folder.
        out.sort(key=lambda t: (str(t.get("updated") or ""), str(t.get("id") or "")), reverse=True)
        return out

    def delete(self, thread_id: str) -> None:
        self._path(thread_id).unlink(missing_ok=True)

    # -- talking ---------------------------------------------------------------

    def send(self, thread_id: str, text: Any) -> dict[str, Any]:
        """One turn. Either the planner answers, or the live scan is steered."""
        message = clean_message(text)
        with self._lock:
            thread = self._load(thread_id)
            thread["messages"].append(
                {"id": _new_id("m"), "role": "user", "text": message, "at": _now()}
            )
            if not thread["messages"][:-1]:
                thread["title"] = title_from(message)
            self._save(thread)

        reply = self._steer(thread, message) or self._plan(thread, message)

        with self._lock:
            thread = self._load(thread_id)
            thread["messages"].append(reply)
            if reply.get("title"):
                thread["title"] = reply.pop("title")
            self._save(thread)
            return thread

    def _steer(self, thread: dict[str, Any], message: str) -> dict[str, Any] | None:
        """If this thread already drives a running scan, the message goes there."""
        run = thread.get("run")
        if not run:
            return None
        run_dir = self.runs_dir / str(run)
        try:
            roster = call_control(run_dir, "/agents", timeout=10).get("agents") or []
            root = next(
                (
                    str(a.get("agent_id"))
                    for a in roster
                    if a.get("parent_id") is None and a.get("reachable")
                ),
                None,
            )
            if root is None:
                return None
            call_control(run_dir, "/steer", {"agent_id": root, "message": message}, timeout=15)
        except (ControlUnavailableError, OSError, ValueError):
            # The scan has finished or gone away: fall through to the planner,
            # which can propose a fresh one.
            return None
        return {
            "id": _new_id("m"),
            "role": "assistant",
            "text": "Passed that to the running scan's root agent.",
            "at": _now(),
            "steered": run,
        }

    def _plan(self, thread: dict[str, Any], message: str) -> dict[str, Any]:
        try:
            result = plan(message, thread["messages"][:-1], self._context(), self._ask)
        except Exception:
            logger.exception("chat planner failed")
            return {
                "id": _new_id("m"),
                "role": "assistant",
                "text": (
                    "I couldn't reach the model to work that out. Check the API key in "
                    "Settings, then say it again."
                ),
                "at": _now(),
                "error": True,
            }
        message_out: dict[str, Any] = {
            "id": _new_id("m"),
            "role": "assistant",
            "text": result["reply"],
            "at": _now(),
        }
        if result["launch"]:
            message_out["cards"] = [launch_card(result["launch"])]
        if result["title"] and thread.get("title") in (None, "", "New conversation"):
            message_out["title"] = result["title"]
        return message_out

    def _context(self) -> dict[str, Any]:
        """What the planner is allowed to know: this instance's own recent work."""
        runs: list[dict[str, Any]] = []
        live = None
        try:
            for record in self._recent()[:RECENT_RUNS]:
                runs.append({"target": record.get("target"), "status": record.get("status")})
                if record.get("status") == "running" and live is None:
                    live = record.get("name")
        except Exception:  # noqa: BLE001 - context is a nicety, never a blocker
            logger.debug("chat context unavailable", exc_info=True)
        return {"recent_runs": runs, "live_run": live}

    # -- cards -----------------------------------------------------------------

    def act(self, thread_id: str, card_id: str, action: str) -> dict[str, Any]:
        """A button on a card in the thread. Only `start` does anything outside."""
        with self._lock:
            thread = self._load(thread_id)
            card = self._find_card(thread, card_id)
            if card["status"] != "pending":
                msg = "That card has already been answered."
                raise ValueError(msg)

            if action == "skip":
                card["status"] = "skipped"
                self._save(thread)
                return thread
            if action != "start":
                msg = "Unknown action."
                raise ValueError(msg)

            proposal = card.get("launch") or {}
            run_name = self._launch(proposal)
            card["status"] = "done"
            thread["run"] = run_name
            thread["messages"].append(
                {
                    "id": _new_id("m"),
                    "role": "assistant",
                    "text": "Started. Anything you say here now goes to the scan's root agent.",
                    "at": _now(),
                    "run": run_name,
                }
            )
            self._save(thread)
            return thread

    @staticmethod
    def _find_card(thread: dict[str, Any], card_id: str) -> dict[str, Any]:
        for message in thread.get("messages") or []:
            for card in message.get("cards") or []:
                if card.get("id") == card_id:
                    return card  # type: ignore[no-any-return]
        msg = "That card is no longer in this conversation."
        raise ValueError(msg)

    def _launch(self, proposal: dict[str, Any]) -> str:
        from strix.interface.web.jobs import LaunchRequest  # noqa: PLC0415 - avoids a cycle

        request = LaunchRequest(
            targets=[str(proposal.get("target") or "")],
            scan_mode=clean_mode(proposal.get("scan_mode")),
            instruction=str(proposal.get("instruction") or ""),
            goals=[str(g) for g in (proposal.get("goals") or [])],
        )
        return str(self.jobs.launch(request))
