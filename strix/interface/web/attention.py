"""Scans and hunts that stopped where the operator has to look.

The Overview's "Needs you" list used to name only what the lab was *asking*
for (suggestions, the limit, an app that will not deploy). Work that broke on
its own was silent: a scan that crashed overnight, a 1-day reproduction whose
setup agent gave up, a scan waiting on an approval nobody is there to give.
For an instance that runs by itself and is looked at once a day, those are the
things worth seeing first.

Each item has a stable ``key``. Dismissing it hides that key until the same
thing happens again (a new failure of the same run is a new key, because the
key carries the time it happened).
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from strix.interface.web.control import ControlUnavailableError, call_control


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

#: How long a broken run stays on the list if nobody dismisses it.
WINDOW_DAYS = 7
#: How long the Overview waits on one scan's approval list.
APPROVALS_TIMEOUT = 1.5
#: More than this many of one kind collapse into one line.
_MAX_EACH = 4
#: Dismissed keys are forgotten after this long; their window is long gone.
_FORGET_DAYS = 60


def _parse(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace(" UTC", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


class Dismissed:
    """Keys the operator has seen and put away."""

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / ".web" / "dismissed.json"
        self._lock = threading.Lock()

    def read(self) -> dict[str, str]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return {str(k): str(v) for k, v in raw.items()} if isinstance(raw, dict) else {}

    def add(self, key: str, *, now: datetime | None = None) -> None:
        if not key or len(key) > 300:
            raise ValueError("Nothing to dismiss.")
        moment = now or datetime.now(UTC)
        cutoff = moment - timedelta(days=_FORGET_DAYS)
        with self._lock:
            held = {
                k: v
                for k, v in self.read().items()
                if (_parse(v) or moment) >= cutoff
            }
            held[key] = moment.isoformat(timespec="seconds")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(held, indent=1), encoding="utf-8")
            tmp.replace(self.path)


class Attention:
    """What broke, or is blocked, among the scans and hunts.

    ``state`` is the web server's state: it supplies the run list (already
    memoised per file change), pending jobs, the 1-day hunts and the way to
    reach a running scan.
    """

    def __init__(self, state: Any) -> None:
        self.state = state
        self.dismissed = Dismissed(state.data_dir)

    def items(self, *, now: datetime | None = None) -> list[dict[str, Any]]:
        moment = now or datetime.now(UTC)
        since = moment - timedelta(days=WINDOW_DAYS)
        found: list[dict[str, Any]] = []
        for collect in (self._approvals, self._runs, self._starts, self._hunts):
            try:
                found.extend(collect(since))
            except Exception:  # noqa: BLE001 - one broken source must not blank the page
                logger.warning("attention: %s failed", collect.__name__, exc_info=True)
        hidden = self.dismissed.read()
        return [item for item in found if item["key"] not in hidden]

    # -- scans --------------------------------------------------------------

    def _run_list(self) -> list[dict[str, Any]]:
        return list(self.state.runs_payload().get("runs") or [])

    def _approvals(self, _since: datetime) -> list[dict[str, Any]]:
        """A scan blocked on a question; it waits for ever otherwise."""
        items = []
        for run in self._run_list():
            if not run.get("active"):
                continue
            run_dir = self.state.resolve_run(run["name"])
            if run_dir is None:
                continue
            try:
                payload = call_control(run_dir, "/approvals", timeout=APPROVALS_TIMEOUT)
            except (ControlUnavailableError, OSError, ValueError):
                continue
            waiting = [a for a in (payload or {}).get("pending") or [] if isinstance(a, dict)]
            if not waiting:
                continue
            first = waiting[0]
            items.append(
                {
                    "kind": "approval",
                    "tone": "warn",
                    "key": f"approval:{run['name']}:{first.get('approval_id')}",
                    "title": f"{_title(run)} is waiting for your approval",
                    "detail": str(first.get("summary") or first.get("tool") or "")[:300]
                    + (f" (+{len(waiting) - 1} more)" if len(waiting) > 1 else ""),
                    "run": run["name"],
                    "action": "run",
                }
            )
        return items

    def _runs(self, since: datetime) -> list[dict[str, Any]]:
        broken: list[dict[str, Any]] = []
        gave_up: list[dict[str, Any]] = []
        for run in self._run_list():
            if run.get("active"):
                continue
            when = _parse(run.get("end_time")) or _parse(run.get("start_time"))
            if when is None or when < since:
                continue
            status = str(run.get("status") or "")
            goals = run.get("goals") or {}
            open_goals = int(goals.get("total") or 0) - int(goals.get("met") or 0)
            if status in {"failed", "interrupted"}:
                if self._reviving(run["name"]):
                    continue  # it will be picked back up by itself
                reason = run.get("stop_reason") or {}
                broken.append(
                    {
                        "kind": "run_failed",
                        "tone": "bad",
                        "key": f"run:{run['name']}:{status}:{when.isoformat()}",
                        "title": f"{_title(run)} "
                        + ("stopped unexpectedly" if status == "interrupted" else "failed"),
                        "detail": " — ".join(
                            str(part)
                            for part in (reason.get("title"), reason.get("detail"))
                            if part
                        )[:300]
                        or "Open it to see the log.",
                        "run": run["name"],
                        "resumable": bool(run.get("resumable")),
                        "action": "run",
                        "at": when.isoformat(),
                    }
                )
            elif goals.get("state") == "stopped" and open_goals > 0:
                gave_up.append(
                    {
                        "kind": "goals_open",
                        "tone": "warn",
                        "key": f"goals:{run['name']}:{goals.get('updated_at') or when.isoformat()}",
                        "title": f"{_title(run)} stopped with {open_goals} goal"
                        + ("s" if open_goals != 1 else "")
                        + " open",
                        "detail": str(goals.get("error") or goals.get("progress") or "")[:300]
                        or "It ran out of rounds before the goals were met.",
                        "run": run["name"],
                        "resumable": True,
                        "action": "run",
                        "at": when.isoformat(),
                    }
                )
        return _collapse(broken, "scans failed") + _collapse(gave_up, "scans gave up")

    def _reviving(self, run: str) -> bool:
        reviver = getattr(self.state, "reviver", None)
        return bool(reviver is not None and reviver.pending(run))

    def _starts(self, since: datetime) -> list[dict[str, Any]]:
        """Jobs that never became a run: the scan did not even start."""
        items = []
        for job in self.state.jobs.pending_jobs():
            if job.get("active") or job.get("state") == "stopped":
                continue
            when = _parse(job.get("started_at"))
            if when is None or when < since:
                continue
            items.append(
                {
                    "kind": "start_failed",
                    "tone": "bad",
                    "key": f"start:{job['name']}:{when.isoformat()}",
                    "title": f"{job.get('title') or job.get('target') or job['name']} "
                    "failed to start",
                    "detail": str(job.get("error") or "")[:300]
                    or (
                        f"The scan exited with code {job.get('exit_code')}."
                        if job.get("exit_code") is not None
                        else "Open it to see the log."
                    ),
                    "run": job["name"],
                    "action": "run",
                    "at": when.isoformat(),
                }
            )
        return _collapse(items, "scans failed to start")

    # -- 1-day hunts -----------------------------------------------------------

    def _hunts(self, since: datetime) -> list[dict[str, Any]]:
        hunts = getattr(self.state, "hunts", None)
        if hunts is None:
            return []
        items = []
        for hunt in hunts.all():
            if hunt.get("state") != "failed":
                continue
            when = _parse(hunt.get("updated_at"))
            if when is None or when < since:
                continue
            cve = str(hunt.get("cve") or "")
            items.append(
                {
                    "kind": "hunt_failed",
                    "tone": "bad",
                    "key": f"hunt:{cve}:{when.isoformat()}",
                    "title": f"The {cve} reproduction failed",
                    "detail": str(hunt.get("error") or "")[:300] or "Open it to see why.",
                    "cve": cve,
                    "action": "cve",
                    "at": when.isoformat(),
                }
            )
        return _collapse(items, "reproductions failed")


def _title(run: dict[str, Any]) -> str:
    return str(run.get("title") or run.get("target") or run.get("name") or "A scan")


def _collapse(items: list[dict[str, Any]], plural: str) -> list[dict[str, Any]]:
    """Keep the newest few as their own lines; fold the rest into one."""
    items.sort(key=lambda item: str(item.get("at") or ""), reverse=True)
    if len(items) <= _MAX_EACH:
        return items
    head, rest = items[: _MAX_EACH - 1], items[_MAX_EACH - 1 :]
    return [
        *head,
        {
            "kind": rest[0]["kind"],
            "tone": rest[0]["tone"],
            "key": "many:" + "|".join(item["key"] for item in rest)[:280],
            "title": f"{len(rest)} more {plural}",
            "detail": ", ".join(item["title"] for item in rest[:4]),
            "action": "",
        },
    ]


__all__ = ["APPROVALS_TIMEOUT", "WINDOW_DAYS", "Attention", "Dismissed"]
