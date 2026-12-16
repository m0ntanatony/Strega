"""Pick a scan back up when it died of something that was not about the target.

The engine already retries a model call that fails for a moment. What it
cannot do is outlive the failure: a local model server restarting for ten
minutes, a provider rate-limiting for an hour. The scan stops, the run says
"failed", and on an instance that is looked at once a day it stays that way
until somebody presses Resume -- which is exactly what this does instead, a
few times, with growing waits.

Only what the engine itself wrote counts as transient: its exit reason in
``coverage.json``, or a connection/time-out/rate-limit error at the very end
of its log. A scan the operator stopped, one that completed, or one that died
of anything else is left alone; so is one whose goals are about to resume it
(see ``goals.GoalKeeper.will_continue``), which would only race this.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_record_path
from strix.interface.web.jobs import LaunchError


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from strix.interface.web.jobs import JobManager


logger = logging.getLogger(__name__)

#: Waits before the first, second and third revival of one run.
DELAYS = (120.0, 600.0, 1800.0)
#: Attempts older than this no longer count against a run.
WINDOW = 24 * 3600.0
POLL_SECONDS = 30.0
#: Only the end of the log: an error the engine recovered from earlier is
#: not why it stopped.
_TAIL_BYTES = 6_000
_LOG_MARKERS = (
    ("persistent rate limit", "the model provider rate-limited it"),
    ("RateLimitError", "the model provider rate-limited it"),
    ("APIConnectionError", "the model server could not be reached"),
    ("Connection refused", "the model server could not be reached"),
    ("Connection reset", "the connection to the model server dropped"),
    ("RemoteProtocolError", "the connection to the model server dropped"),
    ("Server disconnected", "the connection to the model server dropped"),
    ("APITimeoutError", "the model server timed out"),
    ("ReadTimeout", "the model server timed out"),
    ("ServiceUnavailableError", "the model server was unavailable"),
    ("InternalServerError", "the model server failed"),
)


def _tail(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            handle.seek(0, 2)
            handle.seek(max(0, handle.tell() - _TAIL_BYTES))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def transient_reason(run_dir: Path, log: Path) -> str:
    """Why this run stopped, if it was something worth waiting out; else empty."""
    if _json(run_record_path(run_dir)).get("status") == "completed":
        return ""
    completeness = _json(run_dir / "coverage.json").get("completeness")
    if isinstance(completeness, dict) and completeness.get("exit_reason") == "rate_limited":
        return "the model provider rate-limited it"
    tail = _tail(log)
    best: tuple[int, str] | None = None
    for marker, reason in _LOG_MARKERS:
        at = tail.rfind(marker)
        if at >= 0 and (best is None or at > best[0]):
            best = (at, reason)
    return best[1] if best else ""


class Reviver:
    """Resumes runs that stopped on a transient error, a few times, with waits."""

    def __init__(
        self,
        data_dir: Path,
        jobs: JobManager,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = data_dir / ".web" / "revive.json"
        self.jobs = jobs
        self.clock = clock
        #: Set by the web server: a run that its goals will resume anyway.
        self.goals_pending: Callable[[str], bool] | None = None
        #: Set by the web server: why nothing may start now (the monthly limit).
        self.blocked: Callable[[], str] | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        jobs.exit_hooks.append(self.on_scan_exit)

    # -- records ---------------------------------------------------------------------

    def read(self) -> dict[str, dict[str, Any]]:
        data = _json(self.path)
        return {k: v for k, v in data.items() if isinstance(v, dict)}

    def _write(self, data: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
        tmp.replace(self.path)

    def pending(self, run: str) -> dict[str, Any] | None:
        entry = self.read().get(run)
        return entry if entry and entry.get("due") else None

    # -- deciding -----------------------------------------------------------------------

    def on_scan_exit(self, run: str) -> None:
        job = self.jobs.read_job(run) or {}
        if job.get("state") == "stopped":
            return  # the operator's decision
        if self.goals_pending is not None and self.goals_pending(run):
            return
        reason = transient_reason(self.jobs.runs_dir / run, self.jobs.log_path(run))
        if not reason:
            return
        now = self.clock()
        with self._lock:
            data = self.read()
            entry = data.get(run) or {}
            attempts = [t for t in entry.get("attempts") or [] if now - float(t) < WINDOW]
            if len(attempts) >= len(DELAYS):
                entry.update(attempts=attempts, due=None, reason=reason, gave_up=True)
                data[run] = entry
                self._write(data)
                self.jobs.note(
                    run, f"Not resuming again: {reason}, {len(attempts)} times in a day."
                )
                return
            wait = DELAYS[len(attempts)]
            entry.update(attempts=attempts, due=now + wait, reason=reason, gave_up=False)
            data[run] = entry
            self._write(data)
        self.jobs.note(run, f"Stopped because {reason}; resuming it in {wait / 60:g} min.")
        logger.info("revive: %s stopped (%s); resuming in %ss", run, reason, wait)

    def cancel(self, run: str) -> None:
        with self._lock:
            data = self.read()
            if data.pop(run, None) is not None:
                self._write(data)

    # -- acting ----------------------------------------------------------------------------

    def tick(self) -> list[str]:
        """Resume what is due. Returns the runs resumed."""
        now = self.clock()
        resumed: list[str] = []
        for run, entry in self.read().items():
            due = entry.get("due")
            if not due or float(due) > now:
                continue
            if self.jobs.is_active(run):  # the operator got there first
                self._update(run, due=None)
                continue
            blocked = self.blocked() if self.blocked is not None else ""
            if blocked:
                self._update(run, due=now + DELAYS[-1], waiting=blocked)
                continue
            try:
                self.jobs.resume(run)
            except LaunchError as exc:
                logger.info("revive: could not resume %s: %s", run, exc)
                self._update(run, due=None, error=str(exc))
                continue
            attempts = [*(entry.get("attempts") or []), now]
            self._update(run, due=None, attempts=attempts, waiting="")
            self.jobs.note(run, f"Resumed by the lab (attempt {len(attempts)}).")
            resumed.append(run)
        return resumed

    def _update(self, run: str, **changes: Any) -> None:
        with self._lock:
            data = self.read()
            if run in data:
                data[run].update(changes)
                self._write(data)

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="revive", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(POLL_SECONDS):
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - the loop must outlive one bad pass
                logger.warning("revive: pass failed", exc_info=True)


__all__ = ["DELAYS", "Reviver", "transient_reason"]
