"""Hold a finishing scan for the web server's goal check instead of letting it exit.

With the operator's goals still open, a scan that stops is picked back up by
the web server (``interface/web/goals.py``). Done by exiting and resuming,
that costs a new process, a new sandbox and a cold start every round -- a
visible pause, and the agents lose the sandbox's state each time.

So the web server *holds* a run while it pursues goals, and ``finish_scan``
asks before it ends anything:

- the web server writes ``finish-hold.json`` (its pid, how long to wait);
- ``finish_scan`` writes ``finish-request.json`` and waits;
- the goal check answers in ``finish-decision.json``: finish, or not yet and
  what is missing -- which the root agent gets as the tool's answer and works
  on in the same process.

Every way this can go wrong ends in finishing, which is what happened before:
no hold, a hold whose server is gone, a hold released while waiting, or no
answer in time. Then the exit path judges the run as it always did.

The files live in the run's ``.state`` directory, written by the same user as
the rest of the run, and are all small JSON.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import time
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.core.paths import runtime_state_dir


if TYPE_CHECKING:
    from pathlib import Path


HOLD = "finish-hold.json"
REQUEST = "finish-request.json"
DECISION = "finish-decision.json"
#: How long a held finish waits for its verdict when the hold does not say.
DEFAULT_WAIT = 900.0
#: The longest any hold may ask for; ``finish_scan``'s own time limit is above it.
MAX_WAIT = 1800.0
_POLL = 1.0


def _path(run_dir: Path, name: str) -> Path:
    return runtime_state_dir(run_dir) / name


def _write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    tmp.replace(path)


def _read(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _remove(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink()


def _alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


# -- the web server's side --------------------------------------------------------


def hold(run_dir: Path, *, pid: int | None = None, wait_seconds: float = DEFAULT_WAIT) -> None:
    """Ask the run to wait for a verdict before it finishes."""
    payload = {"pid": os.getpid() if pid is None else pid, "wait_seconds": wait_seconds}
    path = _path(run_dir, HOLD)
    if _read(path) != payload:
        _write(path, payload)


def release(run_dir: Path) -> None:
    """Let the run finish whenever it likes; a finish waiting now goes ahead."""
    _remove(_path(run_dir, HOLD))


def held(run_dir: Path) -> dict[str, Any] | None:
    """The hold on this run, if one stands and the server that set it is alive."""
    payload = _read(_path(run_dir, HOLD))
    if payload is None:
        return None
    pid = payload.get("pid")
    if not isinstance(pid, int) or not _alive(pid):
        return None
    return payload


def pending_request(run_dir: Path) -> dict[str, Any] | None:
    """A finish waiting for its verdict, or None."""
    request = _read(_path(run_dir, REQUEST))
    if request is None or not isinstance(request.get("id"), str):
        return None
    decision = _read(_path(run_dir, DECISION))
    if decision is not None and decision.get("id") == request["id"]:
        return None
    return request


def decide(run_dir: Path, request_id: str, *, finish: bool, message: str = "") -> None:
    """Answer a held finish: let it end, or send the root agent back to work."""
    _write(
        _path(run_dir, DECISION),
        {"id": request_id, "finish": bool(finish), "message": message},
    )


# -- the engine's side ------------------------------------------------------------


async def ask(run_dir: Path, *, poll: float = _POLL) -> str | None:
    """Whether the scan may finish now: None for yes, else what to do instead."""
    standing = held(run_dir)
    if standing is None:
        return None
    try:
        wait = float(standing.get("wait_seconds") or DEFAULT_WAIT)
    except (TypeError, ValueError):
        wait = DEFAULT_WAIT
    wait = max(0.0, min(wait, MAX_WAIT))
    request_id = uuid.uuid4().hex
    request_path = _path(run_dir, REQUEST)
    decision_path = _path(run_dir, DECISION)
    _write(request_path, {"id": request_id, "at": datetime.now(UTC).isoformat()})
    deadline = time.monotonic() + wait
    try:
        while time.monotonic() < deadline:
            decision = _read(decision_path)
            if decision is not None and decision.get("id") == request_id:
                if decision.get("finish"):
                    return None
                message = str(decision.get("message") or "").strip()
                return message or "Not finished: the operator's goals are still open."
            if held(run_dir) is None:
                return None
            await asyncio.sleep(poll)
        return None
    finally:
        _remove(request_path)
        decision = _read(decision_path)
        if decision is not None and decision.get("id") == request_id:
            _remove(decision_path)
