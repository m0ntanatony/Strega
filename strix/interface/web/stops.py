"""Why a scan is not running any more.

A scan can end for reasons that have nothing to do with the target: the model
provider rate-limits it, an agent burns its turn allowance, the spend ceiling
is hit, or the container holding it is restarted. The engine records all of
this -- in ``coverage.json`` and in the child's own log -- but a run that has
simply gone quiet looks identical in the UI to one that finished its work.
This reads those two sources and says, in one line, which happened.

Nothing here infers a reason from a scan's findings or its duration: a reason
is reported only where the engine actually wrote one down, so the absence of
one is itself honest.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


__all__ = ["explain_stop"]

# How much of the child's log tail to read. The markers below are written at
# the very end of a run, so this never needs the whole file.
_TAIL_BYTES = 64_000

# Reasons the engine writes into coverage.json's completeness block.
_EXIT_REASONS: dict[str, tuple[str, str]] = {
    "budget_exceeded": (
        "Spending limit reached",
        "The scan stopped itself at the budget you set, with scope still unexplored.",
    ),
    "rate_limited": (
        "The model provider rate-limited it",
        "The provider kept refusing calls, so the scan stopped rather than spin. "
        "It usually clears on its own within minutes.",
    ),
    "agent_stopped": ("An agent stopped the scan", "The scan was stopped from inside."),
    "interrupted": ("Interrupted", "The scan was interrupted before it finished."),
    "user_exit": ("You stopped it", "The scan ended because you asked it to."),
    "error": ("The scan hit an error", "It stopped on an error rather than finishing."),
}

# Markers in the child's own log, newest-wins. Each is a line the engine logs
# on its way out, so matching one is evidence, not a guess.
_LOG_MARKERS: tuple[tuple[str, str, str], ...] = (
    (
        "persistent rate limit",
        "The model provider rate-limited it",
        "The provider kept refusing calls, so the scan stopped rather than spin. "
        "It usually clears on its own within minutes.",
    ),
    (
        "scan budget reached",
        "Spending limit reached",
        "The scan stopped itself at the budget you set, with scope still unexplored.",
    ),
    (
        "exhausted recovery attempts",
        "An agent stalled",
        "An agent kept answering with text instead of calling a tool, and ran out "
        "of attempts to get back on track.",
    ),
    (
        "ended without calling finish_scan",
        "The agents stopped without finishing",
        "The root agent ended on a plain message instead of closing the scan. Its report is "
        "what the scan recorded, not the agent's assessment.",
    ),
    (
        "Maximum turns",
        "An agent hit its turn limit",
        "Agents get a fixed number of turns each; one of them used all of its own.",
    ),
)


def _read_tail(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            handle.seek(0, 2)
            handle.seek(max(0, handle.tell() - _TAIL_BYTES))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _from_coverage(run_dir: Path) -> tuple[str, str] | None:
    """The engine's own exit reason, when the run got far enough to write one."""
    try:
        document = json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(document, dict):
        return None
    completeness = document.get("completeness")
    if not isinstance(completeness, dict):
        return None
    reason = completeness.get("exit_reason")
    if not isinstance(reason, str) or reason in {"finished_by_tool", "completed"}:
        return None
    return _EXIT_REASONS.get(reason, (f"Stopped ({reason})", ""))


def _from_log(log: Path) -> tuple[str, str] | None:
    """The last stop marker the child wrote, if any."""
    text = _read_tail(log)
    if not text:
        return None
    best: tuple[int, str, str] | None = None
    for marker, title, detail in _LOG_MARKERS:
        at = text.rfind(marker)
        if at >= 0 and (best is None or at > best[0]):
            best = (at, title, detail)
    return (best[1], best[2]) if best else None


def explain_stop(
    run_dir: Path, activity: dict[str, Any], log: Path | None
) -> dict[str, str] | None:
    """One line on why ``run_dir`` is not running, or None when there is none.

    A scan still running, or one whose root agent finished its work, has
    nothing to explain. Everything else is read back from what the engine
    wrote: its exit reason first, then its log.
    """
    if activity.get("active") or not activity.get("finished"):
        return None
    if activity.get("status") == "completed":
        return None

    found = _from_coverage(run_dir) or (_from_log(log) if log and log.is_file() else None)
    if found is None and activity.get("stale"):
        # The process is gone and never wrote a terminal status: it did not
        # choose to stop. Restarting the server or the container does this.
        found = (
            "The scan was cut off",
            "Its process disappeared without finishing -- the usual cause is the "
            "server or its container restarting.",
        )
    if found is None:
        return None

    title, detail = found
    return {"title": title, "detail": detail}
