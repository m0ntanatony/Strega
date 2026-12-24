"""The report of a scan that ended before the lead agent wrote one.

``finish_scan`` is the only thing that writes the assessment -- summary,
methodology, analysis, recommendations -- and a scan reaches it only by
finishing. Every other way out (stopped, out of budget, rate-limited, past its
turn limit, interrupted, crashed) left ``penetration_test_report.md`` unwritten,
whatever the scan had found by then. To whoever opened the run later that
looked the same as a scan with nothing to report.

So a scan that ends without one gets a report made from what it recorded: the
findings filed, the coverage ledger, the ground never examined, and why it
stopped. Its first lines say the agent wrote none of it. Nothing in it speaks
to impact or remediation, because nothing on record does.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from strix.report.coverage import OUTCOME_LABELS


#: ``run.json`` key saying which kind of report is on disk for the run.
REPORT_SOURCE = "report_source"
#: Written by the lead agent in ``finish_scan``. Never replaced by anything else.
AGENT_REPORT = "agent"
#: Written here when a scan ended without the agent's.
ASSEMBLED_REPORT = "assembled"

#: Rows of each list that reach the report; the run's own files hold the rest.
_LISTED = 40
_FINDINGS_LISTED = 100
_INSTRUCTION_CHARS = 800

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

#: Why the engine says a scan stopped, in the words of a report. The codes are
#: the ones ``interface/web/stops.py`` reads back from ``coverage.json``.
_EXIT_PHRASES: dict[str, str] = {
    "budget_exceeded": "stopped at the spending limit set for it",
    "rate_limited": "stopped because its model provider kept refusing calls",
    "agent_stopped": "ended without its lead agent finishing it",
    "interrupted": "was interrupted",
    "user_exit": "was stopped by the operator",
    "error": "stopped on an error",
}

_STATUS_PHRASES: dict[str, str] = {
    "stopped": "stopped",
    "interrupted": "was interrupted",
    "failed": "stopped on an error",
}

#: The one sentence that is true whenever the ledger is empty or unreadable.
_NO_COVERAGE = (
    "The scan recorded no coverage before it stopped, so this report cannot say which "
    "surfaces were examined."
)


def _text(value: object, limit: int = 200) -> str:
    """A value as one line, cut with an ellipsis when it is too long."""
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


def _cell(value: object, limit: int = 200) -> str:
    """A table cell: a pipe in the value would end the cell early."""
    return _text(value, limit).replace("|", "\\|")


def _code(value: object, limit: int = 200) -> str:
    """A value shown in a code span: a backtick in it would end the span early."""
    return _text(value, limit).replace("`", "'")


def _moment(value: object) -> str:
    try:
        return datetime.fromisoformat(str(value)).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return str(value)


def _the_rest(count: int, where: str) -> str:
    """Where the rows past the listed ones are; empty when every one was listed."""
    if count <= _LISTED:
        return ""
    return f"Another {count - _LISTED} are in `{where}`."


def _notice(status: str, exit_reason: str | None) -> list[str]:
    phrase = _EXIT_PHRASES.get(str(exit_reason or "")) or _STATUS_PHRASES.get(status, "stopped")
    return [
        f"> **Not written by the lead agent.** This scan {phrase} before it finished, so it "
        "has no executive summary, methodology, analysis or recommendations from the agent. "
        "Everything below is what the scan had on record when it stopped.",
        ">",
        "> Resume the scan to have the agent complete it.",
        "",
    ]


def _findings(findings: list[dict[str, Any]]) -> list[str]:
    if not findings:
        return ["## Findings", "", "No vulnerability was recorded before the scan stopped.", ""]
    ranked = sorted(
        (f for f in findings if isinstance(f, dict)),
        key=lambda f: (
            _SEVERITY_ORDER.get(str(f.get("severity") or "").lower(), 4),
            str(f.get("timestamp") or ""),
        ),
    )
    word = "vulnerability" if len(ranked) == 1 else "vulnerabilities"
    lines = [
        "## Findings",
        "",
        f"{len(ranked)} {word} recorded before the scan stopped. Each has its own report with "
        "the steps to reproduce it.",
        "",
        "| Severity | Finding | Target | Report |",
        "| --- | --- | --- | --- |",
    ]
    lines.extend(
        f"| {_cell(str(finding.get('severity') or 'info').title())} "
        f"| {_cell(finding.get('title'))} "
        f"| {_cell(finding.get('target'))} "
        f"| `vulnerabilities/{_code(finding.get('id'), 80)}.md` |"
        for finding in ranked[:_FINDINGS_LISTED]
    )
    if rest := _the_rest(len(ranked), "vulnerabilities.json"):
        lines += ["", rest]
    return [*lines, ""]


def _coverage(coverage: dict[str, Any] | None) -> list[str]:
    if not coverage:
        return ["## Coverage", "", _NO_COVERAGE, ""]
    lines = [
        "## Coverage",
        "",
        "What the agents recorded about the surfaces they examined. It is their own account "
        "of their work.",
        "",
    ]
    outcomes = (coverage.get("summary") or {}).get("outcomes") or {}
    if outcomes:
        lines += ["| Outcome | Surfaces |", "| --- | --- |"]
        lines += [
            f"| {_cell(OUTCOME_LABELS.get(str(outcome), str(outcome)))} | {count} |"
            for outcome, count in outcomes.items()
        ]
        return [*lines, ""]
    return [*lines, _NO_COVERAGE, ""]


def _left_open(coverage: dict[str, Any] | None) -> list[str]:
    open_rows = [
        entry
        for entry in (coverage or {}).get("entries") or []
        if isinstance(entry, dict) and entry.get("outcome") == "needs_follow_up"
    ]
    if not open_rows:
        return ["### Left open", "", "No surface was recorded as left open.", ""]
    lines = ["### Left open", "", "Recorded, and never resolved:", ""]
    for entry in open_rows[:_LISTED]:
        surface = f"- **{_text(entry.get('surface'), 160)}**"
        risk_area = _text(entry.get("risk_area"), 120)
        lines.append(f"{surface} ({risk_area})" if risk_area else surface)
        evidence = _text(entry.get("evidence"), 240)
        if evidence:
            # A paragraph of its own inside the item: on the item's line it reads
            # as part of the surface's name.
            lines += ["", f"  *Evidence:* {evidence}"]
    if rest := _the_rest(len(open_rows), "coverage.json"):
        lines.append(f"- {rest}")
    return [*lines, ""]


def _not_examined(coverage: dict[str, Any] | None, untested: dict[str, Any]) -> list[str]:
    gaps = [gap for gap in (coverage or {}).get("gaps") or [] if isinstance(gap, dict)]
    # A gap of that kind is an open row's evidence again, and the rows are listed above.
    unaccounted = [gap for gap in gaps if gap.get("kind") != "needs_follow_up"]
    notes = [f"- {_text(gap.get('detail'), 400)}" for gap in unaccounted[:_LISTED]]
    if rest := _the_rest(len(unaccounted), "coverage.json"):
        notes.append(f"- {rest}")
    left_open = len(gaps) - len(unaccounted)
    if left_open:
        surfaces = "surface" if left_open == 1 else "surfaces"
        notes.append(f"- {left_open} recorded {surfaces} left open, listed above.")
    total, open_ = int(untested.get("total") or 0), int(untested.get("open") or 0)
    if open_ and total:
        notes.append(
            f"- {open_} of the {total} cells the scan was set up to cover (a surface, a risk "
            "area and an actor each) were never tested. They are listed in the run's coverage "
            "frontier."
        )
    actors = [str(actor) for actor in untested.get("actors") or [] if actor]
    if actors:
        notes.append(
            "- Nothing was tested while signed in as: " + ", ".join(_code(a) for a in actors) + "."
        )
    return ["### Not examined", "", *(notes or ["Nothing on record was left unexamined."]), ""]


def _scope(targets: list[str], instruction: str) -> list[str]:
    lines: list[str] = []
    if targets:
        lines += ["## Scope", "", "Targets:", ""]
        lines += [f"- `{_code(target, 300)}`" for target in targets]
        lines.append("")
    given = _text(instruction, _INSTRUCTION_CHARS)
    if given:
        lines += ["Instructions given to the scan:", "", f"> {given}", ""]
    return lines


def _run(status: str, started_at: str | None, ended_at: str | None) -> list[str]:
    lines = ["## Run", ""]
    if started_at:
        lines.append(f"Started: {_moment(started_at)}.")
    if ended_at:
        lines.append(f"Ended: {_moment(ended_at)}.")
    return [*lines, f"Status: {status}.", ""]


def unfinished_report(
    *,
    status: str,
    exit_reason: str | None,
    findings: list[dict[str, Any]],
    coverage: dict[str, Any] | None,
    targets: list[str],
    instruction: str,
    started_at: str | None,
    ended_at: str | None,
    untested: dict[str, Any] | None = None,
) -> str:
    """The body of ``penetration_test_report.md`` for a scan that never finished.

    ``coverage`` is the run's coverage document and ``untested`` the part of its
    frontier never tested (``total`` seeded cells, ``open`` of them, the
    ``actors`` nothing was tested as); either may be missing, and the report
    then says it does not know.
    """
    return "\n".join(
        [
            *_notice(status, exit_reason),
            *_findings(findings),
            *_coverage(coverage),
            *_left_open(coverage),
            *_not_examined(coverage, untested or {}),
            *_scope(targets, instruction),
            *_run(status, started_at, ended_at),
        ]
    )


__all__ = [
    "AGENT_REPORT",
    "ASSEMBLED_REPORT",
    "REPORT_SOURCE",
    "unfinished_report",
]
