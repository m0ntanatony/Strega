"""A scan that ends without the agent's report still leaves one behind.

``finish_scan`` is the only thing that writes ``penetration_test_report.md``,
and a scan reaches it only by finishing. Stopped, out of budget,
rate-limited, past its turn limit, interrupted or crashed, a scan used to end
with every finding on disk and no report at all -- which, to whoever opened the
run later, looked the same as a scan that had found nothing worth writing.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.paths import runtime_state_dir
from strix.report.state import ReportState
from strix.tools.coverage import frontier
from strix.tools.coverage.tools import _record_impl, hydrate_coverage_from_disk


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    report_state = ReportState(run_name="stopped-run")
    state_dir = runtime_state_dir(report_state.get_run_dir())
    hydrate_coverage_from_disk(state_dir)
    frontier.hydrate_frontier_from_disk(state_dir)
    return report_state


def _report(state: ReportState) -> str:
    return (state.get_run_dir() / "penetration_test_report.md").read_text(encoding="utf-8")


def _resumed(name: str) -> ReportState:
    again = ReportState(run_name=name)
    again.hydrate_from_run_dir()
    again.set_scan_config({"targets": [], "scan_mode": "deep"})
    return again


def _finish(state: ReportState) -> None:
    state.update_scan_final_fields(
        executive_summary="Posture is elevated.",
        methodology="Gray-box test per OWASP WSTG.",
        technical_analysis="One confirmed SSRF.",
        recommendations="Allowlist egress destinations.",
    )


# -- what a stopped scan gets ----------------------------------------------------


def test_a_stopped_scan_gets_a_report_from_what_it_recorded(state: ReportState) -> None:
    report_id = state.add_vulnerability_report(
        title="Token in repository history", severity="high", target="https://git.app.example"
    )
    state.add_vulnerability_report(title="Missing security header", severity="low")
    _record_impl(
        surface="POST /api/orders/{id}",
        risk_area="Authorization",
        outcome="needs_follow_up",
        evidence="403 without a token; other users' ids not tried",
        agent_id="a1",
        agent_name="auth",
    )
    _record_impl(
        surface="POST /login",
        risk_area="SQL injection",
        outcome="no_issue_found",
        evidence="every parameter parameterized",
        agent_id="a1",
        agent_name="auth",
    )

    state.cleanup()

    report = _report(state)
    # It says what it is, before anything else.
    assert report.index("Not written by the lead agent") < report.index("## Findings")
    # Worst first, each pointing at the report that holds its steps.
    assert report.index("Token in repository history") < report.index("Missing security header")
    assert f"`vulnerabilities/{report_id}.md`" in report
    # The ledger, both sides of it.
    assert "Requires further review | 1" in report
    assert "No issue identified | 1" in report
    assert "POST /api/orders/{id}" in report
    assert "other users' ids not tried" in report
    # And nothing it could not know.
    assert "Executive Summary" not in report
    assert "Recommendations" not in report
    record = json.loads((state.get_run_dir() / "run.json").read_text(encoding="utf-8"))
    assert record["status"] == "stopped"
    assert record["report_source"] == "assembled"


def test_a_stopped_scan_with_nothing_recorded_says_so(state: ReportState) -> None:
    state.cleanup()

    report = _report(state)
    assert "No vulnerability was recorded" in report
    assert "recorded no coverage" in report


def test_the_report_says_why_the_scan_stopped(state: ReportState) -> None:
    state.scan_ended_exit_reason = "budget_exceeded"
    state.cleanup()
    assert "spending limit" in _report(state)

    other = _resumed("stopped-run")
    other.cleanup(status="interrupted")
    assert "interrupted" in _report(other)


def test_the_ground_the_scan_was_set_up_to_cover_is_named(state: ReportState) -> None:
    monkey_cells = [{"origin": frontier.SEEDED}, {"origin": frontier.SEEDED}]
    monkey_open = [{"surface": "https://app.example", "risk_area": "SSRF", "actor": "admin"}]
    original = frontier.open_cells, frontier.untested_actors, frontier.cells
    frontier.open_cells = lambda origin="": monkey_open if origin == frontier.SEEDED else []  # type: ignore[assignment]
    frontier.untested_actors = lambda: ["customer"]  # type: ignore[assignment]
    frontier.cells = lambda _state="": monkey_cells  # type: ignore[assignment]
    try:
        state.cleanup()
    finally:
        frontier.open_cells, frontier.untested_actors, frontier.cells = original  # type: ignore[assignment]

    report = _report(state)
    assert "1 of the 2" in report
    assert "never tested" in report
    assert "customer" in report


# -- what it never touches --------------------------------------------------------


def test_a_finished_scan_keeps_the_agents_report(state: ReportState) -> None:
    _finish(state)

    state.cleanup()  # every exit does this, a finished one included

    report = _report(state)
    assert "Posture is elevated." in report
    assert "Allowlist egress destinations." in report
    assert "Not written by the lead agent" not in report
    assert state.run_record["report_source"] == "agent"


def test_resuming_takes_the_stopped_report_away_until_the_scan_ends_again(
    state: ReportState,
) -> None:
    state.cleanup()
    assert (state.get_run_dir() / "penetration_test_report.md").is_file()

    again = _resumed("stopped-run")

    # The scan is live; a report of its earlier stop would be read as current.
    assert not (again.get_run_dir() / "penetration_test_report.md").exists()
    assert "report_source" not in again.run_record

    again.cleanup()
    assert (again.get_run_dir() / "penetration_test_report.md").is_file()


def test_the_agents_report_survives_a_later_round_that_stopped(state: ReportState) -> None:
    _finish(state)
    written = _report(state)

    again = _resumed("stopped-run")
    again.cleanup()

    assert _report(again) == written


def test_a_report_nobody_accounts_for_is_not_written_over(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run finished before anyone recorded which kind of report it holds."""
    (state.get_run_dir() / "penetration_test_report.md").write_text(
        "An older report.", encoding="utf-8"
    )
    monkeypatch.setattr(ReportState, "update_scan_final_fields", lambda _self, **_: None)

    state.cleanup()

    assert _report(state) == "An older report."


def test_a_report_that_cannot_be_written_does_not_stop_the_scan_from_being_saved(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(run_dir: Any, text: str) -> None:
        del run_dir, text
        raise OSError("no space left on device")

    monkeypatch.setattr("strix.report.state.write_executive_report", refuse)

    state.cleanup()

    assert (state.get_run_dir() / "run.json").is_file()
    assert "report_source" not in state.run_record
