"""finish_scan confronts the root agent with the coverage the runtime can see."""

from __future__ import annotations

import asyncio
import json
import os
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core import finish_gate
from strix.core.agents import AgentCoordinator
from strix.report.state import ReportState, set_global_report_state
from strix.tools.coverage.frontier import hydrate_frontier_from_disk
from strix.tools.coverage.tools import _record_impl, hydrate_coverage_from_disk
from strix.tools.finish.tool import (
    _coverage_summary,
    _open_work,
    _refuse_open_work,
    finish_scan,
)


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_GRAPH = {
    "statuses": {"agent-1": "completed"},
    "names": {"agent-1": "injection-tester"},
    "metadata": {"agent-1": {"skills": ["sql_injection", "xss"]}},
}


@pytest.fixture(autouse=True)
def _empty_ledger(tmp_path: Path) -> None:
    hydrate_coverage_from_disk(tmp_path)
    # The frontier is per-run global state like the ledger: without this the
    # cells one test creates are still owed by the next one.
    hydrate_frontier_from_disk(tmp_path)


def _record(risk_area: str) -> None:
    _record_impl(
        surface="POST /api/orders/{id}",
        risk_area=risk_area,
        outcome="no_issue_found",
        evidence="Parameters fuzzed; no anomalies.",
        agent_id="agent-1",
        agent_name="injection-tester",
    )


def test_unrecorded_risk_class_is_reported_back_to_the_root_agent() -> None:
    _record("SQL injection")

    summary = _coverage_summary(_GRAPH)

    assert summary["coverage_recorded"] == 1
    assert len(summary["coverage_gaps"]) == 1
    assert "xss" in summary["coverage_gaps"][0]
    assert "unexamined" in summary["coverage_gap_warning"]


def test_fully_accounted_coverage_raises_no_gap_warning() -> None:
    _record("SQL injection")
    _record("cross-site scripting")

    summary = _coverage_summary(_GRAPH)

    assert "coverage_gaps" not in summary
    assert "coverage_gap_warning" not in summary


def test_an_empty_ledger_still_warns_first() -> None:
    summary = _coverage_summary(_GRAPH)

    assert summary["coverage_recorded"] == 0
    assert "No coverage was recorded" in summary["coverage_warning"]


# -- the gate: open work blocks finishing ----------------------------------------


def _record_open(surface: str) -> None:
    _record_impl(
        surface=surface,
        risk_area="secrets in repository history",
        outcome="needs_follow_up",
        evidence="118 public projects enumerated; 8 cloned and scanned so far.",
        agent_id="agent-1",
        agent_name="injection-tester",
    )


def test_open_work_lists_unresolved_surfaces_and_unexamined_classes() -> None:
    _record("SQL injection")
    _record_open("GitLab public projects (118)")

    open_work = _open_work(_GRAPH)

    surfaces = open_work["unresolved_surfaces"]
    assert [s["surface"] for s in surfaces] == ["GitLab public projects (118)"]
    # The id update_coverage needs to close the row, not an empty string.
    assert surfaces[0]["entry_id"]
    assert "118 public projects" in surfaces[0]["evidence"]
    # The agent carried an xss skill and no row mentions it.
    assert any("xss" in detail for detail in open_work["unexamined_risk_classes"])


def test_a_fully_reconciled_ledger_leaves_no_open_work() -> None:
    _record("SQL injection")
    _record("cross-site scripting")

    assert _open_work(_GRAPH) == {}


def test_the_refusal_names_the_counts_and_the_ways_out() -> None:
    _record_open("GitLab public projects (118)")

    refusal = _refuse_open_work(_open_work(_GRAPH))

    assert refusal["success"] is False
    assert refusal["scan_completed"] is False
    assert "1 surface(s) left needs_follow_up" in refusal["error"]
    # Enumerated-but-undrained inventories are named as unfinished work, not a blocker.
    assert "inventory you enumerated" in refusal["error"]
    assert "create_agent" in refusal["error"]
    assert "unresolved_justification" in refusal["error"]
    assert refusal["unresolved_surfaces"][0]["surface"] == "GitLab public projects (118)"


# -- end to end: the tool itself refuses, then accepts ----------------------------


async def _finish(coordinator: AgentCoordinator, **args: Any) -> dict[str, Any]:
    ctx = ToolContext(
        context={"coordinator": coordinator, "agent_id": "root", "parent_id": None},
        tool_name=finish_scan.name,
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    payload = {
        "executive_summary": "An assessment of the target.",
        "methodology": "OWASP WSTG, gray-box.",
        "technical_analysis": "One confirmed issue.",
        "recommendations": "Rotate the exposed credentials.",
        **args,
    }
    raw: str = await finish_scan.on_invoke_tool(ctx, json.dumps(payload))
    return json.loads(raw)  # type: ignore[no-any-return]


@pytest.fixture
def _report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="test-run")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


@pytest.mark.asyncio
async def test_finish_scan_refuses_while_an_enumerated_inventory_is_undrained(
    _report_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    _record_open("GitLab public projects (118)")

    result = await _finish(coordinator)

    assert result["scan_completed"] is False
    assert "GitLab public projects (118)" in json.dumps(result["unresolved_surfaces"])
    # Refused means refused: nothing was persisted as a finished scan.
    assert not _report_state.scan_results


@pytest.mark.asyncio
async def test_a_justification_lets_a_genuinely_blocked_scan_finish(
    _report_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    _record_open("GitLab public projects (118)")

    result = await _finish(
        coordinator,
        unresolved_justification="The git host went offline mid-scan; clones fail.",
    )

    assert result["scan_completed"] is True
    assert (
        _report_state.scan_results["unresolved_justification"]
        == "The git host went offline mid-scan; clones fail."
    )


@pytest.mark.asyncio
async def test_a_reconciled_scan_finishes_without_a_justification(
    _report_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    _record("SQL injection")

    result = await _finish(coordinator)

    assert result["scan_completed"] is True
    assert "unresolved_justification" not in _report_state.scan_results


@pytest.mark.asyncio
async def test_a_finish_held_for_open_goals_writes_nothing_and_says_what_is_missing(
    _report_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    _record("SQL injection")
    _record("cross-site scripting")
    run_dir = _report_state.get_run_dir()
    finish_gate.hold(run_dir, pid=os.getpid())

    async def goal_check() -> None:
        while (request := finish_gate.pending_request(run_dir)) is None:
            await asyncio.sleep(0.01)
        finish_gate.decide(run_dir, request["id"], finish=False, message="OPEN GOAL: drain repos")

    checker = asyncio.create_task(goal_check())
    result = await _finish(coordinator)
    await checker

    assert result == {"success": False, "scan_completed": False, "error": "OPEN GOAL: drain repos"}
    assert not _report_state.scan_results
    assert (await coordinator.snapshot())["statuses"]["root"] != "completed"

    # Once the goals let it go, the same call finishes as before.
    finish_gate.release(run_dir)
    assert (await _finish(coordinator))["scan_completed"] is True
