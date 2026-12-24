"""The frontier: the part of a scan's coverage the scan does not get to choose.

These tests describe the failure they exist to prevent — a scan that tested
only what was reachable without credentials, closed every row it had written,
and reported the estate as clean.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from strix.tools.coverage import frontier
from strix.tools.coverage.tools import _record_impl, hydrate_coverage_from_disk
from strix.tools.finish.tool import _open_work, _refuse_open_work


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_GRAPH: dict[str, Any] = {"statuses": {}, "names": {}, "metadata": {}}


@pytest.fixture(autouse=True)
def _fresh(tmp_path: Path) -> Iterator[None]:
    hydrate_coverage_from_disk(tmp_path)
    frontier.hydrate_frontier_from_disk(tmp_path)
    yield
    # What a test seeded must not outlive it. The frontier is module state that
    # finish_scan reads, so cells left here were reported to every later file
    # as open work of its own scans.
    gone = tmp_path / "after"
    hydrate_coverage_from_disk(gone)
    frontier.hydrate_frontier_from_disk(gone)


def _seed_one_host(actors: list[str] | None = None) -> int:
    return frontier.seed(
        ["https://app.example.com"],
        actors=actors or ["anonymous", "user-a"],
        risk_areas=("rce", "sqli"),
    )


def test_the_denominator_comes_from_the_scan_not_the_agent() -> None:
    added = _seed_one_host()
    assert added == 4, "one cell per surface x risk class x actor"

    summary = frontier.summary()
    assert summary["total"] == 4 and summary["open"] == 4
    assert summary["by_actor"]["user-a"] == {"total": 2, "open": 2}


def test_seeding_again_never_erases_work(tmp_path: Path) -> None:
    _seed_one_host()
    frontier.cover(
        "https://app.example.com", "rce", actor="user-a", outcome="no_issue_found",
        evidence="Command injection attempted on every parameter.",
    )  # fmt: skip
    assert frontier.summary()["open"] == 3

    assert _seed_one_host() == 0, "the same cells are not duplicated"
    frontier.hydrate_frontier_from_disk(tmp_path)
    assert frontier.summary()["open"] == 3, "and a resume keeps what was closed"


def test_a_scan_that_never_logged_in_cannot_call_itself_finished() -> None:
    _seed_one_host()
    for risk in ("rce", "sqli"):
        _record_impl(
            surface="https://app.example.com",
            risk_area=risk,
            outcome="no_issue_found",
            evidence="Unauthenticated probing found nothing.",
            agent_id="a1",
            agent_name="recon",
            actor="anonymous",
        )

    open_work = _open_work(_GRAPH)
    assert open_work["untested_total"] == 2
    assert open_work["actors_never_tested"] == ["user-a"]
    refusal = _refuse_open_work(open_work)
    assert refusal["success"] is False
    assert "2 frontier cell(s) still untested" in refusal["error"]
    assert "actors_never_tested" in refusal


def test_the_same_surface_tested_as_two_identities_is_two_tests() -> None:
    _seed_one_host()
    first = _record_impl(
        surface="https://app.example.com", risk_area="sqli", outcome="no_issue_found",
        evidence="No injection anonymously.", agent_id="a1", agent_name="x", actor="anonymous",
    )  # fmt: skip
    second = _record_impl(
        surface="https://app.example.com", risk_area="sqli", outcome="no_issue_found",
        evidence="No injection as user-a either.", agent_id="a1", agent_name="x", actor="user-a",
    )  # fmt: skip

    assert first["success"] is True
    assert second["success"] is True, "the second actor is not a duplicate of the first"
    assert frontier.summary()["states"]["tested"] == 2


def test_a_surface_nobody_predicted_still_counts_as_covered() -> None:
    _seed_one_host()
    _record_impl(
        surface="https://app.example.com/internal/debug", risk_area="lfi",
        outcome="no_issue_found", evidence="Path parameters normalised.",
        agent_id="a1", agent_name="x", actor="anonymous",
    )  # fmt: skip

    cells = {c["surface"] for c in frontier.cells("tested")}
    assert "https://app.example.com/internal/debug" in cells, (
        "the frontier grows with what the scan learns"
    )


def test_needs_follow_up_leaves_the_cell_open() -> None:
    _seed_one_host()
    _record_impl(
        surface="https://app.example.com", risk_area="rce", outcome="needs_follow_up",
        evidence="A command sink is reachable; not finished.", agent_id="a1",
        agent_name="x", actor="anonymous",
    )  # fmt: skip
    assert frontier.summary()["open"] == 4, "parking a surface is not covering it"


def test_a_waiver_needs_a_reason_and_carries_a_name() -> None:
    _seed_one_host()
    cell = frontier.cells("untested")[0]

    assert frontier.waive(cell["cell_id"], "   ", "agent")["success"] is False
    result = frontier.waive(cell["cell_id"], "The component is not deployed here.", "mapper")
    assert result["success"] is True
    assert result["cell"]["waived_by"] == "mapper"
    assert frontier.summary()["states"]["waived"] == 1
    assert cell["cell_id"] not in [c["cell_id"] for c in frontier.open_cells()]


def test_an_agent_that_stops_without_recording_returns_the_work() -> None:
    _seed_one_host()
    claimed = frontier.claim("https://app.example.com", "rce", "user-a", agent="injector")
    assert claimed and frontier.summary()["states"]["running"] == 1

    assert frontier.release("injector") == 1, "finishing is not the same as covering"
    assert frontier.summary()["states"]["untested"] == 4
    assert frontier.summary()["states"]["running"] == 0


def test_work_that_was_recorded_is_not_taken_back() -> None:
    _seed_one_host()
    frontier.claim("https://app.example.com", "rce", "user-a", agent="injector")
    frontier.cover(
        "https://app.example.com", "rce", actor="user-a", outcome="reported",
        evidence="Filed as a finding.", agent="injector",
    )  # fmt: skip

    assert frontier.release("injector") == 0
    assert frontier.summary()["states"]["tested"] == 1


def test_a_code_only_scan_seeds_nothing() -> None:
    targets = [
        {"type": "repository", "details": {"target_repo": "https://github.com/acme/widget"}},
        {"type": "local_code", "details": {"target_path": "/srv/widget"}},
    ]
    assert frontier.surfaces_from_targets(targets) == []
    assert _open_work(_GRAPH) == {}, "the gate behaves as it did before for a code audit"


def test_hosts_and_urls_become_surfaces() -> None:
    targets = [
        {"type": "web_application", "details": {"target_url": "https://app.example.com"}},
        {"type": "ip_address", "details": {"target_ip": "10.0.0.5"}},
        {"type": "repository", "details": {"target_repo": "https://github.com/acme/widget"}},
        "not a dict",
    ]
    assert frontier.surfaces_from_targets(targets) == ["https://app.example.com", "10.0.0.5"]


def test_a_justification_cannot_clear_ground_the_scan_was_handed() -> None:
    """The distinction the gate turns on.

    An agent's own parked row is its account of its own work, and a reason can
    speak for it. A seeded cell is a surface and an identity the scan was set
    up to cover; forty of those cannot be answered by one paragraph.
    """
    _seed_one_host()
    _record_impl(
        surface="https://app.example.com/graphql", risk_area="sqli",
        outcome="needs_follow_up", evidence="Introspection disabled; not finished.",
        agent_id="a1", agent_name="x", actor="anonymous",
    )  # fmt: skip

    observed = [c for c in frontier.open_cells() if c["origin"] == frontier.OBSERVED]
    seeded = frontier.open_cells(origin=frontier.SEEDED)
    assert len(observed) == 1, "the parked surface is the agent's own row"
    assert len(seeded) == 4
    assert all(c["surface"] == "https://app.example.com" for c in seeded)

    open_work = _open_work(_GRAPH)
    assert open_work["untested_total"] == 4, "the gate counts only what the scan was handed"
    assert all(c["surface"] == "https://app.example.com" for c in open_work["untested_cells"])
