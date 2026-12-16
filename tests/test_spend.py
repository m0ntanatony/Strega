"""The spend ledger and the one monthly limit."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web.spend import (
    ACTIVE,
    ONE_DAY,
    TOKENS,
    USD,
    ZERO_DAY,
    Ledger,
    Limit,
    mode_of,
)


if TYPE_CHECKING:
    from pathlib import Path


class FakeJobs:
    """Enough of ``Jobs`` for the ledger: records on disk and what is running."""

    def __init__(self, data_dir: Path) -> None:
        self.runs_dir = data_dir / "runs"
        self.jobs_dir = data_dir / ".web" / "jobs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.active: set[str] = set()

    def read_job(self, name: str) -> dict[str, Any] | None:
        try:
            return json.loads((self.jobs_dir / f"{name}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def is_active(self, name: str) -> bool:
        return name in self.active


def add_run(
    jobs: FakeJobs,
    name: str,
    *,
    started: datetime,
    cost: float = 0.0,
    tokens: int = 0,
    lab: dict[str, Any] | None = None,
) -> None:
    (jobs.jobs_dir / f"{name}.json").write_text(
        json.dumps({"started_at": started.isoformat(), "request": {"lab": lab} if lab else {}}),
        encoding="utf-8",
    )
    run_dir = jobs.runs_dir / name
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run.json").write_text(
        json.dumps({"llm_usage": {"cost": cost, "total_tokens": tokens}}), encoding="utf-8"
    )


@pytest.fixture
def jobs(tmp_path: Path) -> FakeJobs:
    return FakeJobs(tmp_path)


def test_mode_comes_from_the_lab_marker() -> None:
    assert mode_of(None) == ACTIVE
    assert mode_of({}) == ACTIVE
    assert mode_of({"lab": {"kind": "one_day"}}) == ONE_DAY
    assert mode_of({"lab": {"kind": "watch_diff"}}) == ONE_DAY
    assert mode_of({"lab": {"kind": "zero_day"}}) == ZERO_DAY
    # An unknown lab kind is counted as a hunt: never as free.
    assert mode_of({"lab": {"kind": "something_new"}}) == ZERO_DAY


def test_tally_splits_by_mode(jobs: FakeJobs) -> None:
    now = datetime.now(UTC)
    add_run(jobs, "a", started=now, cost=3.0, tokens=1000)
    add_run(jobs, "b", started=now, cost=2.0, tokens=500, lab={"kind": "zero_day", "project": "p1"})
    add_run(jobs, "c", started=now, cost=1.0, tokens=250, lab={"kind": "one_day", "project": "p1"})

    tally = Ledger(jobs).tally()

    assert tally.total.cost == pytest.approx(6.0)
    assert tally.total.tokens == 1750
    assert tally.by_mode[ACTIVE].cost == pytest.approx(3.0)
    assert tally.by_mode[ZERO_DAY].cost == pytest.approx(2.0)
    assert tally.by_mode[ONE_DAY].tokens == 250


def test_tally_honours_the_window_and_the_project(jobs: FakeJobs) -> None:
    now = datetime.now(UTC)
    add_run(jobs, "old", started=now - timedelta(days=40), cost=99.0)
    add_run(jobs, "p1", started=now, cost=2.0, lab={"kind": "zero_day", "project": "p1"})
    add_run(jobs, "p2", started=now, cost=5.0, lab={"kind": "zero_day", "project": "p2"})
    ledger = Ledger(jobs)

    week = ledger.tally(since=now - timedelta(days=7))
    assert week.total.cost == pytest.approx(7.0)
    assert ledger.tally(project="p1").total.cost == pytest.approx(2.0)
    assert ledger.tally().total.cost == pytest.approx(106.0)


def test_month_to_date_ignores_last_month(jobs: FakeJobs) -> None:
    now = datetime(2026, 12, 15, tzinfo=UTC)
    add_run(jobs, "last-month", started=datetime(2026, 11, 30, tzinfo=UTC), cost=40.0)
    add_run(jobs, "this-month", started=datetime(2026, 12, 1, tzinfo=UTC), cost=4.0)

    assert Ledger(jobs).month_to_date(now=now).total.cost == pytest.approx(4.0)


def test_a_campaigns_runs_all_count(jobs: FakeJobs) -> None:
    """The bug this module exists for: scheduled work used to spend unseen."""
    now = datetime.now(UTC)
    lab = {"kind": "zero_day", "project": "p1"}
    for phase in ("map", "review-1", "review-2", "verify"):
        add_run(jobs, f"campaign-{phase}", started=now, cost=3.0, lab=lab)

    assert Ledger(jobs).tally().total.cost == pytest.approx(12.0)


def test_no_limit_written_means_no_limit(tmp_path: Path, jobs: FakeJobs) -> None:
    """An instance on local models spends nothing; it should not sit idle."""
    now = datetime.now(UTC)
    add_run(jobs, "big", started=now, cost=10_000.0, lab={"kind": "zero_day"})
    limit = Limit(tmp_path)

    assert limit.get() is None
    assert limit.check(Ledger(jobs)) == "", "nothing is refused when nobody set a ceiling"


def test_the_limit_stops_work_once_it_is_reached(tmp_path: Path, jobs: FakeJobs) -> None:
    now = datetime.now(UTC)
    add_run(jobs, "spent", started=now, cost=150.0, lab={"kind": "zero_day"})
    limit = Limit(tmp_path)
    limit.set(150, USD)
    ledger = Ledger(jobs)

    assert limit.check(ledger).startswith("This month's limit is reached")
    limit.set(400, USD)
    assert limit.check(ledger) == ""


def test_the_limit_can_be_set_in_tokens(tmp_path: Path, jobs: FakeJobs) -> None:
    now = datetime.now(UTC)
    # Near-zero dollars, as on a subscription: only the tokens are real.
    add_run(jobs, "sub", started=now, cost=0.0, tokens=2_000_000, lab={"kind": "zero_day"})
    limit = Limit(tmp_path)
    limit.set(1_000_000, TOKENS)

    assert limit.check(Ledger(jobs)).startswith("This month's limit is reached")
    assert "tokens" in limit.check(Ledger(jobs))


def test_the_limit_survives_a_restart_and_can_be_cleared(tmp_path: Path) -> None:
    Limit(tmp_path).set(75.5, USD)
    assert Limit(tmp_path).get() == {"amount": 75.5, "unit": USD}

    Limit(tmp_path).set(None)
    assert Limit(tmp_path).get() is None


def test_a_limit_must_be_a_unit_we_know(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="usd or in tokens"):
        Limit(tmp_path).set(10, "euros")


def test_status_reports_where_the_month_stands(tmp_path: Path, jobs: FakeJobs) -> None:
    now = datetime(2026, 12, 15, tzinfo=UTC)
    add_run(jobs, "a", started=now, cost=34.2, lab={"kind": "zero_day"})
    limit = Limit(tmp_path)
    limit.set(150, USD)

    status = limit.status(Ledger(jobs), now=now)

    assert status["spent"] == pytest.approx(34.2)
    assert status["remaining"] == pytest.approx(115.8)
    assert status["reached"] is False
    assert status["month"]["by_mode"][ZERO_DAY]["runs"] == 1
