"""A scan that died of a model-server outage is picked back up by itself."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web.jobs import LaunchError
from strix.interface.web.revive import DELAYS, Reviver, transient_reason


if TYPE_CHECKING:
    from pathlib import Path


class _Jobs:
    def __init__(self, root: Path) -> None:
        self.runs_dir = root / "strix_runs"
        self.logs = root / "logs"
        self.logs.mkdir(parents=True)
        self.jobs: dict[str, dict[str, Any]] = {}
        self.active: set[str] = set()
        self.resumed: list[str] = []
        self.notes: list[str] = []
        self.exit_hooks: list[Any] = []
        self.refuse = False

    def read_job(self, name: str) -> dict[str, Any] | None:
        return self.jobs.get(name)

    def log_path(self, name: str) -> Path:
        return self.logs / f"{name}.log"

    def is_active(self, name: str) -> bool:
        return name in self.active

    def resume(self, name: str) -> None:
        if self.refuse:
            raise LaunchError("Unknown run.")
        self.resumed.append(name)

    def note(self, name: str, message: str) -> None:
        self.notes.append(f"{name}: {message}")


class _Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def _died(jobs: _Jobs, name: str, log: str, *, status: str = "failed", **coverage: Any) -> None:
    run_dir = jobs.runs_dir / name
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run.json").write_text(json.dumps({"status": status}), encoding="utf-8")
    if coverage:
        (run_dir / "coverage.json").write_text(
            json.dumps({"completeness": coverage}), encoding="utf-8"
        )
    jobs.log_path(name).write_text(log, encoding="utf-8")
    jobs.jobs[name] = {"state": "failed"}


@pytest.fixture
def setup(tmp_path: Path) -> tuple[_Jobs, Reviver, _Clock]:
    jobs = _Jobs(tmp_path)
    clock = _Clock()
    return jobs, Reviver(tmp_path, jobs, clock=clock), clock  # type: ignore[arg-type]


def test_a_model_server_outage_is_waited_out(setup: tuple[_Jobs, Reviver, _Clock]) -> None:
    jobs, reviver, clock = setup
    _died(jobs, "r", "...\nlitellm.APIConnectionError: Connection refused\n")

    reviver.on_scan_exit("r")
    assert reviver.tick() == [], "not at once: the server is still down"

    clock.now += DELAYS[0]
    assert reviver.tick() == ["r"]
    assert jobs.resumed == ["r"]
    assert any("resuming it in 2 min" in n for n in jobs.notes)


def test_a_rate_limit_written_by_the_engine_counts(tmp_path: Path) -> None:
    run_dir = tmp_path / "r"
    run_dir.mkdir()
    (run_dir / "run.json").write_text('{"status": "stopped"}')
    (run_dir / "coverage.json").write_text('{"completeness": {"exit_reason": "rate_limited"}}')
    assert "rate-limited" in transient_reason(run_dir, tmp_path / "missing.log")


@pytest.mark.parametrize(
    ("log", "status"),
    [
        ("Traceback ... KeyError: 'x'\n", "failed"),  # a real bug: not ours to retry
        ("litellm.APIConnectionError: refused\n", "completed"),  # recovered and finished
        ("APIConnectionError early on\n" + "fine\n" * 3000, "failed"),  # long recovered
    ],
)
def test_what_is_not_transient_is_left_alone(
    setup: tuple[_Jobs, Reviver, _Clock], log: str, status: str
) -> None:
    jobs, reviver, clock = setup
    _died(jobs, "r", log, status=status)

    reviver.on_scan_exit("r")
    clock.now += 10_000

    assert reviver.tick() == []


def test_the_operators_stop_is_respected(setup: tuple[_Jobs, Reviver, _Clock]) -> None:
    jobs, reviver, clock = setup
    _died(jobs, "r", "RateLimitError\n")
    jobs.jobs["r"]["state"] = "stopped"

    reviver.on_scan_exit("r")
    clock.now += 10_000

    assert reviver.tick() == []


def test_goals_that_will_resume_it_win(setup: tuple[_Jobs, Reviver, _Clock]) -> None:
    jobs, reviver, clock = setup
    _died(jobs, "r", "RateLimitError\n")
    reviver.goals_pending = lambda run: run == "r"

    reviver.on_scan_exit("r")
    clock.now += 10_000

    assert reviver.tick() == []


def test_it_gives_up_after_three_in_a_day(setup: tuple[_Jobs, Reviver, _Clock]) -> None:
    jobs, reviver, clock = setup
    for delay in DELAYS:
        _died(jobs, "r", "ReadTimeout\n")
        reviver.on_scan_exit("r")
        clock.now += delay
        assert reviver.tick() == ["r"]

    _died(jobs, "r", "ReadTimeout\n")
    reviver.on_scan_exit("r")
    clock.now += 10_000

    assert reviver.tick() == []
    assert reviver.read()["r"]["gave_up"] is True
    assert any("Not resuming again" in n for n in jobs.notes)


def test_the_monthly_limit_postpones_it(setup: tuple[_Jobs, Reviver, _Clock]) -> None:
    jobs, reviver, clock = setup
    _died(jobs, "r", "ServiceUnavailableError\n")
    reviver.on_scan_exit("r")
    reviver.blocked = lambda: "limit reached"
    clock.now += DELAYS[0]

    assert reviver.tick() == []
    assert reviver.pending("r") is not None, "still owed, later"


def test_a_run_resumed_by_hand_meanwhile_is_not_resumed_twice(
    setup: tuple[_Jobs, Reviver, _Clock],
) -> None:
    jobs, reviver, clock = setup
    _died(jobs, "r", "ReadTimeout\n")
    reviver.on_scan_exit("r")
    jobs.active.add("r")
    clock.now += DELAYS[0]

    assert reviver.tick() == []
    assert reviver.pending("r") is None


def test_a_run_that_cannot_be_resumed_is_dropped(setup: tuple[_Jobs, Reviver, _Clock]) -> None:
    jobs, reviver, clock = setup
    _died(jobs, "r", "ReadTimeout\n")
    reviver.on_scan_exit("r")
    jobs.refuse = True
    clock.now += DELAYS[0]

    assert reviver.tick() == []
    assert reviver.pending("r") is None
