"""What broke, or waits on the operator, reaches the Overview's "Needs you"."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import attention
from strix.interface.web.attention import Attention


if TYPE_CHECKING:
    from pathlib import Path


NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)


def _ago(**delta: float) -> str:
    return (NOW - timedelta(**delta)).isoformat(timespec="seconds")


class _Jobs:
    def __init__(self) -> None:
        self.pending: list[dict[str, Any]] = []

    def pending_jobs(self) -> list[dict[str, Any]]:
        return self.pending


class _Hunts:
    def __init__(self) -> None:
        self.hunts: list[dict[str, Any]] = []

    def all(self) -> list[dict[str, Any]]:
        return self.hunts


class _State:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.runs: list[dict[str, Any]] = []
        self.jobs = _Jobs()
        self.hunts = _Hunts()

    def runs_payload(self) -> dict[str, Any]:
        return {"runs": self.runs}

    def resolve_run(self, name: str) -> Path | None:
        return self.data_dir / name


def _run(name: str, **fields: Any) -> dict[str, Any]:
    return {
        "name": name,
        "title": fields.pop("title", name),
        "active": False,
        "status": "completed",
        "start_time": _ago(hours=5),
        "end_time": _ago(hours=4),
        "goals": None,
        **fields,
    }


@pytest.fixture
def state(tmp_path: Path) -> _State:
    return _State(tmp_path)


def test_a_quiet_instance_needs_nothing(state: _State) -> None:
    state.runs = [_run("fine")]
    assert Attention(state).items(now=NOW) == []


def test_a_scan_that_crashed_overnight_is_named_with_its_reason(state: _State) -> None:
    state.runs = [
        _run(
            "bounty",
            title="Acme bounty",
            status="interrupted",
            resumable=True,
            stop_reason={"title": "The model provider refused", "detail": "rate limited"},
        )
    ]

    (item,) = Attention(state).items(now=NOW)

    assert item["title"] == "Acme bounty stopped unexpectedly"
    assert "rate limited" in item["detail"]
    assert item["run"] == "bounty" and item["resumable"] is True
    assert item["action"] == "run"


def test_old_failures_drop_off(state: _State) -> None:
    state.runs = [_run("old", status="failed", end_time=_ago(days=30), start_time=_ago(days=30))]
    assert Attention(state).items(now=NOW) == []


def test_a_scan_that_gave_up_with_goals_open(state: _State) -> None:
    """It says "completed"; it did not do what it was asked."""
    state.runs = [
        _run("goals", goals={"state": "stopped", "total": 3, "met": 1, "progress": "2 left"})
    ]

    (item,) = Attention(state).items(now=NOW)

    assert item["kind"] == "goals_open"
    assert item["title"] == "goals stopped with 2 goals open"
    assert item["resumable"] is True


def test_a_scan_that_never_started(state: _State) -> None:
    state.jobs.pending = [
        {"name": "j1", "title": "Lab 0-day", "state": "failed", "active": False,
         "started_at": _ago(hours=1), "error": "docker: no space left on device"},
        {"name": "j2", "state": "stopped", "active": False, "started_at": _ago(hours=1)},
    ]  # fmt: skip

    (item,) = Attention(state).items(now=NOW)

    assert item["kind"] == "start_failed"
    assert "no space left" in item["detail"]


def test_a_failed_reproduction(state: _State) -> None:
    state.hunts.hunts = [
        {"cve": "CVE-2026-1234", "state": "failed", "updated_at": _ago(hours=2),
         "error": "The setup agent could not bring the app up."},
        {"cve": "CVE-2026-9999", "state": "running", "updated_at": _ago(hours=2)},
    ]  # fmt: skip

    (item,) = Attention(state).items(now=NOW)

    assert item["cve"] == "CVE-2026-1234" and item["action"] == "cve"


def test_a_scan_waiting_on_an_approval(state: _State, monkeypatch: pytest.MonkeyPatch) -> None:
    state.runs = [_run("live", active=True, status="running")]

    def control(run_dir: Path, path: str, **_: Any) -> dict[str, Any]:
        assert path == "/approvals" and run_dir.name == "live"
        return {"pending": [{"approval_id": "a1", "summary": "Run nmap on 10.0.0.0/24"}]}

    monkeypatch.setattr(attention, "call_control", control)

    (item,) = Attention(state).items(now=NOW)

    assert item["kind"] == "approval"
    assert "nmap" in item["detail"]


def test_a_scan_that_cannot_be_reached_is_not_an_error(
    state: _State, monkeypatch: pytest.MonkeyPatch
) -> None:
    state.runs = [_run("live", active=True, status="running")]

    def down(*_: Any, **__: Any) -> dict[str, Any]:
        raise attention.ControlUnavailableError("gone")

    monkeypatch.setattr(attention, "call_control", down)
    assert Attention(state).items(now=NOW) == []


def test_dismissed_stays_away_until_it_happens_again(state: _State) -> None:
    state.runs = [_run("r", status="failed", end_time=_ago(hours=3))]
    watch = Attention(state)
    (item,) = watch.items(now=NOW)

    watch.dismissed.add(item["key"], now=NOW)
    assert watch.items(now=NOW) == []

    # Resumed, and failed again: a new failure, so it is back.
    state.runs = [_run("r", status="failed", end_time=_ago(minutes=5))]
    assert len(watch.items(now=NOW)) == 1


def test_many_failures_fold_into_one_line(state: _State) -> None:
    state.runs = [
        _run(f"r{i}", status="failed", end_time=_ago(hours=i + 1)) for i in range(7)
    ]

    items = Attention(state).items(now=NOW)

    assert len(items) == attention._MAX_EACH
    assert items[0]["run"] == "r0", "newest first"
    assert items[-1]["title"] == "4 more scans failed"


def test_one_broken_source_does_not_blank_the_rest(state: _State) -> None:
    state.hunts.hunts = [{"cve": "CVE-2026-1", "state": "failed", "updated_at": _ago(hours=1)}]

    def broken() -> dict[str, Any]:
        raise RuntimeError("boom")

    state.runs_payload = broken  # type: ignore[method-assign]

    assert [i["kind"] for i in Attention(state).items(now=NOW)] == ["hunt_failed"]
