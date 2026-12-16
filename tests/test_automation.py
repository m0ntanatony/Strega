"""What the lab may start by itself: the cap, and opt-in auto-approval."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web.automation import Automation


if TYPE_CHECKING:
    from pathlib import Path


class _Jobs:
    def __init__(self) -> None:
        self.active: dict[str, dict[str, Any]] = {}

    def active_jobs(self) -> list[str]:
        return list(self.active)

    def read_job(self, name: str) -> dict[str, Any] | None:
        return self.active.get(name)


class _Scout:
    def __init__(self) -> None:
        self.targets: dict[str, Any] = {"one_day": [], "zero_day": []}
        self.dismissed: list[str] = []

    def read(self) -> dict[str, Any]:
        return self.targets

    def dismiss(self, candidate_id: str) -> None:
        self.dismissed.append(candidate_id)


class _Limit:
    def __init__(self) -> None:
        self.reason = ""

    def check(self, _ledger: Any) -> str:
        return self.reason


class _State:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.jobs = _Jobs()
        self.scout = _Scout()
        self.limit = _Limit()
        self.ledger = object()
        self.approved: list[str] = []
        self.fail = False

    def approve_candidate(self, candidate: dict[str, Any]) -> dict[str, Any]:
        if self.fail:
            raise ValueError("clone timed out")
        self.approved.append(candidate["id"])
        name = f"run-{candidate['id']}"
        self.jobs.active[name] = {"request": {"lab": {"kind": candidate["kind"]}}}
        return {"hunt": {"cve": candidate.get("cve")}}


def _cand(cid: str, *, score: float, kev: bool = True, kind: str = "one_day") -> dict[str, Any]:
    return {"id": cid, "kind": kind, "cve": f"CVE-2026-{cid}", "score": score, "kev": kev}


@pytest.fixture
def state(tmp_path: Path) -> _State:
    return _State(tmp_path)


def test_nothing_is_approved_unless_the_operator_said_so(state: _State) -> None:
    state.scout.targets["one_day"] = [_cand("1", score=200)]
    assert Automation(state).tick() == []
    assert state.approved == []


def test_the_best_above_the_bar_are_approved_up_to_the_daily_quota(state: _State) -> None:
    auto = Automation(state)
    auto.update(
        {
            "max_auto_runs": 0,
            "auto_approve": {"one_day": {"enabled": True, "min_score": 80, "per_day": 2}},
        }
    )
    state.scout.targets["one_day"] = [
        _cand("1", score=120),
        _cand("2", score=90, kev=False),  # KEV only by default
        _cand("3", score=85),
        _cand("4", score=82),
        _cand("5", score=40),
    ]

    auto.tick()
    assert state.approved == ["1", "3"]

    auto.tick()
    assert state.approved == ["1", "3"], "two a day means two a day"

    assert auto.public()["approved_today"]["one_day"] == 2

    auto.update({"auto_approve": {"one_day": {"per_day": 5}}})
    auto.tick()
    assert state.approved == ["1", "3", "4"], "and none of them a second time"


def test_the_cap_holds_automatic_starts_back(state: _State) -> None:
    auto = Automation(state)
    auto.update(
        {"max_auto_runs": 1, "auto_approve": {"one_day": {"enabled": True, "per_day": 5}}}
    )
    state.scout.targets["one_day"] = [_cand("1", score=120), _cand("2", score=120)]

    auto.tick()

    assert state.approved == ["1"], "the first one's run fills the cap"
    assert "cap is 1" in auto.capacity_blocked()


def test_operator_scans_do_not_count_against_the_cap(state: _State) -> None:
    state.jobs.active["bounty"] = {"request": {"targets": ["https://x"]}}
    assert Automation(state).capacity_blocked() == ""


def test_the_monthly_limit_holds_auto_approval_back(state: _State) -> None:
    auto = Automation(state)
    auto.update({"auto_approve": {"one_day": {"enabled": True}}})
    state.scout.targets["one_day"] = [_cand("1", score=120)]
    state.limit.reason = "This month's limit of $50 is reached."

    assert auto.tick() == []


def test_a_failed_approval_is_recorded_and_not_counted(state: _State) -> None:
    auto = Automation(state)
    auto.update({"auto_approve": {"zero_day": {"enabled": True, "min_score": 10}}})
    state.scout.targets["zero_day"] = [_cand("9", score=50, kind="zero_day")]
    state.fail = True

    (entry,) = auto.tick()

    assert entry["ok"] is False and "clone" in entry["error"]
    assert state.scout.dismissed == ["9"], "not tried again on every pass"
    assert auto.public()["approved_today"]["zero_day"] == 0
    assert auto.public()["history"][0]["what"] == "CVE-2026-9"


@pytest.mark.parametrize(
    "changes",
    [
        {"max_auto_runs": -1},
        {"max_auto_runs": "lots"},
        {"auto_approve": {"one_day": {"per_day": 0}}},
    ],
)
def test_bad_settings_are_refused(state: _State, changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Automation(state).update(changes)
