"""The reaper: deployments nobody is using, taken down again.

What matters here is what it refuses to touch. Taking down an app a run is
using breaks the run; taking down an app the operator is looking at wastes
their afternoon. Everything else is room on a disk that another scan needs.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import lab_reaper, lab_watch
from strix.interface.web.lab_reaper import Reaper


if TYPE_CHECKING:
    from pathlib import Path


class _Projects:
    def __init__(self, tmp_path: Path) -> None:
        self.trees_dir = tmp_path
        self.records: list[dict[str, Any]] = []

    def all(self) -> list[dict[str, Any]]:
        return self.records


class _Deployer:
    def __init__(self) -> None:
        self.torn: list[tuple[str, str]] = []
        self.fails: set[tuple[str, str]] = set()

    def teardown(self, project_id: str, slot: str, *, keep_tree: bool = False) -> None:
        _ = keep_tree
        if (project_id, slot) in self.fails:
            msg = "docker said no"
            raise OSError(msg)
        self.torn.append((project_id, slot))


class _Lab:
    def __init__(self, tmp_path: Path) -> None:
        self.projects = _Projects(tmp_path)
        self.deployer = _Deployer()
        self.users: dict[tuple[str, str], list[str]] = {}

    def slot_users(self, project_id: str, slot: str, *, exclude: str | None = None) -> list[str]:
        _ = exclude
        return self.users.get((project_id, slot), [])


@pytest.fixture
def lab(tmp_path: Path) -> _Lab:
    return _Lab(tmp_path)


@pytest.fixture(autouse=True)
def _room_to_spare(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test here depends on how full the machine running it is.

    Two of them start from "there is room", and one of those goes on to fill
    the disk itself. Reading the real free space made both fail on a nearly
    full machine, and the usual way round that for this suite
    (``STRIX_LAB_MIN_FREE_GB=0``) broke the one that fills it: nothing is
    below a floor of zero.
    """
    floor = 5 * 1024**3
    monkeypatch.setattr(lab_reaper, "min_free_bytes", lambda: floor)
    monkeypatch.setattr(
        lab_reaper, "disk_free", lambda _path: floor * lab_reaper.PRESSED_MARGIN + 1
    )


NOW = datetime(2026, 12, 15, 12, tzinfo=UTC)


def _project(
    *, slot: str = "target", state: str = "up", **deployment: Any
) -> dict[str, Any]:
    entry = {"slot": slot, "state": state, **deployment}
    return {"id": "p1", "name": "geoserver", "deployments": {slot: entry}}


def _reaper(lab: _Lab) -> Reaper:
    return Reaper(lab)  # type: ignore[arg-type]


def test_an_app_a_run_is_using_is_never_taken_down(lab: _Lab) -> None:
    """Age is irrelevant while somebody needs it."""
    lab.projects.records = [_project(started_at=(NOW - timedelta(days=9)).isoformat())]
    lab.users[("p1", "target")] = ["geoserver-1day"]

    swept = _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == []
    assert swept.kept == 1


def test_an_app_the_operator_pinned_is_never_taken_down(lab: _Lab) -> None:
    lab.projects.records = [
        _project(started_at=(NOW - timedelta(days=9)).isoformat(), keep=True)
    ]

    _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == []


def test_an_idle_app_goes(lab: _Lab) -> None:
    lab.projects.records = [
        _project(started_at=(NOW - timedelta(hours=lab_reaper.IDLE_HOURS + 1)).isoformat())
    ]

    swept = _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == [("p1", "target")]
    assert swept.taken_down[0].reason.startswith("idle for")
    assert swept.taken_down[0].project_name == "geoserver"


def test_an_app_that_has_only_just_stopped_being_used_is_left_alone(lab: _Lab) -> None:
    """Coming back from lunch should not mean deploying it again."""
    lab.projects.records = [
        _project(
            started_at=(NOW - timedelta(days=2)).isoformat(),
            used_at=(NOW - timedelta(minutes=20)).isoformat(),
        )
    ]

    _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == [], "used_at is what counts, not when it came up"


def test_a_deploy_still_in_flight_is_left_alone(lab: _Lab) -> None:
    lab.projects.records = [
        _project(state="deploying", started_at=(NOW - timedelta(minutes=4)).isoformat())
    ]

    _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == []


def test_a_deploy_that_never_finished_is_cleaned_up(lab: _Lab) -> None:
    """An hour of "deploying" means the process doing it is gone."""
    lab.projects.records = [
        _project(
            state="deploying",
            started_at=(NOW - timedelta(hours=lab_reaper.STUCK_HOURS + 0.5)).isoformat(),
        )
    ]

    swept = _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == [("p1", "target")]
    assert swept.taken_down[0].reason == "the deploy never finished"


def test_a_deployment_already_down_is_not_torn_down_again(lab: _Lab) -> None:
    lab.projects.records = [
        _project(state="down", started_at=(NOW - timedelta(days=4)).isoformat())
    ]

    _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == []


def test_a_record_with_no_timestamp_is_treated_as_old(lab: _Lab) -> None:
    """A record from before this existed should not be immortal."""
    lab.projects.records = [_project()]

    _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == [("p1", "target")]


def test_a_full_disk_shortens_the_grace(
    lab: _Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Idle for 20 minutes is fine, until the next scan has nowhere to run."""
    lab.projects.records = [
        _project(used_at=(NOW - timedelta(minutes=lab_reaper.PRESSED_MINUTES + 5)).isoformat())
    ]
    assert _reaper(lab)._pressed() is False
    _reaper(lab).sweep(now=NOW)
    assert lab.deployer.torn == [], "room to spare: leave it up"

    monkeypatch.setattr(lab_reaper, "disk_free", lambda _path: 1 * 1024**3)
    swept = _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == [("p1", "target")]
    assert "the disk is full" in swept.taken_down[0].reason


def test_one_that_will_not_go_does_not_stop_the_others(lab: _Lab) -> None:
    old = (NOW - timedelta(days=3)).isoformat()
    lab.projects.records = [
        {
            "id": "p1",
            "name": "geoserver",
            "deployments": {
                "target": {"state": "up", "started_at": old},
                "patched": {"state": "up", "started_at": old},
            },
        }
    ]
    lab.deployer.fails.add(("p1", "target"))

    swept = _reaper(lab).sweep(now=NOW)

    assert lab.deployer.torn == [("p1", "patched")]
    assert swept.failed == ["geoserver/target: docker said no"]
    assert len(swept.taken_down) == 1


def test_the_sweep_can_be_read_back(lab: _Lab) -> None:
    lab.projects.records = [_project(started_at=(NOW - timedelta(days=1)).isoformat())]

    payload = _reaper(lab).sweep(now=NOW).as_dict()

    assert payload["at"] == NOW.isoformat(timespec="seconds")
    assert payload["taken_down"][0]["name"] == "geoserver"
    assert payload["taken_down"][0]["slot"] == "target"
    assert payload["failed"] == []


def test_nothing_is_ever_started() -> None:
    """The reaper only takes things down -- bringing an app up is a decision."""
    assert not hasattr(Reaper, "deploy")
    assert not any(name.startswith(("start", "deploy", "bring")) for name in vars(Reaper))


def test_the_watcher_sweeps_but_not_on_every_tick(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sweep walks every project: once a tick would be wasteful."""
    lab = _Lab(tmp_path)
    lab.projects.records = [_project(started_at=(NOW - timedelta(days=2)).isoformat())]
    lab.jobs = None  # type: ignore[attr-defined]
    monkeypatch.setattr(lab_watch, "Ledger", lambda _jobs: None)
    watcher = lab_watch.Watcher(lab)  # type: ignore[arg-type]

    watcher.tick(now=NOW)
    assert lab.deployer.torn == [("p1", "target")]
    assert watcher.last_sweep is not None

    # A minute later there is nothing new to find and nothing is walked again.
    lab.projects.records = [_project(started_at=(NOW - timedelta(days=2)).isoformat())]
    watcher.tick(now=NOW + timedelta(minutes=1))
    assert lab.deployer.torn == [("p1", "target")], "swept again too soon"

    watcher.tick(now=NOW + timedelta(minutes=lab_watch.SWEEP_MINUTES + 1))
    assert len(lab.deployer.torn) == 2
