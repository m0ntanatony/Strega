"""A bench build needs room before it starts, not after it has filled the disk.

A bench is two source trees, two installs and a consumer app, in a workspace
volume that lives until the run is deleted -- where a service hunt only pulls an
image. So it is held to a floor of its own, and refused before anything is
fetched.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from strix.interface.web.lab_projects import LabError, bench_min_free_bytes, min_free_bytes
from tests import test_lab
from tests.test_lab import _add_project, _commit, _LabWeb


#: pytest looks a fixture up by name in the test module, so the lab's own
#: fixtures are re-bound here rather than rebuilt.
lab_web = test_lab.lab_web
upstream = test_lab.upstream


if TYPE_CHECKING:
    from pathlib import Path

GIB = 1024**3
#: Higher than any disk this runs on, so the floor is what refuses the launch.
NO_ROOM = "100000"


def test_the_bench_floor_is_higher_than_the_ordinary_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "5")
    monkeypatch.delenv("STRIX_LAB_BENCH_MIN_FREE_GB", raising=False)
    assert min_free_bytes() == 5 * GIB
    assert bench_min_free_bytes() == 20 * GIB


def test_the_bench_floor_never_drops_below_the_ordinary_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "50")
    monkeypatch.setenv("STRIX_LAB_BENCH_MIN_FREE_GB", "10")
    assert bench_min_free_bytes() == 50 * GIB


def test_a_setting_that_is_not_a_number_leaves_the_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "0")
    monkeypatch.setenv("STRIX_LAB_BENCH_MIN_FREE_GB", "plenty")
    assert bench_min_free_bytes() == 20 * GIB


def test_a_bench_hunt_is_refused_when_the_disk_is_low(
    lab_web: _LabWeb,
    upstream: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, state, _ = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, "Fix path traversal")
    pid = _add_project(client, upstream)
    assert client.post("/api/lab/projects/update", {"id": pid, "software": "library"})[0] == 200
    monkeypatch.setenv("STRIX_LAB_BENCH_MIN_FREE_GB", NO_ROOM)

    with pytest.raises(LabError, match="disk"):
        state.lab.launch_one_day(pid, {"fix": fix, "max_budget_usd": 3})

    assert not list(state.jobs.jobs_dir.glob("*.json")), "nothing was started"


def test_a_service_hunt_is_not_held_to_the_bench_floor(
    lab_web: _LabWeb,
    upstream: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, state, _ = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, "Fix path traversal")
    pid = _add_project(client, upstream)
    monkeypatch.setenv("STRIX_LAB_BENCH_MIN_FREE_GB", NO_ROOM)

    run = state.lab.launch_one_day(pid, {"fix": fix, "max_budget_usd": 3})

    assert state.jobs.read_job(run) is not None
