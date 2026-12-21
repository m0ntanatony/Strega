"""A hunt on a library or a local binary builds a bench instead of reading code.

Every test here goes through a real launch (the ``lab_web`` fixture), because
the thing being checked is what the agent is handed: the instruction text and
the skills on the run's request, not a string a helper happened to return.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import lab as lab_module
from tests import test_lab
from tests.test_lab import _add_project, _commit, _LabWeb


#: pytest looks a fixture up by name in the test module, so the lab's own
#: fixtures are re-bound here rather than rebuilt.
lab_web = test_lab.lab_web
upstream = test_lab.upstream


if TYPE_CHECKING:
    from pathlib import Path

    from strix.interface.web.server import WebState
    from tests.test_web import Client

FIX_MESSAGE = "Fix path traversal"


@pytest.fixture(autouse=True)
def _room_for_a_bench(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests are about what the agent is told, not about the disk.

    A bench launch is held to ``STRIX_LAB_BENCH_MIN_FREE_GB`` (20 GB by
    default), which a build host is often under; ``tests/test_bench_disk.py``
    is what covers that floor.
    """
    monkeypatch.setenv("STRIX_LAB_BENCH_MIN_FREE_GB", "0")


def _project(client: Client, repo: Path, software: str, **deploy: Any) -> str:
    pid = _add_project(client, repo, **deploy)
    status, payload = client.post("/api/lab/projects/update", {"id": pid, "software": software})
    assert status == 200, payload
    assert payload["project"]["software"] == software
    return pid


def _request(client: Client, state: WebState, pid: str, **body: Any) -> dict[str, Any]:
    """Launch a hunt and return the request the run was reserved with."""
    status, payload = client.post("/api/lab/launch", {"id": pid, **body})
    assert status == 200, payload
    job = state.jobs.read_job(payload["run"])
    assert job is not None
    return dict(job["request"])


def _one_day(client: Client, state: WebState, pid: str, fix: str) -> dict[str, Any]:
    return _request(client, state, pid, kind="one_day", fix=fix, max_budget_usd=3)


def test_a_service_hunt_is_unchanged(lab_web: _LabWeb, upstream: Path) -> None:
    client, state, _ = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, FIX_MESSAGE)
    pid = _project(client, upstream, "service")

    request = _one_day(client, state, pid, fix)

    assert "not deployed (source only)" in request["instruction"]
    assert "bench/build.sh" not in request["instruction"]
    assert "bench" not in request["skills"]


def test_a_library_hunt_is_told_to_build_the_bench(lab_web: _LabWeb, upstream: Path) -> None:
    client, state, _ = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, FIX_MESSAGE)
    pid = _project(client, upstream, "library")

    instruction = _one_day(client, state, pid, fix)["instruction"]

    assert "bench/build.sh" in instruction
    assert "consumer app" in instruction
    assert "/opt/bench/vuln" in instruction and "/opt/bench/fixed" in instruction
    assert "not deployed (source only)" not in instruction


def test_a_local_hunt_is_told_about_the_victim_user(lab_web: _LabWeb, upstream: Path) -> None:
    client, state, _ = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, FIX_MESSAGE)
    pid = _project(client, upstream, "local")

    instruction = _one_day(client, state, pid, fix)["instruction"]

    assert "victim" in instruction
    assert "strix-proof-" in instruction
    assert "passwordless sudo" in instruction
    assert "consumer app" not in instruction, "a local binary has no page"
    assert "not deployed (source only)" not in instruction


def test_a_bench_hunt_carries_the_bench_skill(lab_web: _LabWeb, upstream: Path) -> None:
    client, state, _ = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, FIX_MESSAGE)
    pid = _project(client, upstream, "library")

    skills = _one_day(client, state, pid, fix)["skills"]

    assert "bench" in skills
    assert "research/one_day" in skills, "the bench is an extra, not a replacement"


def test_a_service_hunt_does_not_carry_it(lab_web: _LabWeb, upstream: Path) -> None:
    client, state, _ = lab_web
    pid = _project(
        client, upstream, "service", mode="compose", compose_file="docker-compose.yml",
        entry_service="web", port=80,
    )  # fmt: skip

    skills = _request(client, state, pid, kind="zero_day", max_budget_usd=3)["skills"]

    assert "bench" not in skills


def test_a_zero_day_on_a_library_also_gets_the_bench(lab_web: _LabWeb, upstream: Path) -> None:
    client, state, _ = lab_web
    pid = _project(client, upstream, "library")

    request = _request(client, state, pid, kind="zero_day", max_budget_usd=3)

    assert "bench/build.sh" in request["instruction"]
    assert "consumer app" in request["instruction"]
    assert "bench" in request["skills"]


def test_the_watchers_silent_fix_hunt_gets_one_too(lab_web: _LabWeb, upstream: Path) -> None:
    """``launch_silent_fix`` builds its text with ``one_day_instruction``."""
    client, state, _ = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, FIX_MESSAGE)
    pid = _project(client, upstream, "library")

    run = state.lab.launch_silent_fix(pid, {"sha": fix}, {"max_budget_usd": 3})
    job = state.jobs.read_job(run)
    assert job is not None

    assert "bench/build.sh" in job["request"]["instruction"]
    assert "bench" in job["request"]["skills"]


def test_the_skill_constants_are_not_mutated(lab_web: _LabWeb, upstream: Path) -> None:
    """A bench launch appends to its own list, not to the list every run shares."""
    client, state, _ = lab_web
    one_day_before = list(lab_module.ONE_DAY_SKILLS)
    zero_day_before = list(lab_module.ZERO_DAY_SKILLS)
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, FIX_MESSAGE)
    pid = _project(client, upstream, "library")

    assert "bench" in _one_day(client, state, pid, fix)["skills"]
    assert "bench" in _request(client, state, pid, kind="zero_day", max_budget_usd=3)["skills"]

    assert one_day_before == lab_module.ONE_DAY_SKILLS
    assert zero_day_before == lab_module.ZERO_DAY_SKILLS
