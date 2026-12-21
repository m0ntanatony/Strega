"""The verifier does not take a root claim on trust.

``pentester`` has passwordless sudo, so "I got root" from the agent's own shell
proves nothing, and a proof file left over from an earlier round makes a failed
exploit look like a success. The verify run is told to rule both out before it
accepts anything.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web.lab import Lab
from tests import test_lab
from tests.test_lab import _add_project, _commit, _LabWeb


#: pytest looks a fixture up by name in the test module, so the lab's own
#: fixtures are re-bound here rather than rebuilt.
lab_web = test_lab.lab_web
upstream = test_lab.upstream


if TYPE_CHECKING:
    from pathlib import Path

LOCAL = Lab.bench_verify_block({"software": "local"})
LIBRARY = Lab.bench_verify_block({"software": "library"})


@pytest.fixture(autouse=True)
def _room_for_a_bench(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests are about what the agent is told, not about the disk.

    A bench launch is held to ``STRIX_LAB_BENCH_MIN_FREE_GB`` (20 GB by
    default), which a build host is often under; ``tests/test_bench_disk.py``
    is what covers that floor.
    """
    monkeypatch.setenv("STRIX_LAB_BENCH_MIN_FREE_GB", "0")


def test_a_local_verification_checks_the_victim_cannot_already_be_root() -> None:
    assert "sudo -l -U victim" in LOCAL
    assert "id victim" in LOCAL
    assert "not reproduced" in LOCAL


def test_it_requires_the_proof_file_to_be_absent_first() -> None:
    assert "/root/strix-proof-" in LOCAL
    assert "does not exist before" in LOCAL


def test_it_requires_the_fixed_build_to_resist() -> None:
    assert "/opt/bench/fixed" in LOCAL
    assert "/opt/bench/fixed" in LIBRARY


def test_it_rebuilds_rather_than_trusting_a_sandbox() -> None:
    assert "bench/build.sh" in LOCAL
    assert "bench/build.sh" in LIBRARY


def test_the_local_checks_are_numbered_steps_of_their_own() -> None:
    """Five of them, in the order the design sets out, so none can be skipped."""
    steps = [line for line in LOCAL.splitlines() if line[:2] in {"1.", "2.", "3.", "4.", "5."}]
    assert len(steps) == 5, LOCAL
    assert "bench/build.sh" in steps[0]
    assert "sudo -l -U victim" in steps[1]
    assert "does not exist before" in steps[2]
    assert "victim" in steps[3] and "never from your own shell" in steps[3]
    assert "/opt/bench/fixed" in steps[4]


def test_a_library_verification_fires_at_the_consumer_app_on_both_ports() -> None:
    assert "consumer app" in LIBRARY
    assert "both ports" in LIBRARY
    assert "victim" not in LIBRARY, "a library has no privilege boundary to prove"


def test_a_service_verification_is_unchanged() -> None:
    assert Lab.bench_verify_block({"software": "service"}) == ""
    assert Lab.bench_verify_block({}) == "", "a run recorded before the field existed"


def test_a_verify_run_of_a_local_hunt_is_handed_the_checks(
    lab_web: _LabWeb,
    upstream: Path,
) -> None:
    client, state, _ = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, "Fix path traversal")
    pid = _add_project(client, upstream)
    assert client.post("/api/lab/projects/update", {"id": pid, "software": "local"})[0] == 200
    status, payload = client.post(
        "/api/lab/launch", {"id": pid, "kind": "one_day", "fix": fix, "max_budget_usd": 3}
    )
    assert status == 200, payload
    hunt = payload["run"]
    job = state.jobs.read_job(hunt)
    assert job is not None
    original: dict[str, Any] = job["request"]["lab"]

    verify = state.lab.launch_verify(state.lab.projects.require(pid), original, hunt, {})
    checked = state.jobs.read_job(verify)
    assert checked is not None

    assert "sudo -l -U victim" in checked["request"]["instruction"]
    assert "bench" in checked["request"]["skills"]
