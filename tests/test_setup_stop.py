"""Stopping the setup agent.

The project page offers Stop while a project's record says ``running``, and
Stop has to make that record say otherwise -- whatever the agent is doing, and
whether or not anything is running under it at all. A server restart loses the
thread and leaves the record as it was, which made the page say "working" for
good and offered no way out: Stop returned without writing anything.
"""

from __future__ import annotations

import json
import sys
import threading
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web.jobs import JobManager
from strix.interface.web.lab import Lab
from strix.interface.web.lab_projects import LabError
from tests import test_lab
from tests.test_lab import FakeDocker, _wait
from tests.test_lab_versions import COMPOSE, _product, _script


if TYPE_CHECKING:
    from pathlib import Path

    from tests.test_lab import _LabWeb


#: The lab, its server and its fake Docker, as ``test_lab`` builds them.
lab_web = test_lab.lab_web

DEPLOY = json.dumps({"action": "deploy", "entry_service": "acme", "port": 8080})


def _version(lab: Any, pid: str, tmp_path: Path) -> dict[str, Any]:
    """The vendor's installer, as version 4.1.0 of ``pid``."""
    return lab.projects.adopt_dist(pid, "install.sh", _script(tmp_path), version="4.1.0")


def _deploys(_system: str, _messages: list[dict[str, str]]) -> str:
    return DEPLOY + "\n```yaml\n" + COMPOSE + "```"


# -- nothing running under it ---------------------------------------------------------


def test_stop_ends_a_run_that_nobody_is_running(lab_web: _LabWeb) -> None:
    """What a server restart leaves: the record says running, the thread died with it."""
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]
    state.lab.setup._state(pid, state="running", ref="4.1.0", sha="0" * 40, attempts=2)

    status, payload = client.post("/api/lab/setup/stop", {"id": pid})

    assert status == 200, payload
    _, page = client.get(f"/api/lab/project?id={pid}")
    assert page["project"]["setup"]["state"] == "stopped", "the page reads this to offer Stop"
    assert client.get(f"/api/lab/setup?id={pid}")[1]["state"] == "stopped"


def test_a_server_restart_does_not_leave_the_page_saying_working(lab_web: _LabWeb) -> None:
    """Coming back up over the same data, as the server does after an update."""
    _, state, _ = lab_web
    pid = _product(state.lab)["id"]
    state.lab.setup._state(pid, state="running", ref="4.1.0", sha="0" * 40, attempts=1)

    jobs = JobManager(state.data_dir, strix_command=[sys.executable, "-c", "pass"])
    try:
        again = Lab(
            state.data_dir,
            jobs,
            runner=FakeDocker(),
            allow_local_repos=True,
            advisory_fetch=lambda _: None,
        )
    finally:
        jobs.shutdown()

    setup = again.projects.require(pid)["setup"]
    assert setup["state"] == "failed", "not working: nothing is"
    assert "restarted" in setup["error"]
    again.setup.stop(pid)
    assert again.projects.require(pid)["setup"]["state"] == "failed", "Stop changes nothing then"


# -- waiting on the model -------------------------------------------------------------


def test_stop_does_not_wait_for_the_model_to_answer(lab_web: _LabWeb, tmp_path: Path) -> None:
    """A slow model is no reason for Stop to be refused, or for Generate to be refused after it."""
    _, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    asked, release = threading.Event(), threading.Event()

    def slow(_system: str, _messages: list[dict[str, str]]) -> str:
        asked.set()
        release.wait(30)
        return '{"action": "give_up", "reason": "too late"}'

    lab.setup._ask = slow
    lab.setup.start(pid, {"ref": record["id"]})
    assert asked.wait(10), "the model was never asked"

    lab.setup.stop(pid)

    _wait(lambda: not lab.setup.running(pid), timeout=5)
    assert lab.setup.status(pid)["state"] == "stopped"
    # So it can be started again at once, and that run is the one that counts.
    lab.setup._ask = _deploys
    lab.setup.start(pid, {"ref": record["id"]})
    release.set()
    lab.setup.wait(pid, 30)

    assert lab.setup.status(pid)["state"] == "done"
    assert lab.projects.require(pid)["deploy"]["recipe"]["verified"] is True


def test_a_run_that_is_working_is_not_started_twice(lab_web: _LabWeb, tmp_path: Path) -> None:
    _, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    asked, release = threading.Event(), threading.Event()

    def slow(_system: str, _messages: list[dict[str, str]]) -> str:
        asked.set()
        release.wait(30)
        return '{"action": "give_up", "reason": "too late"}'

    lab.setup._ask = slow
    lab.setup.start(pid, {"ref": record["id"]})
    assert asked.wait(10)
    try:
        with pytest.raises(LabError, match="already working"):
            lab.setup.start(pid, {"ref": record["id"]})
    finally:
        release.set()
        lab.setup.stop(pid)
        lab.setup.wait(pid, 10)


# -- waiting on the build -------------------------------------------------------------


def test_stop_before_the_build_begins_means_no_build(
    lab_web: _LabWeb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stop asked while the version is still being unpacked, before the build worker exists."""
    _, state, docker = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    real = lab.deployer.deploy

    def deploy(project_id: str, slot: str, sha: str, *, wait: bool = False, **_: Any) -> Any:
        lab.setup.stop(project_id)
        return real(project_id, slot, sha, wait=wait, **_)

    monkeypatch.setattr(lab.deployer, "deploy", deploy)
    lab.setup._ask = _deploys
    lab.setup.start(pid, {"ref": record["id"]})
    lab.setup.wait(pid, 30)

    assert lab.setup.status(pid)["state"] == "stopped"
    assert not [call for call in docker.calls if "up" in call], "nothing was built"
    assert lab.projects.require(pid)["deploy"]["recipe"]["verified"] is not True
