"""What the web server does when things go wrong underneath it."""

from __future__ import annotations

import errno
import subprocess
import sys
import time
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import lab_projects, sandbox
from strix.interface.web.jobs import JobManager, LaunchError, LaunchRequest
from strix.interface.web.lab_projects import Projects
from strix.interface.web.server import server_error


if TYPE_CHECKING:
    from pathlib import Path

    from strix.interface.web.server import WebState
    from tests.test_web import Client

from tests.test_web import config_file, fake_scan, web  # noqa: F401 - fixtures


def _wait(predicate: Any, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("condition not met in time")


# -- the server's answers -------------------------------------------------------


def test_a_full_disk_is_said_in_words(
    web: tuple[Client, WebState],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, state = web
    client.login()

    def full(*_: Any, **__: Any) -> Any:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(state.overview, "build", full)
    status, payload = client.get("/api/overview")
    assert status == 507
    assert "disk is full" in payload["error"]
    assert "ref " in payload["error"]


def test_an_unexpected_error_names_itself(
    web: tuple[Client, WebState],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, state = web
    client.login()

    def broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError("the overview went sideways\nsecond line")

    monkeypatch.setattr(state.overview, "build", broken)
    status, payload = client.get("/api/overview")
    assert status == 500
    assert "RuntimeError: the overview went sideways." in payload["error"]
    assert "second line" not in payload["error"]
    # The server is still answering afterwards.
    monkeypatch.undo()
    assert client.get("/api/web/session")[0] == 200


@pytest.mark.parametrize(
    ("exc", "status", "words"),
    [
        (PermissionError(13, "denied", "/data/x.json"), 500, "not allowed to read or write"),
        (TimeoutError(), 504, "did not answer in time"),
        (ValueError(), 500, "ValueError."),
    ],
)
def test_server_errors_are_explained(exc: BaseException, status: int, words: str) -> None:
    code, message = server_error(exc)
    assert int(code) == status
    assert words in message


# -- scans that cannot start or whose end cannot be written ---------------------


def test_a_scan_whose_engine_is_missing_fails_instead_of_hanging(tmp_path: Path) -> None:
    jobs = JobManager(tmp_path, strix_command=[str(tmp_path / "no-such-strix")])
    ended: list[str] = []
    jobs.exit_hooks.append(ended.append)
    with pytest.raises(LaunchError, match="was not found"):
        jobs.launch(LaunchRequest(targets=["https://example.test"]))
    [job] = [jobs.read_job(p.stem) for p in (tmp_path / ".web" / "jobs").glob("*.json")]
    assert job is not None
    assert job["state"] == "failed"
    assert "was not found" in job["error"]
    assert ended == [job["run_name"]]


def test_the_exit_hooks_run_even_when_the_exit_cannot_be_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jobs = JobManager(tmp_path, strix_command=[sys.executable, "-c", "pass"])
    ended: list[str] = []
    jobs.exit_hooks.append(ended.append)
    proc = subprocess.Popen([sys.executable, "-c", "pass"])

    def full(*_: Any, **__: Any) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(jobs, "_update_job", full)
    jobs._procs["r1"] = proc  # type: ignore[assignment]
    jobs._reap("r1", proc)  # type: ignore[arg-type]
    assert ended == ["r1"]
    assert "r1" not in jobs._procs


# -- the sandbox and the lab ------------------------------------------------------


@pytest.mark.parametrize(
    ("raised", "words"),
    [
        (FileNotFoundError(2, "No such file", "docker"), "docker is not installed"),
        (subprocess.TimeoutExpired(["docker"], 5), "did not answer within"),
        (PermissionError(13, "denied"), "could not run docker"),
    ],
)
def test_docker_trouble_reads_as_an_unavailable_sandbox(
    monkeypatch: pytest.MonkeyPatch, raised: BaseException, words: str
) -> None:
    def run(*_: Any, **__: Any) -> Any:
        raise raised

    monkeypatch.setattr(sandbox.subprocess, "run", run)
    with pytest.raises(sandbox.SandboxUnavailableError, match=words):
        sandbox._run(["docker", "ps"], timeout=5)


def test_a_clone_that_breaks_unexpectedly_is_not_left_cloning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_git(*_: Any, **__: Any) -> Any:
        raise OSError(errno.ENOSPC, "No space left on device")

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.setattr(lab_projects, "git", broken_git)
    projects = Projects(tmp_path / "data", allow_local_repos=True)
    project = projects.create({"repo_url": str(repo), "name": "r"})
    _wait(lambda: projects.require(project["id"]).get("state") != "cloning")
    stored = projects.require(project["id"])
    assert stored["state"] == "error"
    assert "No space left" in stored["error"]
