"""A stopped scan resumes in a new sandbox: its /workspace is kept, its agents told."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from typing import TYPE_CHECKING, Any

import pytest

from strix.config import loader
from strix.core import runner
from strix.interface.web import sandbox
from strix.interface.web.jobs import JobManager
from strix.runtime import docker_client, workspace_volume


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture(autouse=True)
def _no_inherited_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv(workspace_volume.KEEP_ENV, raising=False)
    monkeypatch.delenv("STRIX_RUN_ID", raising=False)
    previous = loader._override
    loader.apply_config_override(tmp_path / "cli-config.json")
    yield
    loader._override = previous
    loader._cached = None


def test_the_workspace_is_kept_only_when_asked_for_and_the_run_is_known(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert workspace_volume.kept_volume() is None
    monkeypatch.setenv("STRIX_RUN_ID", "scan-1")
    assert workspace_volume.kept_volume() is None  # the CLI's own default: as upstream
    monkeypatch.setenv(workspace_volume.KEEP_ENV, "1")
    assert workspace_volume.kept_volume() == "strix-workspace-scan-1"
    monkeypatch.setenv("STRIX_RUN_ID", "a run/with:odd chars")
    assert workspace_volume.kept_volume() == "strix-workspace-a-run-with-odd-chars"


class _Volumes:
    def __init__(self) -> None:
        self.created: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> None:
        self.created.append(kwargs)


def _client() -> Any:
    client = object.__new__(docker_client.StrixDockerSandboxClient)
    client.docker_client = type("D", (), {"volumes": _Volumes()})()
    return client


def test_the_run_volume_goes_on_workspace_under_the_source_trees(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_RUN_ID", "scan-1")
    monkeypatch.setenv(workspace_volume.KEEP_ENV, "1")
    client = _client()
    source = docker_client.DockerSDKMount(target="/workspace/app", source="/src", type="bind")
    kwargs: dict[str, Any] = {"mounts": [source]}
    client._apply_workspace_volume(kwargs)

    first = kwargs["mounts"][0]
    assert (first["Target"], first["Source"], first["Type"]) == (
        "/workspace",
        "strix-workspace-scan-1",
        "volume",
    )
    assert kwargs["mounts"][1] is source
    assert client.docker_client.volumes.created == [
        {"name": "strix-workspace-scan-1", "labels": {workspace_volume.LABEL: "scan-1"}}
    ]


def test_without_it_the_container_is_as_before(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_RUN_ID", "scan-1")
    client = _client()
    kwargs: dict[str, Any] = {}
    client._apply_workspace_volume(kwargs)
    assert kwargs == {}
    assert client.docker_client.volumes.created == []


class _Coordinator:
    def __init__(self, statuses: dict[str, str]) -> None:
        self._lock = asyncio.Lock()
        self.statuses = statuses
        self.sent: list[tuple[str, dict[str, Any], bool]] = []

    async def send(self, aid: str, message: dict[str, Any], *, interrupt: bool = True) -> bool:
        self.sent.append((aid, message, interrupt))
        return True


def test_a_resumed_scan_tells_its_working_agents_what_the_new_sandbox_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_RUN_ID", "scan-1")
    monkeypatch.setenv(workspace_volume.KEEP_ENV, "1")
    coordinator = _Coordinator(
        {"root": "waiting", "busy": "running", "done": "completed", "parked": "waiting"}
    )
    asyncio.run(runner._tell_agents_the_sandbox_is_new(coordinator, "root"))  # type: ignore[arg-type]

    assert [aid for aid, _, _ in coordinator.sent] == ["root", "busy"]
    for _, message, interrupt in coordinator.sent:
        assert interrupt is False  # read on the next turn, nothing cut short
        assert message["from"] == "system"  # shown in the chat as internal, not as you
        assert "Files under /workspace are kept." in message["content"]
        assert "background scans" in message["content"]


def test_without_the_volume_the_notice_says_the_files_went_too() -> None:
    text = runner.sandbox_is_new_notice(workspace_kept=False)
    assert "Everything in /workspace is gone too" in text


def test_scans_the_web_server_starts_keep_their_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def env_of_a_scan(name: str) -> dict[str, str]:
        seen = tmp_path / f"{name}.json"
        script = tmp_path / "dump_env.py"
        script.write_text(
            "import json, os, sys\nopen(sys.argv[1], 'w').write(json.dumps(dict(os.environ)))\n",
            encoding="utf-8",
        )
        jobs = JobManager(tmp_path / "data", strix_command=[sys.executable, str(script)])
        jobs._spawn(name, [str(seen)], run_name_env=name)
        deadline = time.monotonic() + 20
        while not seen.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        time.sleep(0.2)
        result: dict[str, str] = json.loads(seen.read_text())
        return result

    env = env_of_a_scan("keep-run")
    assert env[workspace_volume.KEEP_ENV] == "1"
    assert env["STRIX_RUN_ID"] == "keep-run"
    # The server's own environment can turn it off.
    monkeypatch.setenv(workspace_volume.KEEP_ENV, "0")
    assert env_of_a_scan("plain-run")[workspace_volume.KEEP_ENV] == "0"


def test_deleting_a_run_removes_its_kept_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **_: Any) -> bytes:
        calls.append(argv)
        return b""

    monkeypatch.setattr(sandbox, "docker_available", lambda: True)
    monkeypatch.setattr(sandbox, "_run", fake_run)
    jobs = JobManager(tmp_path / "data")
    (jobs.runs_dir / "old-run").mkdir(parents=True)

    assert jobs.delete("old-run") is True
    assert calls == [["docker", "volume", "rm", "strix-workspace-old-run"]]


def test_a_run_without_a_kept_workspace_deletes_quietly(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_volume(*_args: Any, **_: Any) -> bytes:
        raise sandbox.SandboxUnavailableError("Error: No such volume: strix-workspace-x")

    monkeypatch.setattr(sandbox, "docker_available", lambda: True)
    monkeypatch.setattr(sandbox, "_run", no_volume)
    assert sandbox.remove_workspace("x") is False
    assert sandbox.remove_workspace("../etc") is False


def test_a_resumed_scan_still_knows_its_run_id(tmp_path: Path) -> None:
    """The whole point of the volume is the *second* container of a run.

    A resume takes its run name from ``--resume=`` on the command line, so it
    must not also set ``STRIX_RUN_NAME`` -- but the run id is a different
    thing: it names the kept workspace volume and labels the container for the
    Files and Terminal tabs. Tying the two together meant every resumed scan
    came up with a fresh empty workspace and no way to reach its sandbox.
    """
    seen = tmp_path / "resumed.json"
    script = tmp_path / "dump_env.py"
    script.write_text(
        "import json, os, sys\nopen(sys.argv[1], 'w').write(json.dumps(dict(os.environ)))\n",
        encoding="utf-8",
    )
    jobs = JobManager(tmp_path / "data", strix_command=[sys.executable, str(script)])
    # Exactly what JobManager.resume passes.
    jobs._spawn("resumed-run", [str(seen)], run_name_env=None)
    deadline = time.monotonic() + 20
    while not seen.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    time.sleep(0.2)
    env: dict[str, str] = json.loads(seen.read_text())

    assert env["STRIX_RUN_ID"] == "resumed-run"
    assert env[workspace_volume.KEEP_ENV] == "1"
    # The engine still learns its run name from --resume, not from here.
    assert "STRIX_RUN_NAME" not in env
