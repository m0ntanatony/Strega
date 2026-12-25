"""The setup agent fetching with a vendor's installer, then deploying what it downloaded.

A vendor that ships only an installer and a key: the installer is run by the
lab, in a throwaway container, and what it downloads becomes part of the
version -- for every slot of the project, not only the one it ran in. The
installer writes the key into a file of the version (Passwork writes it into
``.env``), and that file is exactly what the agent must never be shown.
"""

from __future__ import annotations

import json
import tarfile
import threading
from typing import TYPE_CHECKING, Any

from strix.interface.web import lab_fetch
from strix.interface.web.lab_autodeploy import SYSTEM_PROMPT
from tests import test_lab
from tests.test_lab import _wait


if TYPE_CHECKING:
    from pathlib import Path

    import pytest

    from tests.test_lab import _LabWeb


#: The lab, its server and its fake Docker, as ``test_lab`` builds them.
lab_web = test_lab.lab_web

#: A key's value, and a licence file's: neither may ever reach the model.
KEY = "0f3a9c-portal-key-0000000000"
LICENSE = "LICENCE-FILE-CONTENT\n"

INSTALLER = (
    "#!/usr/bin/env bash\n"
    "read -r key\n"
    'curl -fsSL -H "X-Api-Key: $key" https://vendor.example/product | tar xz\n'
    'echo "Valid Portal API key entered: $key"\n'
)
VENDOR_COMPOSE = "services:\n  web:\n    image: vendor/app:7.1\n    ports: ['8080:8080']\n"

FETCH = json.dumps(
    {
        "thought": "A host installer: let the lab run it for what it downloads.",
        "action": "fetch",
        "script": "install.sh",
        "stdin_from": "apikey.txt",
        "copy": {"licence.keys": "conf/keys"},
    }
)
READ = json.dumps({"action": "read", "paths": [".env", "docker-compose.yaml", "apikey.txt"]})
LOOK = json.dumps({"action": "search", "pattern": KEY})
DEPLOY_FILE = json.dumps(
    {"action": "deploy_file", "path": "docker-compose.yaml", "entry_service": "web", "port": 8080}
)


def _project(lab: Any, tmp_path: Path) -> tuple[str, dict[str, Any]]:
    """A vendor build with an installer as its version, and two key files."""
    pid = lab.projects.create({"kind": "product", "name": "Appliance"})["id"]
    lab.projects.add_key_file(pid, "apikey.txt", KEY + "\n")
    lab.projects.add_key_file(pid, "licence.keys", LICENSE)
    held = tmp_path / "install.sh"
    held.write_text(INSTALLER, encoding="utf-8")
    return pid, lab.projects.adopt_dist(pid, "install.sh", held, version="7.1.0")


def _docker_as_the_fetch_finds_it(lab: Any, tree: Path, calls: list[list[str]], reply: str = ""):
    """The installer runs in the container, and downloads land in its working folder."""
    real = lab.deployer.run

    def runner(argv: list[str], timeout: Any, env: Any, log: Any, cancel: Any = None) -> Any:
        if argv[:2] == ["docker", "run"] and lab_fetch.FETCH_IMAGE in argv:
            calls.append(list(argv))
            if reply:
                with log.open("a", encoding="utf-8") as handle:
                    handle.write(reply)
                return 1, ""
            (tree / "docker-compose.yaml").write_text(VENDOR_COMPOSE, encoding="utf-8")
            (tree / ".env").write_text(f"PORTAL_KEY={KEY}\n", encoding="utf-8")
            (tree / "www" / "7.1.0").mkdir(parents=True, exist_ok=True)
            (tree / "www" / "7.1.0" / "version").write_text("071000", encoding="utf-8")
            with log.open("a", encoding="utf-8") as handle:
                handle.write(
                    f"Valid Portal API key entered: {KEY}\ndocker (not run): compose up -d\n"
                )
            return 0, ""
        return real(argv, timeout, env, log, cancel)

    return runner


def _answers(seen: list[list[dict[str, str]]], replies: list[str]) -> Any:
    def model(_system: str, messages: list[dict[str, str]]) -> str:
        seen.append([dict(m) for m in messages])
        return replies[min(len(seen) - 1, len(replies) - 1)]

    return model


def test_the_agent_fetches_with_the_installer_and_it_stays_with_the_version(
    lab_web: _LabWeb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, _ = lab_web
    lab = state.lab
    pid, record = _project(lab, tmp_path)
    sha = record["id"]
    tree = lab.projects.tree_path(pid, "setup", sha)
    calls: list[list[str]] = []
    monkeypatch.setattr(lab.deployer, "run", _docker_as_the_fetch_finds_it(lab, tree, calls))
    seen: list[list[dict[str, str]]] = []
    lab.setup._ask = _answers(seen, [FETCH, READ, LOOK, DEPLOY_FILE])

    status, payload = client.post("/api/lab/setup/start", {"id": pid, "ref": sha})
    assert status == 200, payload
    lab.setup.wait(pid, 60)
    _, setup = client.get(f"/api/lab/setup?id={pid}")

    assert setup["state"] == "done", setup["log"]
    assert (
        "-> fetch: bash install.sh (stdin: apikey.txt; copies: licence.keys -> conf/keys)"
        in (setup["log"])
    )
    # The version now holds what was downloaded, and every slot unpacks it.
    project = lab.projects.require(pid)
    kept = project["dists"][sha]
    assert kept["file"].endswith(".tar.gz") and kept["fetched"]
    assert kept["installer"]["name"] == "install.sh", "it can be fetched again later"
    assert kept["placed"] == {"licence.keys": "conf/keys"}
    other = lab.projects.checkout(pid, "target", sha)
    assert (other / "docker-compose.yaml").read_text(encoding="utf-8") == VENDOR_COMPOSE
    assert (other / "www" / "7.1.0" / "version").read_text(encoding="utf-8") == "071000"
    assert (other / ".env").read_text(encoding="utf-8") == f"PORTAL_KEY={KEY}\n"
    assert (other / "conf" / "keys" / "licence.keys").read_text(encoding="utf-8") == LICENSE
    assert (other / "apikey.txt").read_text(encoding="utf-8") == KEY + "\n"
    assert (other / "install.sh").is_file()
    # The copies the lab makes of keys are not also baked into the stored file.
    stored = lab.projects.dists_dir(pid) / kept["file"]
    with tarfile.open(stored) as tar:
        members = {m.name.split("/", 1)[1] for m in tar.getmembers() if "/" in m.name}
    assert "apikey.txt" not in members and "conf/keys/licence.keys" not in members
    assert "www/7.1.0/version" in members and ".env" in members
    # Deployed the vendor's own compose file.
    assert {k: project["deploy"][k] for k in ("mode", "compose_file", "entry_service", "port")} == {
        "mode": "compose",
        "compose_file": "docker-compose.yaml",
        "entry_service": "web",
        "port": 8080,
    }
    assert project["deployments"]["setup"]["state"] == "up"


def test_the_key_never_reaches_the_agent_however_it_tries(
    lab_web: _LabWeb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The installer wrote the key into .env and printed it. Neither is shown."""
    _, state, _ = lab_web
    lab = state.lab
    pid, record = _project(lab, tmp_path)
    tree = lab.projects.tree_path(pid, "setup", record["id"])
    monkeypatch.setattr(lab.deployer, "run", _docker_as_the_fetch_finds_it(lab, tree, []))
    seen: list[list[dict[str, str]]] = []
    lab.setup._ask = _answers(seen, [FETCH, READ, LOOK, DEPLOY_FILE])

    lab.setup.start(pid, {"ref": record["id"]})
    lab.setup.wait(pid, 60)

    # What the lab told the model. Its own words are its own: the search for the
    # key is in them, and the lab's answer to it is only the echo of what it asked.
    told = [
        m["content"]
        for messages in seen
        for m in messages
        if m["role"] == "user" and m["content"] != f"No matches for '{KEY}'."
    ]
    given = "\n".join(told)
    assert KEY not in given and LICENSE.strip() not in given
    assert "[key material]" in given, "and it can see that something was kept from it"
    read_answer = seen[2][-1]["content"]
    assert "--- .env ---" in read_answer and "not shown" in read_answer
    assert "--- apikey.txt ---" in read_answer and "not shown" in read_answer
    assert VENDOR_COMPOSE in read_answer, "what it downloaded, it reads"
    # The answer to a search is the words searched for, echoed, and nothing else.
    assert seen[3][-1]["content"] == f"No matches for '{KEY}'."
    log = lab.setup.log_path(pid).read_text(encoding="utf-8")
    assert KEY not in log and LICENSE.strip() not in log


def test_a_fetch_that_fails_is_reported_and_not_tried_forever(
    lab_web: _LabWeb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, state, _ = lab_web
    lab = state.lab
    pid, record = _project(lab, tmp_path)
    tree = lab.projects.tree_path(pid, "setup", record["id"])
    calls: list[list[str]] = []
    reply = (
        f"Valid Portal API key entered: {KEY}\ncurl: (22) The requested URL returned error: 403\n"
    )
    monkeypatch.setattr(lab.deployer, "run", _docker_as_the_fetch_finds_it(lab, tree, calls, reply))
    seen: list[list[dict[str, str]]] = []
    lab.setup._ask = _answers(seen, [FETCH, FETCH, FETCH, FETCH, FETCH])
    lab.setup.start(pid, {"ref": record["id"]})
    _wait(lambda: len(seen) >= 5)
    lab.setup.stop(pid)
    lab.setup.wait(pid, 30)

    assert len(calls) == 3, "three runs of the installer, and no more"
    first = seen[1][-1]["content"]
    assert "Not fetched" in first and "403" in first and KEY not in first
    refused = seen[4][-1]["content"]
    assert "Not fetched" in refused and "3 times" in refused
    assert lab.projects.require(pid)["dists"][record["id"]]["file"].endswith("install.sh")


def test_stop_ends_a_fetch_that_is_still_running(
    lab_web: _LabWeb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, state, _ = lab_web
    lab = state.lab
    pid, record = _project(lab, tmp_path)
    started = threading.Event()
    real = lab.deployer.run

    def runner(argv: list[str], timeout: Any, env: Any, log: Any, cancel: Any = None) -> Any:
        if argv[:2] == ["docker", "run"] and lab_fetch.FETCH_IMAGE in argv:
            started.set()
            cancel.wait(30)
            return 130, ""
        return real(argv, timeout, env, log, cancel)

    monkeypatch.setattr(lab.deployer, "run", runner)
    lab.setup._ask = _answers([], [FETCH, DEPLOY_FILE])
    lab.setup.start(pid, {"ref": record["id"]})
    assert started.wait(10)

    lab.setup.stop(pid)
    lab.setup.wait(pid, 30)

    assert lab.setup.status(pid)["state"] == "stopped"
    assert lab.setup.running(pid) is False, "and nothing is left running under it"


def test_deploying_a_file_that_is_not_a_compose_file_in_the_version_is_refused(
    lab_web: _LabWeb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, state, _ = lab_web
    lab = state.lab
    pid, record = _project(lab, tmp_path)
    tree = lab.projects.tree_path(pid, "setup", record["id"])
    monkeypatch.setattr(lab.deployer, "run", _docker_as_the_fetch_finds_it(lab, tree, []))
    replies = [
        FETCH,
        json.dumps(
            {"action": "deploy_file", "path": "../etc/passwd", "entry_service": "w", "port": 1}
        ),
        json.dumps(
            {"action": "deploy_file", "path": "no-such.yml", "entry_service": "w", "port": 1}
        ),
        json.dumps(
            {"action": "deploy_file", "path": "install.sh", "entry_service": "w", "port": 1}
        ),
        json.dumps(
            {"action": "deploy_file", "path": "www/7.1.0/version", "entry_service": "w", "port": 1}
        ),
        json.dumps(
            {
                "action": "deploy_file",
                "path": "docker-compose.yaml",
                "entry_service": "db",
                "port": 80,
            }
        ),
        json.dumps(
            {
                "action": "deploy_file",
                "path": "docker-compose.yaml",
                "entry_service": "web",
                "port": 0,
            }
        ),
        DEPLOY_FILE,
    ]
    seen: list[list[dict[str, str]]] = []
    lab.setup._ask = _answers(seen, replies)
    lab.setup.start(pid, {"ref": record["id"]})
    lab.setup.wait(pid, 60)

    answers = [messages[-1]["content"] for messages in seen[2:8]]
    for answer in answers:
        assert answer.startswith("Not deployed: "), answer
    assert "inside the version" in answers[0]
    assert "does not exist" in answers[1]
    assert "is not a compose file" in answers[2]
    assert "is not a compose file" in answers[3]
    assert "not one of the services" in answers[4]
    assert "port must be" in answers[5]
    assert lab.setup.status(pid)["state"] == "done"


def test_the_agent_is_offered_both_actions_and_told_what_they_guarantee() -> None:
    assert '"action": "fetch"' in SYSTEM_PROMPT
    assert '"action": "deploy_file"' in SYSTEM_PROMPT
    assert "never shown what a key holds" in SYSTEM_PROMPT
    assert "stand-in" in SYSTEM_PROMPT
