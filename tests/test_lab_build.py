"""Building what the setup agent writes, in the server Strega actually runs in.

Strega's container ships the Docker CLI and the compose plugin, and no buildx.
So everything the lab builds goes through Docker's classic builder, which
ignores ``build.dockerfile_inline`` -- the one thing the setup agent is told to
write when a project has no Dockerfile of its own. On real Docker it fails with
``unable to prepare context: ... lstat <context>/Dockerfile: no such file or
directory``, which is what the agent saw trying to install a vendor product.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web.lab_autodeploy import SYSTEM_PROMPT
from strix.interface.web.lab_deploy import DeployRefusedError
from strix.interface.web.lab_projects import LabError
from tests import test_lab
from tests.test_lab import _wait
from tests.test_lab_versions import COMPOSE, _product, _runs, _script


if TYPE_CHECKING:
    from pathlib import Path

    from tests.test_lab import _LabWeb


#: The lab, its server and its fake Docker, as ``test_lab`` builds them.
lab_web = test_lab.lab_web


def _version(lab: Any, pid: str, tmp_path: Path) -> dict[str, Any]:
    return lab.projects.adopt_dist(pid, "install.sh", _script(tmp_path), version="4.1.0")


# -- an inline Dockerfile -------------------------------------------------------------


def test_an_inline_dockerfile_is_written_where_the_builder_can_find_it(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    _, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    lab.projects.set_config(pid, _runs(COMPOSE))
    tree = lab.projects.checkout(pid, "setup", record["id"])

    clean, _ = lab.deployer.render(lab.projects.require(pid), "setup", tree, None, record["id"])

    build = clean["services"]["acme"]["build"]
    assert "dockerfile_inline" not in build, "the classic builder cannot read one"
    assert build["dockerfile"] == "Dockerfile.strix-acme"
    written = (tree / "Dockerfile.strix-acme").read_text(encoding="utf-8")
    assert "FROM ubuntu:22.04" in written and "COPY install.sh" in written
    assert str(tree.resolve()) == build["context"], "built from the version's own folder"


def test_the_file_holds_the_latest_dockerfile_not_an_earlier_one(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    """The agent tries again with a corrected document; the build must use that one."""
    _, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    tree = lab.projects.checkout(pid, "setup", record["id"])
    lab.projects.set_config(pid, _runs(COMPOSE))
    lab.deployer.render(lab.projects.require(pid), "setup", tree, None, record["id"])

    lab.projects.set_config(pid, _runs(COMPOSE.replace("ubuntu:22.04", "debian:12")))
    lab.deployer.render(lab.projects.require(pid), "setup", tree, None, record["id"])

    assert "FROM debian:12" in (tree / "Dockerfile.strix-acme").read_text(encoding="utf-8")


def test_a_vendors_own_dockerfile_is_left_alone(lab_web: _LabWeb, tmp_path: Path) -> None:
    _, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    tree = lab.projects.checkout(pid, "setup", record["id"])
    (tree / "Dockerfile").write_text("FROM the-vendor/own\n", encoding="utf-8")
    lab.projects.set_config(pid, _runs(COMPOSE))

    lab.deployer.render(lab.projects.require(pid), "setup", tree, None, record["id"])

    assert (tree / "Dockerfile").read_text(encoding="utf-8") == "FROM the-vendor/own\n"


def test_a_compose_file_among_the_versions_files_gets_the_same(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    _, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    tree = lab.projects.checkout(pid, "setup", record["id"])
    (tree / "docker-compose.yml").write_text(
        "services:\n"
        "  app:\n"
        "    build:\n"
        "      context: .\n"
        "      dockerfile_inline: |\n"
        "        FROM alpine:3\n"
        '        CMD ["sleep", "1"]\n'
        "    ports: ['8080:80']\n",
        encoding="utf-8",
    )
    lab.projects.set_config(
        pid, {"deploy": {"mode": "compose", "compose_file": "docker-compose.yml", "port": 8080}}
    )

    clean, _ = lab.deployer.render(lab.projects.require(pid), "setup", tree, None, record["id"])

    assert clean["services"]["app"]["build"]["dockerfile"] == "Dockerfile.strix-app"
    assert "FROM alpine:3" in (tree / "Dockerfile.strix-app").read_text(encoding="utf-8")


def test_nothing_is_written_for_a_build_from_outside_the_tree(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    _, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    tree = lab.projects.checkout(pid, "setup", record["id"])
    elsewhere = tree.parent / "elsewhere"
    elsewhere.mkdir(parents=True)
    lab.projects.set_config(pid, _runs(COMPOSE.replace("context: .", "context: ../elsewhere")))

    with pytest.raises(DeployRefusedError, match="outside"):
        lab.deployer.render(lab.projects.require(pid), "setup", tree, None, record["id"])

    assert list(elsewhere.iterdir()) == [], "refused before anything was written there"


# -- an installer is not a key --------------------------------------------------------


def test_a_script_is_not_key_material(lab_web: _LabWeb) -> None:
    """The agent may not read key material, and the installer is the one thing it must read."""
    client, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]

    with pytest.raises(LabError, match="not key material"):
        lab.projects.add_key_file(pid, "install.sh", "#!/usr/bin/env bash\necho installing\n")
    with pytest.raises(LabError, match="not key material"):
        lab.projects.add_key_file(
            pid, "install.sh", b"#!/bin/sh\ncurl https://vendor.example | sh\n"
        )

    # The route the page's upload uses says the same.
    installer = state.data_dir / "install.sh"
    installer.write_bytes(b"#!/bin/sh\nexit 0\n")
    request = urllib.request.Request(  # noqa: S310 - local test server
        f"{client.base}/api/lab/key/upload?id={pid}&name=install.sh",
        data=installer.read_bytes(),
        method="POST",
        headers={"Content-Type": "application/octet-stream"},
    )
    with pytest.raises(urllib.error.HTTPError) as refused:
        client.opener.open(request, timeout=10)
    assert "not key material" in refused.value.read().decode()
    assert lab.projects.require(pid)["key_files"] == []

    # A key is still a key, whatever it is called.
    lab.projects.add_key_file(pid, "repo-key.txt", "acme-repo-key-0f3a9c")
    assert [k["path"] for k in lab.projects.require(pid)["key_files"]] == ["repo-key.txt"]


def test_the_setup_does_not_start_blind_when_the_installer_is_stored_as_a_key(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    """Stored before the lab knew to refuse it: say what is wrong, at once, instead of
    letting the agent guess at a file it is forbidden to read."""
    client, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    stored = lab.projects.keys_dir(pid) / "install.sh"
    stored.write_bytes(b"#!/usr/bin/env bash\ndocker compose up -d\n")
    lab.projects.update(
        pid, lambda p: p.update(key_files=[{"path": "install.sh", "added": "earlier"}])
    )

    status, payload = client.post("/api/lab/setup/start", {"id": pid, "ref": record["id"]})

    assert status == 400, payload
    assert "install.sh" in payload["error"] and "key material" in payload["error"]
    assert "Versions" in payload["error"], "and it says where the installer goes instead"
    assert "setup" not in lab.projects.require(pid), "nothing was started, so nothing says so"
    assert lab.setup.running(pid) is False

    # Moved to where it belongs, the same setup starts.
    lab.projects.remove_key_file(pid, "install.sh")
    lab.setup._ask = lambda _system, _messages: '{"action": "give_up", "reason": "test"}'
    assert client.post("/api/lab/setup/start", {"id": pid, "ref": record["id"]})[0] == 200
    _wait(lambda: not lab.setup.running(pid))


def test_the_setup_refuses_to_work_on_no_version_at_all(lab_web: _LabWeb) -> None:
    """With nothing added, the lab used to invent an empty "latest" for the agent to read."""
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]

    status, payload = client.post("/api/lab/setup/start", {"id": pid})

    assert status == 400, payload
    assert "no version" in payload["error"] and "Versions" in payload["error"]
    assert state.lab.setup.running(pid) is False


# -- what the agent is told about such installers --------------------------------------


def test_the_agent_is_told_what_a_host_installer_is() -> None:
    assert "Read the installer before" in SYSTEM_PROMPT
    assert "written for a host" in SYSTEM_PROMPT
    assert "Do not run it" in SYSTEM_PROMPT
    assert "compose bundle" in SYSTEM_PROMPT


# -- why the agent gave up -------------------------------------------------------------


def test_the_reason_for_giving_up_is_given_whole(lab_web: _LabWeb, tmp_path: Path) -> None:
    """It is the one message the operator has to act on. It was cut at a thousand characters."""
    _, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    record = _version(lab, pid, tmp_path)
    reason = "Fetch the vendor's compose bundle. " * 60 + "And then the last step, which matters."
    lab.setup._ask = lambda _system, _messages: json.dumps({"action": "give_up", "reason": reason})

    lab.setup.start(pid, {"ref": record["id"]})
    lab.setup.wait(pid, 30)

    error = lab.setup.status(pid)["error"] or ""
    assert error.startswith("The setup agent gave up: ")
    assert "And then the last step, which matters." in error
