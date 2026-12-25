"""A vendor that ships an installer script, a key for its repository, and a page of notes.

Not every vendor publishes an image or an archive. Plenty ship one script that
pulls the product out of their own repository, an API key for that repository,
and a page saying what to run. None of that could be a version of a lab
project: a version had to be an archive or an image tag, and key material had
to be pasted by hand.
"""

from __future__ import annotations

import io
import json
import tarfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import dist_uploads, lab_docs, lab_projects
from strix.interface.web.lab_dists import is_archive
from strix.interface.web.lab_projects import LabError
from tests import test_lab
from tests.test_lab import _piece, _scans, _wait, _wait_upload


#: The lab, its server and its fake Docker, as ``test_lab`` builds them.
lab_web = test_lab.lab_web


if TYPE_CHECKING:
    from tests.test_lab import _LabWeb


#: What a vendor's installer looks like: it needs the key, and it names the version.
SCRIPT = b"""#!/usr/bin/env bash
# Acme installer: pulls Acme from repo.acme.example with the key it is given.
set -euo pipefail
curl -fsSL -H "X-Api-Key: $(cat "$1")" https://repo.acme.example/acme/install | bash -s -- "$2"
"""
KEY = b"\x00\x01acme-repo-key\xff\xfe"  # not text: pasting this would change it

COMPOSE = """services:
  acme:
    build:
      context: .
      dockerfile_inline: |
        FROM ubuntu:22.04
        COPY install.sh lab-version.txt repo-key.txt /opt/acme/
        RUN VERSION="$(sed -n 's/.*version //p' /opt/acme/lab-version.txt)" \
            && /opt/acme/install.sh /opt/acme/repo-key.txt "$VERSION"
        CMD ["/opt/acme/bin/acme", "serve"]
    ports: ['8080:8080']
"""


def _script(tmp_path: Path, name: str = "install.sh") -> Path:
    path = tmp_path / name
    path.write_bytes(SCRIPT)
    return path


def _archive(tmp_path: Path, name: str = "acme-4.0.0.tar.gz") -> Path:
    path = tmp_path / name
    with tarfile.open(path, "w:gz") as tar:
        data = b"#!/bin/sh\n"
        info = tarfile.TarInfo("acme-4.0.0/bin/start.sh")  # as a vendor wraps it
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return path


def _product(lab: Any, name: str = "Acme") -> dict[str, Any]:
    return lab.projects.create({"kind": "product", "name": name})


def _raw_post(client: Any, path: str, data: bytes) -> tuple[int, Any]:
    req = urllib.request.Request(  # noqa: S310 - local test server
        client.base + path,
        data=data,
        method="POST",
        headers={"Content-Type": "application/octet-stream"},
    )
    try:
        with client.opener.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def _version_file(lab: Any, pid: str, slot: str, sha: str) -> str:
    tree = lab.projects.checkout(pid, slot, sha)
    return (tree / "lab-version.txt").read_text(encoding="utf-8")


# -- what a version may be ------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "archive"),
    [
        ("acme-4.0.0.tar.gz", True),
        ("acme.zip", True),
        ("ROOT.war", True),
        ("install.sh", False),
        ("setup.run", False),
        ("acme-installer.bin", False),
        ("VERSION.txt", False),
    ],
)
def test_what_is_an_archive(name: str, archive: bool) -> None:
    assert is_archive(name) is archive


def test_an_installer_script_is_a_version(lab_web: _LabWeb, tmp_path: Path) -> None:
    """The vendor's whole delivery is one script: that is what the slot holds."""
    lab = lab_web[1].lab
    pid = _product(lab)["id"]

    assert lab.projects.check_dist(pid, "install.sh", len(SCRIPT)) == "install.sh"
    record = lab.projects.adopt_dist(pid, "install.sh", _script(tmp_path))
    sha = lab.projects.resolve(pid, "install.sh")
    tree = lab.projects.checkout(pid, "vulnerable", sha)

    assert sha == record["id"], "with no other name given, the file names the version"
    assert (tree / "install.sh").read_bytes() == SCRIPT
    assert (tree / "install.sh").stat().st_mode & 0o111, "the installer has to be runnable"
    assert sorted(p.name for p in tree.iterdir()) == ["install.sh", "lab-version.txt"]
    assert "install.sh" in (tree / "lab-version.txt").read_text(encoding="utf-8")


def test_one_script_can_be_both_versions(lab_web: _LabWeb, tmp_path: Path) -> None:
    """The same installer installs 4.1.0 and 4.2.1: what differs is what the operator said."""
    lab = lab_web[1].lab
    pid = _product(lab)["id"]
    script = _script(tmp_path)

    old = lab.projects.adopt_dist(
        pid, "install.sh", script, version="4.1.0", note="The vulnerable release: install 4.1.0."
    )
    # Sending a file hands it over, so it is written again for the second send.
    new = lab.projects.adopt_dist(
        pid, "install.sh", _script(tmp_path), version="4.2.1", note="The first fixed release."
    )

    assert old["id"] != new["id"]
    kept = [p.name for p in lab.projects.dists_dir(pid).iterdir() if not p.name.startswith(".")]
    assert kept == [old["file"]] == [new["file"]], "one copy of the script, named by both"
    names = sorted(tag["name"] for tag in lab.projects.list_refs(pid)["tags"])
    assert names == ["4.1.0", "4.2.1"], "each is picked by the version it is"
    assert lab.projects.resolve(pid, "4.2.1") == new["id"]
    for record, slot in ((old, "vulnerable"), (new, "patched")):
        text = _version_file(lab, pid, slot, record["id"])
        assert f"version {record['version']}" in text
        assert record["note"] in text


def test_the_same_file_under_the_same_name_is_still_one_version(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    """Sending it again with better instructions changes the words, not the version."""
    lab = lab_web[1].lab
    pid = _product(lab)["id"]
    script = _script(tmp_path)

    first = lab.projects.adopt_dist(pid, "install.sh", script, version="4.1.0", note="A first try.")
    again = lab.projects.adopt_dist(
        pid, "install.sh", _script(tmp_path), version="4.1.0", note="Better words."
    )

    assert again["id"] == first["id"]
    dists = lab.projects.require(pid)["dists"]
    assert [d["note"] for d in dists.values()] == ["Better words."]


def test_a_version_can_be_words_alone(lab_web: _LabWeb) -> None:
    """The installer is fetched while the image is built, and named only in the instructions."""
    lab = lab_web[1].lab
    pid = _product(lab)["id"]
    how = "curl -fsSL https://acme.example/install.sh | bash -s -- 4.2.1"

    record = lab.projects.add_version(pid, "4.2.1", how)
    sha = lab.projects.resolve(pid, "4.2.1")
    tree = lab.projects.checkout(pid, "target", sha)

    assert sha == record["id"] and len(record["id"]) == 40
    assert record["file"] == ""
    assert sorted(p.name for p in tree.iterdir()) == ["lab-version.txt"]
    assert how in (tree / "lab-version.txt").read_text(encoding="utf-8")
    with pytest.raises(LabError, match="version"):
        lab.projects.add_version(pid, "", "nothing to call it")


def test_the_instructions_of_a_version_can_be_changed(lab_web: _LabWeb, tmp_path: Path) -> None:
    """A failed setup is answered with better instructions, not by sending the file again."""
    lab = lab_web[1].lab
    pid = _product(lab)["id"]
    record = lab.projects.adopt_dist(pid, "install.sh", _script(tmp_path), version="4.1.0")
    lab.projects.checkout(pid, "target", record["id"])

    lab.projects.describe_dist(pid, record["id"], "install.sh reads its key from repo-key.txt.")

    assert "repo-key.txt" in _version_file(lab, pid, "target", record["id"])
    assert lab.projects.resolve(pid, "4.1.0") == record["id"], "the same version, same id"
    with pytest.raises(LabError, match="No such"):
        lab.projects.describe_dist(pid, "f" * 40, "x")


def test_removing_one_version_leaves_the_file_the_other_uses(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    lab = lab_web[1].lab
    pid = _product(lab)["id"]
    script = _script(tmp_path)
    old = lab.projects.adopt_dist(pid, "install.sh", script, version="4.1.0")
    new = lab.projects.adopt_dist(pid, "install.sh", _script(tmp_path), version="4.2.1")

    lab.projects.remove_dist(pid, old["id"])

    assert (lab.projects.dists_dir(pid) / new["file"]).is_file()
    tree = lab.projects.checkout(pid, "patched", new["id"])
    assert (tree / "install.sh").read_bytes() == SCRIPT
    lab.projects.remove_dist(pid, new["id"])
    assert not (lab.projects.dists_dir(pid) / new["file"]).exists(), "the last one takes the file"


def test_an_archive_is_still_an_archive(lab_web: _LabWeb, tmp_path: Path) -> None:
    lab = lab_web[1].lab
    pid = _product(lab)["id"]

    record = lab.projects.adopt_dist(pid, "acme-4.0.0.tar.gz", _archive(tmp_path))
    tree = lab.projects.checkout(pid, "target", record["id"])

    assert (tree / "bin" / "start.sh").is_file()
    assert not (tree / "acme-4.0.0.tar.gz").exists(), "unpacked, not kept as a file"
    assert "acme-4.0.0.tar.gz" in (tree / "lab-version.txt").read_text(encoding="utf-8")


def test_a_version_that_is_no_image_tag_is_not_asked_to_be_one(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "name": "Acme", "image": "acme/acme"})
    pid = project["id"]
    named = lab.projects.add_version(pid, "4.2.1", "Installed by the vendor's script.")
    uploaded = lab.projects.adopt_dist(pid, "install.sh", _script(tmp_path), version="4.1.0")

    for version in (named, uploaded):
        tree = lab.projects.checkout(pid, "target", version["id"])
        with pytest.raises(LabError, match="Set up with AI"):
            lab.deployer.render(lab.projects.require(pid), "target", tree, None, version["id"])


def test_the_labs_own_note_never_writes_over_a_vendor_file(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    """The slot says which version it is in a file of its own; a vendor file keeps its name."""
    lab = lab_web[1].lab
    pid = _product(lab)["id"]
    given = tmp_path / "lab-version.txt"
    given.write_bytes(b"the vendor's own notes\n")
    record = lab.projects.adopt_dist(pid, "lab-version.txt", given, version="4.1.0")
    tree = lab.projects.checkout(pid, "target", record["id"])

    assert (tree / "vendor-lab-version.txt").read_bytes() == b"the vendor's own notes\n"
    assert "version 4.1.0" in (tree / "lab-version.txt").read_text(encoding="utf-8")


def test_a_repository_still_takes_no_versions(lab_web: _LabWeb) -> None:
    lab = lab_web[1].lab
    project = lab.projects.create({"repo_url": "https://github.com/example/app"})

    with pytest.raises(LabError, match="vendor build"):
        lab.projects.add_version(project["id"], "4.2.1", "x")


# -- the ways a version arrives -------------------------------------------------------


def test_an_upload_can_say_which_version_it_is(
    lab_web: _LabWeb, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]
    blob = SCRIPT + b"#" * 3000
    monkeypatch.setattr(dist_uploads, "PIECE_BYTES", 2000)
    fields = {"id": pid, "name": "install.sh", "size": len(blob)}

    status, begun = client.post(
        "/api/lab/dist/begin", {**fields, "version": "4.1.0", "note": "The vulnerable release."}
    )
    assert status == 200, begun
    token, piece = begun["upload"], begun["piece"]
    for index in range(begun["pieces"]):
        part = blob[index * piece : (index + 1) * piece]
        assert _piece(client, f"id={pid}&upload={token}&piece={index}", part)[0] == 200
    done = _wait_upload(client, pid, token)

    assert done["state"] == "done", done
    stored = state.lab.projects.require(pid)["dists"][done["dist"]["id"]]
    assert (stored["version"], stored["note"]) == ("4.1.0", "The vulnerable release.")
    # A name that cannot be a version is refused before a byte is sent.
    status, refused = client.post("/api/lab/dist/begin", {**fields, "version": "not a version!"})
    assert status == 400 and "version" in refused["error"]


def test_a_file_sent_whole_can_say_which_version_it_is(lab_web: _LabWeb) -> None:
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]

    status, payload = _raw_post(
        client, f"/api/lab/dist/upload?id={pid}&name=install.sh&version=4.2.1&note=Fixed", SCRIPT
    )

    assert status == 200, payload
    assert payload["dist"]["version"] == "4.2.1"
    assert state.lab.projects.resolve(pid, "4.2.1") == payload["dist"]["id"]


def test_a_file_from_the_inbox_is_imported_as_a_named_version(lab_web: _LabWeb) -> None:
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]
    _, inbox = client.get("/api/lab/dist/inbox")
    (Path(inbox["dir"]) / "install.sh").write_bytes(SCRIPT)

    status, started = client.post(
        "/api/lab/dist/import",
        {"id": pid, "file": "install.sh", "version": "4.1.0", "note": "Vulnerable"},
    )
    done = _wait_upload(client, pid, started["upload"])

    assert status == 200 and done["state"] == "done", done
    assert done["dist"]["version"] == "4.1.0"


def test_a_download_from_the_vendor_can_be_a_named_version(
    lab_web: _LabWeb, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]

    def download(url: str, into: Path, *, max_bytes: int) -> str:
        del url, max_bytes
        into.write_bytes(SCRIPT)
        return "install.sh"

    monkeypatch.setattr(lab_docs, "download", download)
    status, payload = client.post(
        "/api/lab/install/fetch-dist",
        {"id": pid, "url": "https://acme.example/install.sh", "version": "4.1.0"},
    )

    assert status == 200, payload
    assert payload["dist"]["version"] == "4.1.0"
    assert state.lab.projects.resolve(pid, "4.1.0") == payload["dist"]["id"]


def test_a_version_is_added_by_name_through_the_page(lab_web: _LabWeb) -> None:
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]

    status, payload = client.post(
        "/api/lab/dist/add", {"id": pid, "version": "4.2.1", "note": "Installed by the script."}
    )

    assert status == 200, payload
    assert payload["dist"]["version"] == "4.2.1"
    assert "Installed by the script." in _version_file(
        state.lab, pid, "target", payload["dist"]["id"]
    )
    assert client.post("/api/lab/dist/add", {"id": pid, "version": "4.2.1!"})[0] == 400


def test_the_instructions_of_a_version_are_changed_through_the_page(lab_web: _LabWeb) -> None:
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]
    record = state.lab.projects.add_version(pid, "4.1.0", "A first try.")
    _version_file(state.lab, pid, "target", record["id"])

    status, payload = client.post(
        "/api/lab/dist/describe", {"id": pid, "dist": record["id"], "note": "Better words."}
    )

    assert status == 200, payload
    assert "Better words." in _version_file(state.lab, pid, "target", record["id"])
    assert (
        client.post("/api/lab/dist/describe", {"id": pid, "dist": "f" * 40, "note": "x"})[0] == 400
    )


# -- key material ---------------------------------------------------------------------


def test_key_material_can_be_a_file(lab_web: _LabWeb, tmp_path: Path) -> None:
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]

    status, payload = _raw_post(client, f"/api/lab/key/upload?id={pid}&name=repo-key.bin", KEY)

    assert status == 200, payload
    assert (payload["key"]["path"], payload["key"]["bytes"]) == ("repo-key.bin", len(KEY))
    record = state.lab.projects.adopt_dist(pid, "install.sh", _script(tmp_path), version="4.1.0")
    tree = state.lab.projects.checkout(pid, "target", record["id"])
    assert (tree / "repo-key.bin").read_bytes() == KEY, "byte for byte, as it was sent"
    _, page = client.get(f"/api/lab/project?id={pid}")
    assert [k["path"] for k in page["project"]["key_files"]] == ["repo-key.bin"]
    assert "acme-repo-key" not in json.dumps(page), "the page lists it and never shows it"


def test_key_material_that_is_too_big_is_refused(
    lab_web: _LabWeb, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]
    monkeypatch.setattr(lab_projects, "MAX_KEY_BYTES", 8)

    status, payload = _raw_post(client, f"/api/lab/key/upload?id={pid}&name=repo-key.bin", KEY)
    assert status == 400 and "larger" in payload["error"]
    assert client.get(f"/api/lab/project?id={pid}")[1]["project"]["key_files"] == []


def test_key_material_still_takes_pasted_text(lab_web: _LabWeb) -> None:
    client, state, _ = lab_web
    pid = _product(state.lab)["id"]
    source = state.lab.projects.create({"repo_url": "https://github.com/example/app"})

    status, payload = client.post(
        "/api/lab/install/key", {"id": pid, "path": "licence.xml", "content": "<licence/>"}
    )
    assert status == 200 and payload["key"]["path"] == "licence.xml"
    other = f"/api/lab/key/upload?id={source['id']}&name=x"
    assert _raw_post(client, other, b"x")[0] == 409, "a repository has no key material"
    assert _raw_post(client, f"/api/lab/key/upload?id={pid}", b"x")[0] == 400, "it needs a name"


# -- what a hunt is told --------------------------------------------------------------


def test_a_hunt_is_told_the_versions_by_their_names(lab_web: _LabWeb, tmp_path: Path) -> None:
    """The agents are pointed at 4.1.0 and 4.2.1, not at two ids nobody can read."""
    client, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    for label in ("4.1.0", "4.2.1"):
        lab.projects.adopt_dist(pid, "install.sh", _script(tmp_path), version=label)
    # What the setup agent leaves behind once its document has been seen to work.
    lab.projects.set_config(
        pid,
        {
            "deploy": {
                "mode": "auto",
                "entry_service": "acme",
                "port": 8080,
                "recipe": {
                    "compose": COMPOSE,
                    "for_sha": "0" * 40,
                    "generated_at": "2026-12-25T00:00:00+00:00",
                    "verified": True,
                },
            }
        },
    )

    status, payload = client.post(
        "/api/lab/launch",
        {
            "id": pid,
            "kind": "one_day",
            "vulnerable": "4.1.0",
            "fix": "4.2.1",
            "advisory": {"id": "CVE-2026-0001", "summary": "Acme mishandles imports"},
        },
    )

    assert status == 200, payload
    instruction = next(
        a for a in _wait(lambda: _scans(state))[0]["argv"] if a.startswith("--instruction=")
    )
    assert "is version 4.1.0" in instruction and "is version 4.2.1" in instruction
    job = state.jobs.read_job(payload["run"])
    slots = job["request"]["lab"]["slots"]
    for sha in slots.values():
        assert f"is version {sha[:12]}" not in instruction, "an id is not a name"
    # Both came up from the one script and the one recipe.
    assert {d["state"] for d in lab.projects.require(pid)["deployments"].values()} == {"up"}


# -- versions that differ only by their name -------------------------------------------


#: The same document with the version written into it: every version would run as 4.1.0.
BLIND = """services:
  acme:
    build:
      context: .
      dockerfile_inline: |
        FROM ubuntu:22.04
        COPY install.sh repo-key.txt /opt/acme/
        RUN /opt/acme/install.sh /opt/acme/repo-key.txt "4.1.0"
        CMD ["/opt/acme/bin/acme", "serve"]
    ports: ['8080:8080']
"""
assert "lab-version.txt" not in BLIND


def _runs(compose: str) -> dict[str, Any]:
    return {
        "deploy": {
            "mode": "auto",
            "entry_service": "acme",
            "port": 8080,
            "recipe": {
                "compose": compose,
                "for_sha": "0" * 40,
                "generated_at": "2026-12-25T00:00:00+00:00",
                "verified": True,
            },
        }
    }


def test_a_deployment_that_cannot_tell_the_versions_apart_says_so(lab_web: _LabWeb) -> None:
    """One document serves every version. Where the only difference between two of them is
    lab-version.txt and the document never reads it, every slot runs the same version."""
    lab = lab_web[1].lab
    pid = _product(lab)["id"]
    fixed = lab.projects.add_version(pid, "4.2.1", "Installed by the script.")
    lab.projects.set_config(pid, _runs(BLIND))

    lab.deployer.deploy(pid, "patched", fixed["id"], wait=True)

    deployment = lab.projects.require(pid)["deployments"]["patched"]
    assert deployment["state"] == "up", deployment["error"]
    assert any(
        "lab-version.txt" in note and "every version will run as" in note
        for note in deployment["notes"]
    ), deployment["notes"]


def test_one_that_reads_the_version_and_one_that_need_not_stay_quiet(
    lab_web: _LabWeb, tmp_path: Path
) -> None:
    lab = lab_web[1].lab
    pid = _product(lab)["id"]
    fixed = lab.projects.add_version(pid, "4.2.1", "Installed by the script.")
    lab.projects.set_config(pid, _runs(COMPOSE))
    lab.deployer.deploy(pid, "patched", fixed["id"], wait=True)
    lab.projects.set_config(pid, _runs(BLIND))
    archive = lab.projects.adopt_dist(pid, "acme-4.0.0.tar.gz", _archive(tmp_path))
    lab.deployer.deploy(pid, "target", archive["id"], wait=True)

    for slot in ("patched", "target"):
        notes = lab.projects.require(pid)["deployments"][slot]["notes"]
        assert not any("every version will run as" in note for note in notes), (slot, notes)


# -- what the setup agent is told -----------------------------------------------------


def test_the_setup_agent_is_told_what_the_vendor_gave(lab_web: _LabWeb, tmp_path: Path) -> None:
    """The script, the key's location, the notes and this version's own words."""
    client, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    lab.projects.set_notes(pid, "Acme installs from its own repository; the key is uploaded.")
    lab.projects.add_key_file(pid, "repo-key.txt", b"acme-repo-key")
    record = lab.projects.adopt_dist(
        pid,
        "install.sh",
        _script(tmp_path),
        version="4.1.0",
        note="This is the vulnerable release: install.sh --version 4.1.0.",
    )
    deploy = json.dumps(
        {
            "thought": "An installer: build an image that runs it.",
            "action": "deploy",
            "entry_service": "acme",
            "port": 8080,
            "credentials": "admin / acme-admin",
            "notes": "4.1.0 installed by the vendor's script.",
        }
    )
    # The first two turns try to look at the key, the way a model sometimes does.
    replies = [
        '{"thought": "What is in this key?", "action": "read", "paths": ["repo-key.txt"]}',
        '{"thought": "Then I will look for it.", "action": "search", "pattern": "acme-repo-key"}',
        deploy + "\n```yaml\n" + COMPOSE + "```",
    ]
    seen: list[tuple[str, list[dict[str, str]]]] = []

    def model(system: str, messages: list[dict[str, str]]) -> str:
        seen.append((system, [dict(m) for m in messages]))
        return replies[len(seen) - 1]

    lab.setup._ask = model
    status, payload = client.post("/api/lab/setup/start", {"id": pid, "ref": record["id"]})
    assert status == 200, payload
    lab.setup.wait(pid, 30)
    _, setup = client.get(f"/api/lab/setup?id={pid}")

    assert setup["state"] == "done", setup["log"]
    system, first = seen[0]
    task = first[0]["content"]
    assert "lab-version.txt" in system and "One document serves every version" in system
    assert "installer" in system and "never go into the document" in system
    assert "This is a vendor build" in task
    assert "This version is 4.1.0." in task
    assert "This is the vulnerable release" in task, "this version's own instructions"
    assert "installs from its own repository" in task, "the project's notes"
    assert "repo-key.txt" in task, "where the key is, not what it holds"
    assert "acme-repo-key" not in task
    assert "repo.acme.example" in task, "the installer itself, in what the agent reads first"
    assert "already unpacked" not in task
    # Asking for the key gets its path again; searching for what it holds finds nothing.
    asked, looked = seen[1][1][-1]["content"], seen[2][1][-1]["content"]
    assert "acme-repo-key" not in asked and "key material" in asked
    # The answer is the pattern searched for, echoed, and nothing else.
    assert looked == "No matches for 'acme-repo-key'."
    _, project = client.get(f"/api/lab/project?id={pid}")
    assert project["project"]["deploy"]["recipe"]["verified"] is True
    tree = Path(project["project"]["deployments"]["setup"]["tree"])
    assert (tree / "repo-key.txt").read_bytes() == b"acme-repo-key"


def test_a_build_that_printed_the_key_does_not_hand_it_back_to_the_model(
    lab_web: _LabWeb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An installer that echoes the key it was given puts it in the build log, and a failed
    build's log is exactly what the model is shown before it tries again."""
    client, state, _ = lab_web
    lab = state.lab
    pid = _product(lab)["id"]
    lab.projects.add_key_file(pid, "repo-key.txt", "acme-repo-key-77aa")
    record = lab.projects.adopt_dist(pid, "install.sh", _script(tmp_path), version="4.1.0")
    real = lab.deployer.run
    failed: list[bool] = []

    def run(argv: list[str], timeout: int, env: Any, log: Path, cancel: Any = None) -> Any:
        if "up" in argv and not failed:
            failed.append(True)
            with log.open("a") as handle:
                handle.write(
                    "+ curl -H 'X-Api-Key: acme-repo-key-77aa' https://repo.acme.example\n"
                )
            return 1, "acme-repo-key-77aa: the repository refused it"
        return real(argv, timeout, env, log, cancel)

    monkeypatch.setattr(lab.deployer, "run", run)
    reply = json.dumps(
        {"action": "deploy", "entry_service": "acme", "port": 8080, "credentials": "admin / acme"}
    )
    seen: list[list[dict[str, str]]] = []

    def model(_system: str, messages: list[dict[str, str]]) -> str:
        seen.append([dict(m) for m in messages])
        return reply + "\n```yaml\n" + COMPOSE + "```"

    lab.setup._ask = model
    status, payload = client.post("/api/lab/setup/start", {"id": pid, "ref": record["id"]})
    assert status == 200, payload
    lab.setup.wait(pid, 30)
    _, setup = client.get(f"/api/lab/setup?id={pid}")

    assert (setup["state"], setup["attempts"]) == ("done", 2), setup["log"]
    feedback = seen[1][-1]["content"]
    assert "Deploy attempt 1 of 5 failed" in feedback and "Deploy log" in feedback
    assert "acme-repo-key-77aa" not in json.dumps(seen), "nothing the model was given holds it"
    assert "[key material]" in feedback, "and it can see that something was kept from it"
