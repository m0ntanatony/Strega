"""Tests for the open-source research lab (strix.interface.web.lab*)."""

from __future__ import annotations

import base64
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml

from strix.interface.web import (
    dist_uploads,
    lab_advisory,
    lab_campaign,
    lab_memory,
    lab_oob,
    lab_projects,
    lab_sast,
)
from strix.interface.web import lab as lab_module
from strix.interface.web.auth import WebAuth
from strix.interface.web.goals import MAX_GOAL_CHARS, launch_block
from strix.interface.web.jobs import MAX_INSTRUCTION_CHARS, JobManager, LaunchRequest
from strix.interface.web.lab import _DELIVERABLE, _RULES, Lab
from strix.interface.web.lab_autodeploy import check_compose, parse_reply
from strix.interface.web.lab_campaign import Campaigns
from strix.interface.web.lab_deploy import (
    DeployRefusedError,
    image_compose,
    pick_port,
    run_command,
    sanitize_compose,
)
from strix.interface.web.lab_hosts import LabHosts, fingerprint, parse_check, parse_keyscan
from strix.interface.web.lab_projects import (
    LabError,
    Projects,
    check_ref,
    normalize_repo_url,
)
from strix.interface.web.lab_watch import looks_like_security_fix, policy
from strix.interface.web.server import WebState, serve_in_thread
from tests.test_web import PASSWORD, Client


if TYPE_CHECKING:
    from collections.abc import Iterator


# -- compose sanitizer ------------------------------------------------------------


def _sanitize(doc: dict[str, Any], tree: Path, entry: str | None = "web") -> dict[str, Any]:
    clean, _ = sanitize_compose(
        doc, tree=tree, project_id="demo-ab12", slot="patched", entry_service=entry,
        network="strixlab-demo-ab12",
    )  # fmt: skip
    return clean


def test_sanitizer_refuses_what_reaches_the_host(tmp_path: Path) -> None:
    doc = {
        "name": "strixlab-demo-ab12-patched",
        "services": {
            "web": {
                "image": "app",
                "privileged": True,
                "cap_add": ["SYS_ADMIN", "NET_BIND_SERVICE"],
                "volumes": [
                    {"type": "bind", "source": "/var/run/docker.sock", "target": "/s"},
                    {"type": "bind", "source": "/etc", "target": "/host-etc"},
                ],
            },
            "agent": {"image": "x", "network_mode": "host", "pid": "host"},
        },
        "volumes": {"data": {"external": True}},
    }
    with pytest.raises(DeployRefusedError) as excinfo:
        _sanitize(doc, tmp_path)
    reasons = " | ".join(excinfo.value.reasons)
    for expected in ("privileged", "SYS_ADMIN", "Docker socket", "/etc", "network_mode: host",
                     "pid namespace", "external"):  # fmt: skip
        assert expected in reasons, (expected, reasons)
    assert "NET_BIND_SERVICE" not in reasons


def test_sanitizer_strips_ports_and_puts_the_entry_on_the_lab_network(tmp_path: Path) -> None:
    (tmp_path / "data").mkdir()
    doc = {
        "name": "strixlab-demo-ab12-patched",
        "services": {
            "web": {
                "image": "app",
                "container_name": "fixed",
                "ports": [{"target": 80, "published": "8080"}],
                "volumes": [{"type": "bind", "source": str(tmp_path / "data"), "target": "/d"}],
                "networks": {"default": None},
            },
            "db": {"image": "postgres", "ports": [{"target": 5432, "published": "5432"}]},
        },
        "networks": {"default": {"name": "strixlab-demo-ab12-patched_default"}},
        "volumes": {"pg": {"name": "strixlab-demo-ab12-patched_pg"}},
    }
    clean = _sanitize(doc, tmp_path)
    web, db = clean["services"]["web"], clean["services"]["db"]
    assert "ports" not in web and "ports" not in db and "container_name" not in web
    assert web["networks"]["strixlab"] == {"aliases": ["patched.demo-ab12.lab"]}
    assert "strixlab" not in (db.get("networks") or {})
    assert clean["networks"]["strixlab"] == {"external": True, "name": "strixlab-demo-ab12"}
    assert "name" not in clean["networks"]["default"] and "name" not in clean["volumes"]["pg"]
    assert web["mem_limit"] and web["labels"]["strix.lab.slot"] == "patched"


def test_sanitizer_refuses_build_contexts_outside_the_repository(tmp_path: Path) -> None:
    doc = {"services": {"web": {"build": {"context": "/", "network": "host"}}}}
    with pytest.raises(DeployRefusedError) as excinfo:
        _sanitize(doc, tmp_path)
    assert any("outside the repository" in r for r in excinfo.value.reasons)
    assert any("host networking" in r for r in excinfo.value.reasons)


def test_image_mode_goes_through_the_same_sanitizer(tmp_path: Path) -> None:
    clean = _sanitize(image_compose("nginx:alpine", {"A": "1"}), tmp_path, entry="app")
    app = clean["services"]["app"]
    assert app["image"] == "nginx:alpine" and app["environment"] == {"A": "1"}
    assert app["networks"]["strixlab"]["aliases"] == ["patched.demo-ab12.lab"]


# -- validation and advisories -------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    ["file:///etc", "ext::sh -c id", "http://github.com/a/b", "https://u:p@github.com/a/b",
     "-uhttps://x", "https://github.com/onlyone", "/srv/not-allowed"],
)  # fmt: skip
def test_repository_urls_must_be_plain_https(url: str) -> None:
    with pytest.raises(LabError):
        normalize_repo_url(url, allow_local=False)


def test_repository_urls_are_normalized() -> None:
    assert normalize_repo_url("https://GitHub.com/o/r.git/", allow_local=False) == (
        "https://github.com/o/r"
    )


@pytest.mark.parametrize("ref", ["-x", "--upload-pack=sh", "a..b", "a b", ""])
def test_refs_are_validated(ref: str) -> None:
    with pytest.raises(LabError):
        check_ref(ref)


_OSV = {
    "id": "GHSA-abcd-efgh-ijkm",
    "summary": "Path traversal in upload",
    "details": "An attacker can write files outside the upload directory.",
    "aliases": ["CVE-2026-1234"],
    "database_specific": {"cwe_ids": ["CWE-22"]},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "demo"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]},
                {
                    "type": "GIT",
                    "repo": "https://github.com/acme/demo.git",
                    "events": [{"introduced": "0"}, {"fixed": "a" * 40}],
                },
            ],
        }
    ],
    "references": [
        {"type": "FIX", "url": "https://github.com/acme/demo/commit/" + "b" * 40},
        {"type": "WEB", "url": "https://example.com/blog"},
    ],
}


def test_osv_record_yields_fix_commits() -> None:
    described = lab_advisory.describe_osv(_OSV)
    assert [f["sha"] for f in described["fixes"]] == ["a" * 40, "b" * 40]
    assert {f["repo_url"] for f in described["fixes"]} == {"https://github.com/acme/demo"}
    assert described["cwes"] == ["CWE-22"] and described["aliases"] == ["CVE-2026-1234"]


def test_cve_without_osv_entry_is_found_through_its_ghsa() -> None:
    calls: list[str] = []

    def fetch(url: str) -> Any:
        calls.append(url)
        if "api.github.com" in url:
            return [{"ghsa_id": "GHSA-abcd-efgh-ijkm"}]
        if url.endswith("CVE-2026-1234"):
            return None
        return _OSV

    described = lab_advisory.resolve("cve-2026-1234", fetch=fetch)
    assert described["id"] == "GHSA-abcd-efgh-ijkm"
    assert any("cve_id=CVE-2026-1234" in c for c in calls)


def test_commit_and_pull_request_links() -> None:
    commit = lab_advisory.resolve("https://github.com/acme/demo/commit/" + "c" * 40)
    assert commit["fixes"] == [{"repo_url": "https://github.com/acme/demo", "sha": "c" * 40}]
    with pytest.raises(LabError, match="merge commit"):
        lab_advisory.resolve("https://github.com/acme/demo/pull/12")


def test_security_fix_heuristic() -> None:
    fix = {"subject": "Fix path traversal in upload handler", "files": ["app/upload.py"]}
    docs = {"subject": "Security: update SECURITY.md", "files": ["SECURITY.md", "docs/x.md"]}
    plain = {"subject": "Add dark mode", "files": ["app/ui.py"]}
    assert looks_like_security_fix(fix)
    assert not looks_like_security_fix(docs)
    assert not looks_like_security_fix(plain)


# -- the lab end to end (local repository, fake docker, fake strix) --------------------

_FAKE_SCAN = r"""
import json, os, signal, sys, time, pathlib
resume = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--resume=")]
name = os.environ.get("STRIX_RUN_NAME") or resume[0]
run = pathlib.Path("strix_runs") / name
run.mkdir(parents=True, exist_ok=True)
(run / "run.json").write_text(json.dumps({"run_name": name, "status": "running",
    "end_time": None, "llm_usage": {"cost": 1.5}}))
if os.environ.get("FAKE_SCAN_FINDINGS"):
    (run / "vulnerabilities.json").write_text(json.dumps([
        {"title": "SSRF in the webhook tester", "severity": "high", "file": "api/hooks.py"}]))
    (run / "coverage.json").write_text(json.dumps({"entries": [
        {"surface": "POST /api/hooks/test", "risk_area": "SSRF", "outcome": "reported"},
        {"surface": "POST /api/import", "risk_area": "Archive handling",
         "outcome": "needs_follow_up", "evidence": "zip extraction unread"}]}))
record = {"argv": sys.argv[1:], "network": os.environ.get("STRIX_DOCKER_SANDBOX_NETWORK")}
calls = pathlib.Path("scans") / f"{name}-{len(resume)}-{time.time_ns()}.json"
calls.parent.mkdir(exist_ok=True)
calls.write_text(json.dumps(record))
def stop(*_):
    (run / "run.json").write_text(json.dumps({"run_name": name, "status": "interrupted",
        "end_time": "x", "llm_usage": {"cost": 1.5}}))
    sys.exit(1)
signal.signal(signal.SIGINT, stop)
time.sleep(float(os.environ.get("FAKE_SCAN_SECONDS", "60")))
"""


HOST_KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
HOST_CHECK = """home=/home/strixlab
arch=x86_64
cpus=16
mem_kb=102400000
docker=27.1.0
compose=2.26.1
kvm=no
kvm_access=no
tar=yes
free_kb=200000000
"""


class FakeDocker:
    """Answers the docker CLI calls the lab makes; records every call."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.networks: set[str] = set()
        self.envs: list[dict[str, str] | None] = []
        # Images "on Docker Hub" by their declared ports; pulling makes them local.
        self.registry: dict[str, dict[str, Any]] = {}
        self.local: set[str] = set()
        self.probes: list[list[str]] = []
        self.answers = True
        # Commands run on a lab host over ssh (the part after the host).
        self.remote: list[list[str]] = []
        # Commands that can be ended while they run (builds, readiness waits).
        self.cancellable: list[list[str]] = []

    def __call__(  # noqa: PLR0911, PLR0912 - one branch per docker command
        self,
        argv: list[str],
        timeout: int,
        env: dict[str, str] | None,
        log: Path | None,
        cancel: threading.Event | None = None,
    ) -> tuple[int, str]:
        del timeout
        if cancel is not None:
            self.cancellable.append(argv)
            if cancel.is_set():
                return 130, "stopped"
        self.calls.append(argv)
        if log is not None:
            with log.open("a") as handle:
                handle.write("fake docker " + " ".join(argv[1:4]) + "\n")
        if argv[0] == "ssh-keygen":
            key = Path(argv[argv.index("-f") + 1])
            key.write_text("PRIVATE\n")
            key.with_suffix(".pub").write_text(f"ssh-ed25519 {HOST_KEY} strix-lab\n")
            return 0, ""
        if argv[0] == "ssh-keyscan":
            banner = f"# {argv[-1]}:22 SSH-2.0-OpenSSH_9.6\n"
            return 0, f"{banner}[{argv[-1]}]:2222 ssh-ed25519 {HOST_KEY}\n"
        if argv[0] == "ssh":
            command = argv[-1]
            if "docker version --format" in command:
                return 0, HOST_CHECK
            if command.startswith("df -Pk"):
                return 0, "200000000\n"
            inner = shlex.split(command)
            self.remote.append(inner)
            if inner[:2] == ["docker", "inspect"]:
                return 0, json.dumps({n: {"IPAddress": "10.9.0.2"} for n in self.networks})
            if inner[:2] == ["docker", "compose"] and "ps" in inner and "-q" in inner:
                return 0, "c0ffee\n"
            return self(inner, 0, env, log)
        if argv[1:3] == ["network", "inspect"]:
            return (0, "[]") if argv[3] in self.networks else (1, "No such network")
        if argv[1:3] == ["network", "create"]:
            self.networks.add(argv[-1])
            return 0, ""
        if argv[1:3] == ["image", "inspect"]:
            image = argv[-1]
            if image in self.local:
                return 0, json.dumps(self.registry[image]) + "\n"
            return 1, f"Error: No such image: {image}"
        if argv[1] == "pull":
            if argv[-1] in self.registry:
                self.local.add(argv[-1])
                return 0, ""
            return 1, "pull access denied"
        if argv[1] == "run" and "nc -z" in " ".join(argv):
            self.probes.append(argv)
            return (0, "") if self.answers else (1, "")
        if "config" in argv:
            self.envs.append(env)
            path = Path(argv[argv.index("-f") + 1])
            doc = yaml.safe_load(path.read_text())
            doc["name"] = argv[argv.index("-p") + 1]
            # Like docker compose: build contexts resolve against the project directory.
            base = Path(argv[argv.index("--project-directory") + 1])
            for spec in (doc.get("services") or {}).values():
                build = spec.get("build")
                if isinstance(build, str):
                    build = spec["build"] = {"context": build}
                if isinstance(build, dict):
                    build["context"] = str((base / build.get("context", ".")).resolve())
            return 0, json.dumps(doc)
        if "ps" in argv:
            return 0, json.dumps({"Service": "web", "State": "running"}) + "\n"
        return 0, ""


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _commit(repo: Path, files: dict[str, str], message: str) -> str:
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", message)
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def upstream(tmp_path: Path) -> Path:
    repo = tmp_path / "upstream"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    compose = {
        "services": {
            "web": {"image": "nginx:alpine", "ports": ["8080:80"]},
            "db": {"image": "postgres:16"},
        }
    }
    _commit(repo, {"docker-compose.yml": yaml.safe_dump(compose), "app/upload.py": "v1\n"},
            "initial")  # fmt: skip
    return repo


@pytest.fixture
def lab_web(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[Client, WebState, FakeDocker]]:
    # WebState exports its custom skills dir. Setting it first makes monkeypatch
    # restore the variable (to unset) afterwards; delenv alone records nothing.
    monkeypatch.setenv("STRIX_SKILLS_DIR", "")
    monkeypatch.delenv("STRIX_SKILLS_DIR")
    monkeypatch.setenv("STRIX_MCP_CONFIG", str(tmp_path / "mcp-servers.json"))
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "0")
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "60")
    monkeypatch.setenv("LLM_API_KEY", "server-secret")
    script = tmp_path / "fake_scan.py"
    script.write_text(_FAKE_SCAN, encoding="utf-8")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    jobs = JobManager(data_dir, strix_command=[sys.executable, str(script)])
    docker = FakeDocker()
    lab = Lab(data_dir, jobs, runner=docker, allow_local_repos=True, advisory_fetch=lambda _: None)
    state = WebState(
        data_dir=data_dir, auth=WebAuth(secret=b"s" * 48, password=PASSWORD), jobs=jobs, lab=lab
    )
    # An instance with no monthly limit starts nothing by itself (see
    # ``spend.Limit``), so the lab under test is given one.
    state.limit.set(1000, "usd")
    httpd, url = serve_in_thread(state)
    client = Client(url)
    client.login()
    try:
        yield client, state, docker
    finally:
        jobs.shutdown()
        httpd.shutdown()
        httpd.server_close()


def _wait(predicate: Any, timeout: float = 15.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError("condition not met in time")


def _scans(state: WebState) -> list[dict[str, Any]]:
    folder = state.data_dir / "scans"
    if not folder.is_dir():
        return []
    files = sorted(folder.glob("*.json"), key=lambda p: p.stat().st_mtime_ns)
    return [json.loads(p.read_text()) for p in files]


def _add_project(client: Client, upstream: Path, **deploy: Any) -> str:
    status, payload = client.post("/api/lab/projects/create", {"repo_url": str(upstream)})
    assert status == 200, payload
    project_id = payload["project"]["id"]
    _wait(lambda: client.get(f"/api/lab/project?id={project_id}")[1]["project"]["state"] == "ready")
    if deploy:
        status, payload = client.post(
            "/api/lab/projects/update", {"id": project_id, "deploy": deploy}
        )
        assert status == 200, payload
    return project_id


def test_project_clone_refs_and_compose_detection(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, _, _ = lab_web
    project_id = _add_project(client, upstream)
    status, refs = client.get(f"/api/lab/refs?id={project_id}")
    assert status == 200 and refs["default_branch"] == "main"
    assert [b["name"] for b in refs["branches"]] == ["main"]
    status, found = client.get(f"/api/lab/compose?id={project_id}")
    assert status == 200, found
    (candidate,) = found["candidates"]
    assert candidate["file"] == "docker-compose.yml"
    web = next(s for s in candidate["services"] if s["name"] == "web")
    assert web["ports"] == [80]
    # The same repository cannot be added twice.
    status, payload = client.post("/api/lab/projects/create", {"repo_url": str(upstream)})
    assert status == 400 and "already" in payload["error"]


def test_one_day_deploys_both_versions_then_starts_the_scan(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, docker = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, "Fix path traversal")
    project_id = _add_project(
        client, upstream, mode="compose", compose_file="docker-compose.yml",
        entry_service="web", port=80, env="ADMIN_PASSWORD=lab",
    )  # fmt: skip
    status, payload = client.post(
        "/api/lab/launch",
        {"id": project_id, "kind": "one_day", "fix": fix, "max_budget_usd": 3,
         "advisory": {"id": "GHSA-abcd-efgh-ijkm", "summary": "Traversal", "cwes": ["CWE-22"]}},
    )  # fmt: skip
    assert status == 200, payload
    run = payload["run"]
    scan = _wait(lambda: _scans(state))[0]
    argv = scan["argv"]
    assert scan["network"] == f"strixlab-{project_id}"
    assert f"--target=http://patched.{project_id}.lab:80" in argv
    assert f"--target=http://vulnerable.{project_id}.lab:80" in argv
    trees = [a for a in argv if a.startswith("--target=/")]
    assert len(trees) == 2 and all(Path(t.split("=", 1)[1]).is_dir() for t in trees)
    assert "--skills=research/one_day" in argv and "--scope-mode=full" in argv
    instruction = next(a for a in argv if a.startswith("--instruction="))
    assert "GHSA-abcd-efgh-ijkm" in instruction and "+v2 checks paths" in instruction
    # Every finding has to come back as an exploit anyone can run, not a story.
    assert "production grade" in instruction
    assert "The target is an argument" in instruction
    assert "nothing of this lab is left in it" in instruction
    assert "which versions it covers" in instruction
    # Both versions went up through the sanitized file, nothing was published,
    # and compose never saw the server's own secrets.
    ups = [c for c in docker.calls if "up" in c]
    assert len(ups) == 2
    for env in docker.envs:
        assert env == {"ADMIN_PASSWORD": "lab"}
    compose = json.loads(
        (state.data_dir / ".web/lab/deploy" / f"{project_id}-patched.compose.json").read_text()
    )
    assert "ports" not in compose["services"]["web"]
    _, project = client.get(f"/api/lab/project?id={project_id}")
    assert {r["run"] for r in project["runs"]} == {run}
    assert project["project"]["deployments"]["patched"]["state"] == "up"
    # The run list shows it as a lab run.
    _, runs = client.get("/api/runs")
    entry = next(r for r in runs["runs"] if r["name"] == run)
    assert entry["lab"]["kind"] == "one_day"


def test_a_failed_deployment_fails_the_run_with_the_reason(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, _ = lab_web
    bad = {"services": {"web": {"image": "x", "privileged": True}}}
    _commit(upstream, {"docker-compose.yml": yaml.safe_dump(bad)}, "privileged")
    project_id = _add_project(
        client, upstream, mode="compose", compose_file="docker-compose.yml", entry_service="web"
    )
    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload
    run = payload["run"]
    _wait(lambda: state.jobs.read_job(run)["state"] == "failed")
    job = state.jobs.read_job(run)
    assert "privileged" in job["error"]
    assert "privileged" in state.jobs.read_log(run)
    assert _scans(state) == []


def test_resuming_a_lab_run_brings_its_app_back_first(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, docker = lab_web
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "0.5")
    project_id = _add_project(client, upstream, mode="image", image="nginx:alpine", port=80)
    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload
    run = payload["run"]
    _wait(lambda: _scans(state))
    # When the scan ends its deployment is torn down to free the disk.
    _wait(lambda: not client.get(f"/api/lab/project?id={project_id}")[1]["project"]["deployments"])
    assert any("down" in c for c in docker.calls)
    ups_before = sum(1 for c in docker.calls if "up" in c)
    status, payload = client.post("/api/scans/resume", {"run": run})
    assert status == 200, payload
    _wait(lambda: len(_scans(state)) == 2)
    assert sum(1 for c in docker.calls if "up" in c) == ups_before + 1
    resumed = _scans(state)[-1]
    assert f"--resume={run}" in resumed["argv"]
    assert resumed["network"] == f"strixlab-{project_id}"


def test_the_web_port_is_picked_from_what_an_image_declares() -> None:
    assert pick_port(["22/tcp", "3000/tcp"]) == 3000  # gitea
    assert pick_port(["80/tcp", "3000/tcp"]) == 80
    assert pick_port(["22/tcp", "8443/tcp"]) == 8443
    assert pick_port(["53/udp", "9999/tcp"]) == 9999
    assert pick_port(["5432/tcp"]) is None
    assert pick_port([]) is None


def test_an_image_without_a_port_is_reached_on_the_port_it_declares(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, docker = lab_web
    docker.registry["gitea/gitea:latest"] = {"22/tcp": {}, "3000/tcp": {}}
    project_id = _add_project(client, upstream, mode="image", image="gitea/gitea:latest")
    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload
    scan = _wait(lambda: _scans(state))[0]
    assert f"--target=http://target.{project_id}.lab:3000" in scan["argv"]
    # The scan started only after the app answered on that port.
    assert docker.probes and all(p[-3:-1] == [f"target.{project_id}.lab", "3000"]
                                 for p in docker.probes)  # fmt: skip
    _, project = client.get(f"/api/lab/project?id={project_id}")
    deploy = project["project"]["deploy"]
    assert deploy["port"] is None and deploy["detected_port"] == 3000
    assert deploy["exposed_ports"] == ["22/tcp", "3000/tcp"]
    deployment = project["project"]["deployments"]["target"]
    assert deployment["url"] == f"http://target.{project_id}.lab:3000"
    # Another image forgets what was read from the first one.
    client.post("/api/lab/projects/update", {"id": project_id, "deploy": {"image": "x/y:1"}})
    _, project = client.get(f"/api/lab/project?id={project_id}")
    assert state.lab.deployer.port_for(project["project"]) == 80


def test_an_app_that_never_answers_fails_its_run_with_the_reason(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, docker = lab_web
    monkeypatch.setenv("STRIX_LAB_READY_TIMEOUT", "10")
    docker.answers = False
    project_id = _add_project(client, upstream, mode="image", image="nginx:alpine", port=8080)
    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload
    run = payload["run"]
    _wait(lambda: state.jobs.read_job(run)["state"] == "failed")
    error = state.jobs.read_job(run)["error"]
    assert f"Nothing answered at target.{project_id}.lab:8080 within 10s" in error
    assert "Set the port" in error
    assert _scans(state) == []
    _, project = client.get(f"/api/lab/project?id={project_id}")
    assert project["project"]["deployments"]["target"]["state"] == "failed"
    assert "=== app logs" in state.lab.deployer.read_log(project_id, "target")


def test_resuming_after_the_port_changed_says_so(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, _ = lab_web
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "0.5")
    project_id = _add_project(client, upstream, mode="image", image="nginx:alpine", port=80)
    _, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    run = payload["run"]
    _wait(lambda: _scans(state))
    _wait(lambda: not client.get(f"/api/lab/project?id={project_id}")[1]["project"]["deployments"])
    _wait(lambda: not state.jobs.is_active(run))
    client.post("/api/lab/projects/update", {"id": project_id, "deploy": {"port": 8080}})
    status, payload = client.post("/api/scans/resume", {"run": run})
    assert status == 200, payload
    _wait(lambda: state.jobs.read_job(run)["state"] == "failed")
    assert "its port changed" in state.jobs.read_job(run)["error"]
    assert len(_scans(state)) == 1


def test_host_keys_and_checks_are_parsed() -> None:
    keys = parse_keyscan(f"# comment\nexample.org ssh-ed25519 {HOST_KEY}\nx ssh-dss AAAA\nbad\n")
    assert keys == [("ssh-ed25519", HOST_KEY)]
    # The same text ssh-keygen -l prints for this key.
    assert fingerprint(HOST_KEY) == "SHA256:" + __import__("base64").b64encode(
        __import__("hashlib").sha256(__import__("base64").b64decode(HOST_KEY)).digest()
    ).decode().rstrip("=")
    caps = parse_check(HOST_CHECK)
    assert caps["docker"] == "27.1.0" and caps["compose"] == "2.26.1" and caps["cpus"] == 16
    assert caps["kvm"] is False and caps["free_bytes"] == 200000000 * 1024
    denied = parse_check(HOST_CHECK.replace("docker=27.1.0", "docker=permission denied"))
    assert denied["docker"] is None and "permission denied" in denied["docker_error"]


def test_apps_run_on_a_lab_host_behind_a_relay(  # noqa: PLR0915 - one end-to-end story
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, docker = lab_web
    sent: list[tuple[str, str, bytes]] = []

    def fake_send(_self: LabHosts, name: str, command: str, write: Any) -> None:
        buffer = io.BytesIO()
        write(buffer)
        sent.append((name, command, buffer.getvalue()))

    monkeypatch.setattr(LabHosts, "send", fake_send)
    status, payload = client.get("/api/lab/hosts")
    assert status == 200 and payload["public_key"].startswith("ssh-ed25519 ")
    assert payload["relay_public_key"].startswith("ssh-ed25519 ")
    status, payload = client.post(
        "/api/lab/hosts/add",
        {"name": "vps", "user": "strixlab", "host": "203.0.113.7", "port": 2222},
    )
    assert status == 200, payload
    assert payload["host"]["trusted"] is False
    assert payload["host"]["fingerprints"] == [f"ssh-ed25519 {fingerprint(HOST_KEY)}"]
    deploy = {"mode": "compose", "compose_file": "docker-compose.yml", "entry_service": "web",
              "port": 80, "host": "vps"}  # fmt: skip
    project_id = _add_project(client, upstream)
    # Nothing runs on a host before its key is confirmed.
    status, payload = client.post("/api/lab/projects/update", {"id": project_id, "deploy": deploy})
    assert status == 400 and "Confirm the host key" in payload["error"]
    status, payload = client.post("/api/lab/hosts/trust", {"name": "vps"})
    assert status == 200, payload
    assert payload["host"]["error"] is None and payload["host"]["caps"]["cpus"] == 16
    known_hosts = state.data_dir / ".web/lab/ssh/known_hosts"
    assert known_hosts.read_text() == f"strixlab-vps ssh-ed25519 {HOST_KEY}\n"
    status, payload = client.post("/api/lab/projects/update", {"id": project_id, "deploy": deploy})
    assert status == 200, payload

    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload
    scan = _wait(lambda: _scans(state))[0]
    # Scans see the usual private URL on the local lab network.
    assert f"--target=http://target.{project_id}.lab:80" in scan["argv"]
    assert scan["network"] == f"strixlab-{project_id}"
    # Every ssh call pins the confirmed key and logs in as the host's user.
    ssh_calls = [c for c in docker.calls if c[0] == "ssh"]
    assert ssh_calls
    for call in ssh_calls:
        assert "StrictHostKeyChecking=yes" in call and "HostKeyAlias=strixlab-vps" in call
        assert f"UserKnownHostsFile={known_hosts}" in call
        assert call[-7:-1] == ["-p", "2222", "-l", "strixlab", "--", "203.0.113.7"]
    # The version and its compose file went to the host; compose runs there on them.
    root = "/home/strixlab/strix-lab"
    (tree_upload,) = [c for _, c, _ in sent if "tar -xf" in c]
    assert f"{root}/trees/{project_id}/target-" in tree_upload
    (_, _, compose_bytes) = next(x for x in sent if "cat >" in x[1])
    assert str(state.data_dir) not in compose_bytes.decode()
    up = next(c for c in docker.remote if "up" in c)
    assert f"{root}/compose/{project_id}-target.json" in up
    assert f"strixlab-{project_id}-remote" in docker.networks
    # A relay on the local network answers for the app under its usual name.
    create = next(c for c in docker.calls if c[:2] == ["docker", "create"])
    assert create[create.index("--network-alias") + 1] == f"target.{project_id}.lab"
    assert create[create.index("--network") + 1] == f"strixlab-{project_id}"
    assert "0.0.0.0:80:10.9.0.2:80" in create
    # The relay gets the tunnel-only key, never the one that runs Docker on the host.
    (copy_key,) = [
        c for c in docker.calls if c[:2] == ["docker", "cp"] and c[-1].endswith(":/lab/key")
    ]
    assert copy_key[2].endswith("id_ed25519_relay")
    # The app was checked on the host itself, then through the relay.
    assert any(c[:2] == ["docker", "run"] and "nc -z" in " ".join(c) for c in docker.remote)
    assert len(docker.probes) >= 2
    # A host in use cannot be removed.
    status, payload = client.post("/api/lab/hosts/remove", {"name": "vps"})
    assert status == 409 and "still use" in payload["error"]


def test_a_host_is_set_up_with_a_password_that_is_kept_nowhere(
    lab_web: tuple[Client, WebState, FakeDocker], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, _ = lab_web
    secret = "correct horse battery staple"  # noqa: S105 - a test value
    sessions: list[tuple[list[str], str]] = []
    said = "STRIXLAB: created the user strixlab\nSTRIXLAB: forwarding=yes\nSTRIXLAB: done\n"

    def fake_session(_self: LabHosts, argv: list[str], password: str) -> tuple[int, str]:
        sessions.append((argv, password))
        return 0, said

    monkeypatch.setattr(LabHosts, "password_session", fake_session)
    client.post("/api/lab/hosts/add", {"name": "vps", "user": "strixlab", "host": "203.0.113.7"})
    body = {"name": "vps", "login": "root", "password": secret, "install_docker": True}
    # Not before the operator confirmed the host key: the password would go to
    # whoever answers at that address.
    status, payload = client.post("/api/lab/hosts/set-up", body)
    assert status == 400 and "Confirm the host key" in payload["error"]
    assert not sessions
    client.post("/api/lab/hosts/trust", {"name": "vps"})

    status, payload = client.post("/api/lab/hosts/set-up", body)
    assert status == 200, payload
    assert payload["host"]["error"] is None
    assert payload["host"]["setup"] == ["created the user strixlab"]
    ((argv, password),) = sessions
    assert password == secret
    assert secret not in " ".join(argv)
    # The pinned key, and the admin login rather than the lab's user.
    assert "StrictHostKeyChecking=yes" in argv and "HostKeyAlias=strixlab-vps" in argv
    assert argv[argv.index("-l") + 1] == "root"
    script = base64.b64decode(argv[-1].split("printf %s ", 1)[1].split(" ", 1)[0]).decode()
    keys = client.get("/api/lab/hosts")[1]
    assert keys["public_key"] in script
    assert f'command="/bin/false",restrict,port-forwarding {keys['relay_public_key']}' in script
    assert "U=strixlab" in script and "[ yes = yes ]" in script
    # Nothing the server keeps holds the password.
    for path in state.data_dir.rglob("*"):
        if path.is_file():
            assert secret.encode() not in path.read_bytes(), path

    said = "Permission denied, please try again.\n"
    status, payload = client.post("/api/lab/hosts/set-up", body)
    assert status == 400 and "refused root" in payload["error"]
    said = "STRIXLAB: forwarding=no\nSTRIXLAB: done\n"
    status, payload = client.post("/api/lab/hosts/set-up", body)
    assert status == 200 and "AllowTcpForwarding no" in payload["host"]["error"]


def test_watch_reviews_new_commits_and_chases_silent_fixes(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)
    client.post(
        "/api/lab/projects/update",
        {"id": project_id, "watch": {"per_scan_budget": 2, "daily_budget": 10}},
    )
    status, payload = client.post("/api/lab/watch", {"id": project_id, "enabled": True})
    assert status == 200, payload
    head = _git(upstream, "rev-parse", "HEAD")
    assert payload["project"]["watch"]["last_reviewed"] == head
    # Turning it on reviews nothing from the past.
    status, payload = client.post("/api/lab/watch/check", {"id": project_id})
    assert payload["entry"]["status"] == "idle"

    _commit(upstream, {"app/ui.py": "dark\n"}, "Add dark mode")
    fix = _commit(upstream, {"app/upload.py": "safe\n"}, "Sanitize upload paths (traversal)")
    status, payload = client.post("/api/lab/watch/check", {"id": project_id})
    assert status == 200, payload
    entry = payload["entry"]
    assert entry["status"] == "launched" and len(entry["runs"]) == 2
    assert [s["sha"] for s in entry["suspects"]] == [fix]
    _wait(lambda: len(_scans(state)) == 2)
    scans = _scans(state)
    diff = next(s for s in scans if "--scope-mode=diff" in s["argv"])
    assert f"--diff-base={head}" in diff["argv"]
    silent = next(s for s in scans if s is not diff)
    assert any(fix in a for a in silent["argv"] if a.startswith("--instruction="))
    assert diff["network"] is None  # source only: the watch does not deploy by default
    # While those run, the next check waits instead of piling scans up.
    status, payload = client.post("/api/lab/watch/check", {"id": project_id})
    assert payload["entry"]["status"] == "skipped"


def test_watch_respects_the_daily_budget(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)
    client.post(
        "/api/lab/projects/update",
        {"id": project_id, "watch": {"per_scan_budget": 5, "daily_budget": 1}},
    )
    client.post("/api/lab/watch", {"id": project_id, "enabled": True})
    base = _git(upstream, "rev-parse", "HEAD")
    _commit(upstream, {"app/ui.py": "x\n"}, "Feature")
    _, payload = client.post("/api/lab/watch/check", {"id": project_id})
    assert payload["entry"]["runs"] == []
    assert "budget" in payload["entry"]["message"]
    project = state.lab.projects.require(project_id)
    assert project["watch"]["last_reviewed"] == base  # the commits wait for tomorrow


def test_lab_routes_need_a_login(lab_web: tuple[Client, WebState, FakeDocker]) -> None:
    client, _, _ = lab_web
    anonymous = Client(client.base)
    status, _ = anonymous.get("/api/lab")
    assert status == 401
    status, _ = anonymous.post("/api/lab/projects/create", {"repo_url": "https://github.com/a/b"})
    assert status == 401


def test_compose_warnings_on_stderr_do_not_break_rendering() -> None:
    # Compose prints e.g. "the attribute `version` is obsolete" on stderr.
    code, output = run_command(
        ["sh", "-c", 'echo \'{"services": {}}\'; echo "level=warning msg=obsolete" >&2'], 10
    )
    assert code == 0 and json.loads(output) == {"services": {}}
    code, output = run_command(["sh", "-c", "echo boom >&2; exit 3"], 10)
    assert code == 3 and "boom" in output


def test_a_service_with_a_build_is_built_from_the_checkout(tmp_path: Path) -> None:
    doc = {
        "services": {
            "web": {
                "build": {"context": str(tmp_path)},
                "image": "ghcr.io/acme/app:latest",
                "pull_policy": "always",
            },
            "db": {"image": "mariadb:10"},
        }
    }
    clean, notes = sanitize_compose(
        doc, tree=tmp_path, project_id="demo-ab12", slot="vulnerable", entry_service="web",
        network="strixlab-demo-ab12",
    )  # fmt: skip
    web = clean["services"]["web"]
    assert "image" not in web and "pull_policy" not in web
    assert clean["services"]["db"]["image"] == "mariadb:10"
    assert any("built from this version" in n for n in notes)


def test_compose_detection_marks_supporting_services(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, _, _ = lab_web
    infra_only = {"services": {"postgres": {"image": "postgres", "ports": ["5432:5432"]},
                               "mysql": {"image": "mysql:8", "ports": ["3306:3306"]}}}  # fmt: skip
    _commit(upstream, {"docker-compose.dev.yml": yaml.safe_dump(infra_only)}, "dev dbs")
    project_id = _add_project(client, upstream)
    _, found = client.get(f"/api/lab/compose?id={project_id}")
    files = {c["file"]: {s["name"]: s["infra"] for s in c["services"]} for c in found["candidates"]}
    assert files["docker-compose.dev.yml"] == {"postgres": True, "mysql": True}
    assert files["docker-compose.yml"] == {"web": False, "db": True}


def test_the_setup_agent_reads_the_docs_and_deploys_until_it_works(
    lab_web: tuple[Client, WebState, FakeDocker], tmp_path: Path
) -> None:
    client, state, docker = lab_web
    repo = tmp_path / "noapp"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(
        repo,
        {
            "README.md": "Run `npm start`; it listens on 3000 and needs Postgres.\n",
            "package.json": "{}",
        },
        "initial",
    )
    good = (
        "services:\n"
        "  web:\n"
        "    build:\n"
        "      context: .\n"
        "      dockerfile_inline: |\n"
        "        FROM node:20\n"
        "        COPY . /app\n"
        '        CMD ["npm", "start"]\n'
        "    ports: ['3000:3000']\n"
        "  db:\n"
        "    image: postgres:16\n"
    )
    replies = [
        '{"thought": "Docs first.", "action": "read", "paths": ["README.md", "../../etc/passwd"]}',
        '{"action": "deploy", "entry_service": "api", "port": 3000}\n```yaml\n' + good + "```",
        '{"action": "deploy", "entry_service": "web", "port": 3000}\n```yaml\n'
        + good.replace("  db:\n", "    privileged: true\n  db:\n")
        + "```",
        "I think the yaml is fine now",
        '```json\n{"action": "deploy", "entry_service": "web", "port": 3000, '
        '"credentials": "admin / lab-pass", "notes": "Node 20 build, Postgres 16."}\n```\n'
        "```yaml\n" + good + "```",
    ]
    seen: list[list[dict[str, str]]] = []

    def model(system: str, messages: list[dict[str, str]]) -> str:
        assert "setup agent" in system
        seen.append([dict(m) for m in messages])
        return replies[len(seen) - 1]

    state.lab.setup._ask = model
    status, payload = client.post("/api/lab/projects/create", {"repo_url": str(repo)})
    assert status == 200, payload
    project_id = payload["project"]["id"]
    _wait(lambda: client.get(f"/api/lab/project?id={project_id}")[1]["project"]["state"] == "ready")

    status, payload = client.post("/api/lab/setup/start", {"id": project_id})
    assert status == 200, payload
    assert client.post("/api/lab/setup/start", {"id": project_id})[0] == 400  # one at a time
    state.lab.setup.wait(project_id, 30)
    _, setup = client.get(f"/api/lab/setup?id={project_id}")
    assert setup["state"] == "done", setup["log"]
    assert setup["attempts"] == 2  # the missing service never reached Docker

    # The survey showed the docs; a read outside the repository was refused.
    assert "listens on 3000" in seen[0][0]["content"]
    assert "outside the repository" in seen[1][-1]["content"]
    assert "is not one of the services" in seen[2][-1]["content"]
    assert "privileged" in seen[3][-1]["content"]
    assert "ONE JSON object" in seen[4][-1]["content"]
    assert "deploy attempt 2/5" in setup["log"]

    _, project = client.get(f"/api/lab/project?id={project_id}")
    deploy = project["project"]["deploy"]
    assert (deploy["mode"], deploy["entry_service"], deploy["port"]) == ("auto", "web", 3000)
    assert deploy["recipe"]["verified"] is True
    assert deploy["recipe"]["credentials"] == "admin / lab-pass"
    assert project["project"]["deployments"]["setup"]["state"] == "up"
    config = [c for c in docker.calls if "config" in c][-1]
    tree = project["project"]["deployments"]["setup"]["tree"]
    assert config[config.index("--project-directory") + 1] == tree
    assert config[config.index("-f") + 1].endswith(f"{project_id}-setup.recipe.yaml")

    # Scans are told the login the agent set up.
    sha = project["project"]["deployments"]["setup"]["sha"]
    where = state.lab._where(
        project["project"],
        {"slots": {"target": sha}, "urls": {"target": "http://x"}, "deployed": True},
    )
    assert "Login set up by the lab: admin / lab-pass" in where


def test_setup_agent_replies_are_parsed_leniently() -> None:
    action = parse_reply(
        'Sure!\n{"action": "deploy", "entry_service": "a", "port": "80"}\n'
        "```yml\nservices: {a: {image: x}}\n```"
    )
    assert action["compose"].strip() == "services: {a: {image: x}}"
    assert check_compose(action["compose"], "a", action["port"]) == ("a", 80)
    with pytest.raises(ValueError, match="no services"):
        check_compose("version: '3'", "a", 80)
    with pytest.raises(ValueError, match="port"):
        check_compose("services: {a: {image: x}}", "a", "http")


# -- which commit is the vulnerable one ------------------------------------------


def _release_repo(tmp_path: Path, *, cite: bool = False, tag: bool = True) -> Path:
    """A repo shaped like a real one: a fix, then a release commit after it."""
    repo = tmp_path / "upstream-release"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(
        repo,
        {"app.py": "def run(x):\n    return eval(x)\n", "pom.xml": "<version>1.0</version>"},
        "initial",
    )
    if tag:
        _git(repo, "tag", "v1.0")
    _commit(repo, {"app.py": "def run(x):\n    return int(x)\n"},
            "Fix injection in run()" + (" (CVE-2024-9999)" if cite else ""))  # fmt: skip
    _commit(repo, {"README.md": "v1.1\n"}, "docs: note the release")
    release = _commit(repo, {"pom.xml": "<version>1.1</version>", "CHANGELOG.md": "1.1\n"},
                      "[maven-release-plugin] prepare release 1.1")  # fmt: skip
    _git(repo, "tag", "v1.1")
    (repo / "release.sha").write_text(release)
    return repo


def _projects_for(tmp_path: Path, repo: Path) -> tuple[Projects, str]:
    projects = Projects(tmp_path / "data", allow_local_repos=True)
    project = projects.create({"repo_url": str(repo), "name": "r"})
    _wait(lambda: projects.require(project["id"]).get("state") == "ready")
    return projects, project["id"]


def test_a_real_patch_commit_still_uses_its_parent(tmp_path: Path) -> None:
    repo = tmp_path / "plain"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"app.py": "eval(x)\n"}, "initial")
    fix = _commit(repo, {"app.py": "int(x)\n"}, "Fix it")
    projects, pid = _projects_for(tmp_path, repo)
    refs = projects.one_day_refs(pid, fix)
    assert refs["kind"] == "patch"
    assert refs["fix"] == fix
    assert refs["vulnerable"] == projects.commit_info(pid, fix)["parents"][0]
    assert refs["note"] == ""


def test_a_release_commit_does_not_make_its_parent_the_vulnerable_version(
    tmp_path: Path,
) -> None:
    """The bug this guards: the parent of a release already carries the fix."""
    repo = _release_repo(tmp_path)
    release = (repo / "release.sha").read_text()
    projects, pid = _projects_for(tmp_path, repo)
    refs = projects.one_day_refs(pid, release)

    assert refs["kind"] == "release"
    assert refs["vulnerable"] == projects.resolve(pid, "v1.0")
    # The old answer -- the parent -- is a tree that already contains the fix.
    parent = projects.commit_info(pid, release)["parents"][0]
    assert refs["vulnerable"] != parent
    assert "only changes release metadata" in refs["note"]
    assert "v1.0" in refs["note"]


def test_the_fix_is_found_by_the_advisory_it_names(tmp_path: Path) -> None:
    repo = _release_repo(tmp_path, cite=True)
    release = (repo / "release.sha").read_text()
    projects, pid = _projects_for(tmp_path, repo)
    refs = projects.one_day_refs(pid, release, advisory_ids=["CVE-2024-9999"])

    assert refs["kind"] == "patch"
    assert projects.commit_info(pid, refs["fix"])["subject"].startswith("Fix injection")
    # Its parent is the vulnerable version, and it still has the bug.
    tree = projects.commit_info(pid, refs["vulnerable"])
    assert tree["subject"] == "initial"
    assert "CVE-2024-9999" in refs["note"] or "the fix itself was used" in refs["note"]


def test_an_unknown_shape_keeps_the_parent_but_says_so(tmp_path: Path) -> None:
    repo = _release_repo(tmp_path, tag=False)
    release = (repo / "release.sha").read_text()
    projects, pid = _projects_for(tmp_path, repo)
    refs = projects.one_day_refs(pid, release)
    assert refs["kind"] == "unknown"
    assert refs["vulnerable"] == projects.commit_info(pid, release)["parents"][0]
    assert "Check that the vulnerable version really is" in refs["note"]


def test_metadata_only_commits_are_not_fixes(tmp_path: Path) -> None:
    repo = _release_repo(tmp_path)
    release = (repo / "release.sha").read_text()
    projects, pid = _projects_for(tmp_path, repo)
    assert projects.fixes_code(pid, release) is False
    assert projects.fixes_code(pid, projects.resolve(pid, f"{release}~2")) is True
    assert set(projects.changed_files(pid, release)) == {"pom.xml", "CHANGELOG.md"}


def test_every_kind_of_lab_run_asks_for_a_runnable_exploit() -> None:
    """0-day and commit review report findings too, and the rule is the same."""
    assert "working exploit, not a description of one" in _DELIVERABLE
    # Built like a tool: it has to survive a target that is not this one.
    for needed in ("--help", "timeouts", "bounded retry", "exit codes", "proxy"):
        assert needed in _DELIVERABLE, needed
    assert "Running it twice from a clean state" in _DELIVERABLE
    # And it still may not break what it is pointed at.
    assert "marker payload rather than damage" in _DELIVERABLE
    # It says what to do when the exploit is not universal, rather than leaving
    # the agent to quietly report a lab-only one as finished.
    assert "only works against this lab instance" in _DELIVERABLE
    assert "is not finished" in _DELIVERABLE
    assert _RULES != _DELIVERABLE


# -- stopping means stopping -----------------------------------------------------


def test_a_running_command_is_ended_when_the_deployment_is_cancelled(
    tmp_path: Path,
) -> None:
    """The real thing, with a real process: a build does not outlive a stop."""
    cancel = threading.Event()
    log = tmp_path / "run.log"
    started = time.monotonic()
    threading.Timer(0.3, cancel.set).start()
    code, _ = run_command(
        [sys.executable, "-c", "import time; time.sleep(120)"], 120, None, log, cancel
    )
    assert code == 130
    assert time.monotonic() - started < 20, "it did not wait for the command to finish"
    assert "sleep(120)" in log.read_text()


def test_a_command_with_no_cancel_still_returns_its_output() -> None:
    code, out = run_command([sys.executable, "-c", "print('hello')"], 30)
    assert code == 0 and "hello" in out
    code, out = run_command(
        [sys.executable, "-c", "print('hi')"], 30, None, None, threading.Event()
    )
    assert code == 0 and "hi" in out


def test_stopping_the_setup_agent_ends_the_build_and_says_so_at_once(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    """What the operator sees: Stop, and the page says stopped straight away."""
    client, state, _ = lab_web
    project_id = _add_project(client, upstream, mode="auto")
    lab = state.lab
    holding = threading.Event()

    def ask(_system: str, _messages: list[dict[str, str]]) -> str:
        # The model takes its time, as a real one does.
        holding.wait(30)
        return '{"action": "give_up", "reason": "too late"}'

    lab.setup._ask = ask
    lab.setup.start(project_id, {"ref": "HEAD"})
    _wait(lambda: lab.setup.status(project_id).get("state") == "running")

    lab.setup.stop(project_id)
    # Immediately: not after the model answers.
    status = lab.setup.status(project_id)
    assert status["state"] == "stopped"
    assert status["error"] is None
    assert "stopping at your request" in status["log"]

    holding.set()
    lab.setup.wait(project_id, 30)
    # And it stays stopped once the thread unwinds.
    assert lab.setup.status(project_id)["state"] == "stopped"


# -- what the lab remembers between hunts ----------------------------------------


def _run_with(run_dir: Path, coverage: list[dict[str, str]], vulns: list[dict[str, str]]) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "coverage.json").write_text(json.dumps({"entries": coverage}), encoding="utf-8")
    (run_dir / "vulnerabilities.json").write_text(json.dumps(vulns), encoding="utf-8")


def test_a_second_hunt_is_told_what_the_first_one_covered(tmp_path: Path) -> None:
    memory = lab_memory.Memory(tmp_path)
    run_dir = tmp_path / "strix_runs" / "0day-1"
    _run_with(
        run_dir,
        [
            {"surface": "POST /api/import", "risk_area": "XXE", "outcome": "no_issue_found"},
            {
                "surface": "GET /api/export",
                "risk_area": "IDOR",
                "outcome": "needs_follow_up",
                "evidence": "ownership check unread",
            },
        ],
        [{"title": "SSRF in webhook test", "severity": "high", "file": "api/webhooks.py"}],
    )
    memory.absorb("p1", "0day-1", run_dir, sha="a" * 40, kind="zero_day")

    digest = memory.digest("p1")
    assert "POST /api/import" in digest
    assert "Do not redo these" in digest
    assert "Left unfinished (1)" in digest and "GET /api/export" in digest
    assert "ownership check unread" in digest
    assert "SSRF in webhook test" in digest and "duplicate" in digest
    assert memory.summary("p1") == {
        "surfaces": 2, "open_leads": 1, "findings": 1, "runs": 1,
        "updated_at": memory.get("p1")["updated_at"],
        "last": memory.get("p1")["runs"][-1],
    }  # fmt: skip
    assert memory.hunted("p1")["sha"] == "a" * 40


def test_a_lead_that_gets_closed_later_stops_being_a_lead(tmp_path: Path) -> None:
    memory = lab_memory.Memory(tmp_path)
    first, second = tmp_path / "r1", tmp_path / "r2"
    _run_with(first, [{"surface": "S", "risk_area": "R", "outcome": "needs_follow_up"}], [])
    _run_with(second, [{"surface": "S", "risk_area": "R", "outcome": "ruled_out"}], [])
    memory.absorb("p1", "r1", first, sha="a" * 40, kind="zero_day")
    memory.absorb("p1", "r2", second, sha="b" * 40, kind="zero_day")

    assert memory.summary("p1") == {**memory.summary("p1"), "surfaces": 1, "open_leads": 0}
    assert "Left unfinished" not in memory.digest("p1")
    # The same finding twice is one finding.
    _run_with(second, [], [{"title": "T", "severity": "high", "file": "f.py"}])
    memory.absorb("p1", "r2", second, sha="b" * 40, kind="zero_day")
    memory.absorb("p1", "r3", second, sha="c" * 40, kind="zero_day")
    assert memory.summary("p1")["findings"] == 1


def test_published_advisories_are_put_in_front_of_the_agents() -> None:
    sample = [
        {
            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
            "cve_id": "CVE-2026-1",
            "severity": "critical",
            "summary": "RCE in the import endpoint",
            "published_at": "2026-02-01T00:00:00Z",
            "vulnerabilities": [{"patched_versions": "1.2.3"}],
        }
    ]
    found = lab_memory.advisories("https://github.com/acme/widget", fetch=lambda _url: sample)
    assert found[0]["id"] == "GHSA-aaaa-bbbb-cccc" and found[0]["cve"] == "CVE-2026-1"
    text = lab_memory.advisory_text(found)
    assert "GHSA-aaaa-bbbb-cccc / CVE-2026-1" in text
    assert "fixed in 1.2.3" in text and "RCE in the import endpoint" in text
    assert lab_memory.matches_known("looks like CVE-2026-1 again", found) == ["CVE-2026-1"]
    assert lab_memory.matches_known("something else", found) == []


def test_a_project_that_is_not_on_github_or_cannot_be_reached_is_no_obstacle() -> None:
    assert lab_memory.advisories("https://gitlab.com/acme/widget") == []
    assert lab_memory.advisories("") == []

    def boom(_url: str) -> Any:
        raise OSError("no network")

    assert lab_memory.advisories("https://github.com/acme/widget", fetch=boom) == []
    assert lab_memory.advisory_text([]) == ""


def test_a_zero_day_aims_at_the_latest_release_not_a_moving_branch(tmp_path: Path) -> None:
    repo = tmp_path / "tagged"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"app.py": "v1\n"}, "one")
    _git(repo, "tag", "v1.0.0")
    _commit(repo, {"app.py": "v2\n"}, "two")
    _git(repo, "tag", "v1.1.0")
    _commit(repo, {"app.py": "v3\n"}, "three")
    _git(repo, "tag", "v2.0.0-rc1")
    _commit(repo, {"app.py": "v4 unreleased\n"}, "four")
    projects, pid = _projects_for(tmp_path, repo)

    assert projects.latest_release(pid) == "v1.1.0", "a release candidate is not a release"
    assert projects.resolve(pid, "v1.1.0") != projects.resolve(pid, "main")


def test_a_project_with_no_tags_falls_back_to_the_branch(tmp_path: Path) -> None:
    repo = tmp_path / "untagged"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"app.py": "v1\n"}, "one")
    projects, pid = _projects_for(tmp_path, repo)
    assert projects.latest_release(pid) == ""


# -- the static pass, the listener and the verifier ------------------------------


def test_the_lab_runs_the_static_pass_itself_and_hands_over_the_leads(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(argv: list[str], _timeout: int, _env: Any = None, _log: Any = None,
               _cancel: Any = None) -> tuple[int, str]:  # fmt: skip
        calls.append(argv)
        out = Path(argv[argv.index("-v") + 3].split(":")[0])
        (out / "opengrep.json").write_text(
            json.dumps(
                {
                    "results": [
                        {
                            "check_id": "python.lang.security.audit.subprocess-shell-true",
                            "path": "/src/api/jobs.py",
                            "start": {"line": 42},
                            "extra": {"severity": "ERROR", "message": "shell=True with input"},
                        },
                        {
                            "check_id": "generic.noise",
                            "path": "/src/docs/x.md",
                            "start": {"line": 1},
                            "extra": {"severity": "INFO", "message": "noise"},
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        (out / "gitleaks.json").write_text(json.dumps([{"RuleID": "aws"}]), encoding="utf-8")
        return 0, ""

    tree = tmp_path / "tree"
    tree.mkdir()
    baseline = lab_sast.Baseline(tmp_path, runner=runner, image="sandbox:test")
    result = baseline.ensure("p1", "a" * 40, tree)

    assert result["ran"] is True
    assert [lead["where"] for lead in result["leads"]] == ["api/jobs.py:42"], "INFO is noise"
    assert result["secrets"] == 1
    run = calls[0]
    assert run[:3] == ["docker", "run", "--rm"]
    assert "--network" in run and run[run.index("--network") + 1] == "none"
    assert f"{tree}:/src:ro" in run, "the checkout is read-only to the tools"
    assert "sandbox:test" in run

    # The agents get it in the prompt and in the checkout, and it is not run twice.
    text = lab_sast.digest(result)
    assert "api/jobs.py:42" in text and "subprocess-shell-true" in text
    assert "Leads, not findings" in text
    assert json.loads((tree / ".strix-lab" / "static-baseline.json").read_text())["ran"] is True
    baseline.ensure("p1", "a" * 40, tree)
    assert len(calls) == 1, "the same commit is not scanned twice"


def test_a_static_pass_that_fails_does_not_stop_the_hunt(tmp_path: Path) -> None:
    def runner(*_args: Any, **_kwargs: Any) -> tuple[int, str]:
        return 1, "docker: no such image"

    baseline = lab_sast.Baseline(tmp_path, runner=runner, image="missing")
    tree = tmp_path / "tree"
    tree.mkdir()
    result = baseline.ensure("p1", "b" * 40, tree)
    assert result["ran"] is False and "no such image" in result["error"]
    assert lab_sast.digest(result) == "", "nothing is claimed about code nobody scanned"


def test_the_out_of_band_listener_runs_on_the_lab_network_and_keeps_its_hits(
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []
    running = False

    def runner(argv: list[str], _timeout: int, _env: Any = None, _log: Any = None,
               _cancel: Any = None) -> tuple[int, str]:  # fmt: skip
        calls.append(argv)
        if argv[1] == "inspect":
            return 0, ("true" if running else "false")
        return 0, "deadbeef"

    oob = lab_oob.Oob(tmp_path, runner=runner, image="python:test")
    host = oob.start("p1")

    assert host == "oob.p1.lab"
    run = next(c for c in calls if c[1] == "run")
    assert run[run.index("--network") + 1] == "strixlab-p1"
    assert run[run.index("--network-alias") + 1] == "oob.p1.lab"
    assert "-p" not in run and "--publish" not in run, "nothing is published to the host"
    assert any(part.endswith("lab_oob_server.py:/srv/oob.py:ro") for part in run)

    hits = oob.hits_dir("p1") / "hits.jsonl"
    hits.write_text(
        '{"at": "2026-12-14T00:00:00+00:00", "kind": "http", "method": "GET", '
        '"path": "/ssrf-ab12", "source": "172.30.0.3"}\n{not json}\n',
        encoding="utf-8",
    )
    assert [h["path"] for h in oob.hits("p1")] == ["/ssrf-ab12"]
    assert "oob.p1.lab/ssrf-" in oob.text("oob.p1.lab")
    oob.clear("p1")
    assert oob.hits("p1") == []


def test_a_single_hunt_checks_its_findings_itself_and_starts_no_second_run(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One run with sub-agents: the map, the areas and the check all happen inside it."""
    client, state, docker = lab_web
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "0.5")
    monkeypatch.setenv("FAKE_SCAN_FINDINGS", "1")
    project_id = _add_project(
        client, upstream, mode="compose", compose_file="docker-compose.yml",
        entry_service="web", port=80,
    )  # fmt: skip
    status, payload = client.post(
        "/api/lab/launch", {"id": project_id, "kind": "zero_day", "max_budget_usd": 3}
    )
    assert status == 200, payload
    hunt = payload["run"]
    instruction = (state.jobs.read_job(hunt) or {})["request"]["instruction"]
    assert "HOW TO WORK" in instruction and "inherit_context=false" in instruction
    assert "BEFORE YOU FINISH" in instruction
    # It files a finding, exits, and the app comes down: nobody else needs it.
    _wait(lambda: any("down" in call for call in docker.calls), timeout=40.0)
    assert [p.stem for p in state.jobs.jobs_dir.glob("*.json")] == [hunt]


def test_the_in_run_check_can_be_turned_off() -> None:
    project = {"deploy": {"verify_findings": False}}
    assert Lab._check_lines(project, {"kind": "zero_day", "phase": ""}) == []
    lines = Lab._check_lines({"deploy": {}}, {"kind": "one_day", "phase": ""})
    assert lines[1] == lab_module._CHECK
    # A campaign's runs are checked by a run of their own, or are not hunts at all.
    for phase in ("map", "review", "verify"):
        assert Lab._check_lines({"deploy": {}}, {"kind": "zero_day", "phase": phase}) == []


def test_a_campaign_review_that_reports_something_is_checked_by_a_second_run(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, docker = lab_web
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "0.5")
    monkeypatch.setenv("FAKE_SCAN_FINDINGS", "1")
    project_id = _add_project(
        client, upstream, mode="compose", compose_file="docker-compose.yml",
        entry_service="web", port=80,
    )  # fmt: skip
    status, payload = client.post(
        "/api/lab/launch",
        {"id": project_id, "kind": "zero_day", "phase": "review", "max_budget_usd": 3},
    )
    assert status == 200, payload
    hunt = payload["run"]

    def verifier() -> str | None:
        for path in state.jobs.jobs_dir.glob("*.json"):
            lab = ((state.jobs.read_job(path.stem) or {}).get("request") or {}).get("lab") or {}
            if lab.get("phase") == "verify" and lab.get("verify_of") == hunt:
                return path.stem
        return None

    name = _wait(verifier, timeout=40.0)
    request = (state.jobs.read_job(name) or {})["request"]
    assert "VERIFIES SOMEBODY ELSE'S WORK" in request["instruction"]
    assert "SSRF in the webhook tester" in request["instruction"]
    assert any(t.endswith(hunt) for t in request["targets"]), "the hunt's own run directory"
    assert str(request["max_budget_usd"]) == "3.0", "the same budget as the hunt it checks"
    # The app it needs is still up: teardown waits for the verifier.
    assert not any("down" in call for call in docker.calls), docker.calls
    state.jobs.stop(name)


def test_the_check_is_skipped_when_there_is_nothing_to_check(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, docker = lab_web
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "0.5")
    project_id = _add_project(
        client, upstream, mode="compose", compose_file="docker-compose.yml",
        entry_service="web", port=80,
    )  # fmt: skip
    status, payload = client.post(
        "/api/lab/launch", {"id": project_id, "kind": "zero_day", "max_budget_usd": 3}
    )
    assert status == 200, payload
    _wait(lambda: any("down" in call for call in docker.calls), timeout=40.0)
    names = [p.stem for p in state.jobs.jobs_dir.glob("*.json")]
    assert len(names) == 1, "a hunt with no findings starts no verifier"


# -- a hunt run in phases ----------------------------------------------------------


class _StubJobs:
    """Just enough of the job manager for a campaign: who is still running."""

    def __init__(self, runs_dir: Path) -> None:
        self.runs_dir = runs_dir
        self.jobs_dir = runs_dir
        self.active: set[str] = set()
        self.stopped: list[str] = []
        self.labs: dict[str, dict[str, Any]] = {}

    def is_active(self, name: str) -> bool:
        return name in self.active

    def stop(self, name: str) -> bool:
        self.stopped.append(name)
        self.active.discard(name)
        return True

    def read_job(self, name: str) -> dict[str, Any] | None:
        return {"request": {"lab": self.labs.get(name, {})}}


class _StubLab:
    """Records what a campaign asks for, without running anything."""

    def __init__(self, jobs: _StubJobs) -> None:
        self.jobs = jobs
        self.launched: list[dict[str, Any]] = []
        # With hold off, a launched run is finished the moment it starts.
        self.hold = True
        self.projects = SimpleNamespace(
            require=lambda _id: {"id": "p1", "name": "widget", "default_branch": "main"},
            resolve=lambda _id, ref: "a" * 40 if ref in {"v2.0.0", "main"} else ref,
        )

    def default_target(self, _project_id: str, _project: Any = None) -> str:
        return "v2.0.0"

    def launch_zero_day(self, project_id: str, body: dict[str, Any]) -> str:
        name = f"run-{len(self.launched)}"
        self.launched.append({"project": project_id, **body})
        if self.hold:
            self.jobs.active.add(name)
        self.jobs.labs[name] = {"phase": body.get("phase"), "project": project_id}
        return name

    def project_users(self, _project_id: str, *, exclude: str | None = None) -> list[str]:
        return [n for n in self.jobs.active if n != exclude]


def _campaign_setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Campaigns, _StubLab, _StubJobs]:
    monkeypatch.setattr(lab_campaign, "POLL_SECONDS", 0.01)
    jobs = _StubJobs(tmp_path / "strix_runs")
    jobs.runs_dir.mkdir(parents=True, exist_ok=True)
    lab = _StubLab(jobs)
    return Campaigns(tmp_path, cast("Any", lab), cast("Any", jobs)), lab, jobs


def _launched(campaigns: Campaigns, campaign_id: str, count: int = 1) -> dict[str, Any] | None:
    """Wait until the campaign itself knows about its runs, not just the lab.

    The stub lab records a launch first; the campaign writes it to disk a moment
    later. Acting on the campaign before that is a race in the test, not a bug
    in the product -- stop() and resume() both read the record.
    """
    record = campaigns.get(campaign_id)
    return record if record and len(record.get("runs") or []) >= count else None


def _stopped(campaigns: Campaigns, campaign_id: str) -> dict[str, Any] | None:
    record = campaigns.get(campaign_id)
    return record if record and record["state"] == "stopped" else None


def test_a_phased_hunt_maps_first_then_reviews_each_area_in_parallel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    campaigns, lab, jobs = _campaign_setup(tmp_path, monkeypatch)
    campaign = campaigns.start("p1", {"parallel": 2, "max_budget_usd": 7, "focus": "the importer"})

    assert campaign["ref"] == "v2.0.0", "the latest release, not the branch"
    _wait(lambda: len(lab.launched) == 1)
    assert lab.launched[0]["phase"] == "map"
    assert lab.launched[0]["max_budget_usd"] == 7

    # The map run inventories three risks and closes one of them.
    (jobs.runs_dir / "run-0").mkdir(parents=True, exist_ok=True)
    (jobs.runs_dir / "run-0" / "coverage.json").write_text(
        json.dumps(
            {
                "entries": [
                    {"surface": "POST /api/import", "risk_area": "Archive handling",
                     "outcome": "needs_follow_up", "evidence": "zip-slip unread"},
                    {"surface": "POST /api/import/v2", "risk_area": "Archive handling",
                     "outcome": "needs_follow_up", "evidence": ""},
                    {"surface": "GET /api/fetch", "risk_area": "SSRF",
                     "outcome": "needs_follow_up", "evidence": ""},
                    {"surface": "/healthz", "risk_area": "Info leak",
                     "outcome": "no_issue_found", "evidence": "static"},
                ]
            }
        ),
        encoding="utf-8",
    )  # fmt: skip
    jobs.active.discard("run-0")

    _wait(lambda: len([x for x in lab.launched if x["phase"] == "review"]) == 2, timeout=20.0)
    reviews = [x for x in lab.launched if x["phase"] == "review"]
    assert "Archive handling" in reviews[0]["focus"], "the biggest area first"
    assert "zip-slip unread" in reviews[0]["focus"], "with what the map run saw"
    assert "the importer" in reviews[0]["focus"], "and what the operator asked for"
    assert "/healthz" not in " ".join(r["focus"] for r in reviews), "a closed surface is not redone"

    record = campaigns.get(campaign["id"])
    assert record is not None
    assert [a["name"] for a in record["areas"]] == ["Archive handling", "SSRF"]
    assert record["phase"] == "review"

    jobs.active.clear()
    _wait(lambda: (campaigns.get(campaign["id"]) or {})["state"] == "done", timeout=20.0)
    done = campaigns.get(campaign["id"])
    assert done is not None and done["phase"] == "done"
    assert len(done["runs"]) == 3, "one map, two reviews; the lab verifies the reviews itself"


def test_a_map_run_that_records_nothing_still_gets_areas_worth_reviewing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    campaigns, lab, _ = _campaign_setup(tmp_path, monkeypatch)
    lab.hold = False
    campaign = campaigns.start("p1", {"parallel": 8})

    _wait(lambda: (campaigns.get(campaign["id"]) or {})["state"] == "done", timeout=30.0)
    record = campaigns.get(campaign["id"])
    assert record is not None
    assert [a["name"] for a in record["areas"]] == [name for name, _ in lab_campaign.FALLBACK_AREAS]
    assert "Unauthenticated surface" in record["areas"][0]["name"]
    reviews = [x for x in lab.launched if x["phase"] == "review"]
    assert len(reviews) == len(lab_campaign.FALLBACK_AREAS)


def test_stopping_a_campaign_stops_the_runs_it_has_in_flight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    campaigns, lab, jobs = _campaign_setup(tmp_path, monkeypatch)
    campaign = campaigns.start("p1", {"parallel": 1})
    _wait(lambda: _launched(campaigns, campaign["id"]))

    campaigns.stop(campaign["id"])
    assert jobs.stopped == ["run-0"]
    record = _wait(lambda: _stopped(campaigns, campaign["id"]))
    assert record["note"] == "Stopped."
    assert len(lab.launched) == 1, "nothing new is started after a stop"


def test_a_campaign_that_outlived_the_server_is_picked_up_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    campaigns, lab, jobs = _campaign_setup(tmp_path, monkeypatch)
    campaign = campaigns.start("p1", {"parallel": 1})
    _wait(lambda: _launched(campaigns, campaign["id"]))
    # As if the server stopped here: the record says working, no thread is left.
    campaigns._threads.clear()  # that is what a restart looks like
    jobs.active.clear()
    lab.hold = False

    fresh = Campaigns(tmp_path, cast("Any", lab), cast("Any", jobs))
    assert fresh.resume() == [campaign["id"]]
    _wait(lambda: (fresh.get(campaign["id"]) or {})["state"] == "done", timeout=30.0)
    assert [x["phase"] for x in lab.launched].count("map") == 1, "the map run is not redone"


def test_the_research_endpoints_answer_for_a_project(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)

    status, payload = client.get(f"/api/lab/memory?id={project_id}")
    assert status == 200, payload
    assert payload["summary"]["surfaces"] == 0 and payload["advisories"] == []

    status, payload = client.get(f"/api/lab/oob?id={project_id}")
    assert status == 200 and payload["host"] == f"oob.{project_id}.lab"

    status, payload = client.get(f"/api/lab/campaigns?id={project_id}")
    assert status == 200 and payload["campaigns"] == []

    run_dir = state.jobs.runs_dir / "earlier"
    _run_with(
        run_dir,
        [{"surface": "GET /x", "risk_area": "IDOR", "outcome": "needs_follow_up"}],
        [{"title": "IDOR on /x", "severity": "high", "file": "api/x.py"}],
    )
    state.lab.memory.absorb(project_id, "earlier", run_dir, sha="a" * 40, kind="zero_day")
    status, payload = client.get(f"/api/lab/memory?id={project_id}")
    assert payload["summary"] == {**payload["summary"], "surfaces": 1, "open_leads": 1,
                                  "findings": 1, "runs": 1}  # fmt: skip

    status, payload = client.post("/api/lab/memory/forget", {"id": project_id})
    assert status == 200
    assert client.get(f"/api/lab/memory?id={project_id}")[1]["summary"]["surfaces"] == 0

    status, payload = client.post("/api/lab/campaign/stop", {"id": project_id, "campaign": "nope"})
    assert status == 400 and "No such campaign" in payload["error"]


def test_an_app_can_be_made_to_resolve_through_the_listener(tmp_path: Path) -> None:
    doc = {"services": {"web": {"image": "nginx:alpine"}, "db": {"image": "postgres:16"}}}
    clean, _notes = sanitize_compose(
        doc,
        tree=tmp_path,
        project_id="p1",
        slot="target",
        entry_service="web",
        network="strixlab-p1",
        dns="172.30.0.2",
    )
    assert clean["services"]["web"]["dns"] == ["172.30.0.2"]
    assert clean["services"]["db"]["dns"] == ["172.30.0.2"], "every service, not just the entry"

    plain, _ = sanitize_compose(
        doc, tree=tmp_path, project_id="p1", slot="target", entry_service="web",
        network="strixlab-p1",
    )  # fmt: skip
    assert "dns" not in plain["services"]["web"], "off unless the operator asks"


def test_a_one_day_checks_its_findings_itself(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, docker = lab_web
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "0.5")
    monkeypatch.setenv("FAKE_SCAN_FINDINGS", "1")
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, "Fix path traversal")
    project_id = _add_project(
        client, upstream, mode="compose", compose_file="docker-compose.yml",
        entry_service="web", port=80,
    )  # fmt: skip
    status, payload = client.post(
        "/api/lab/launch", {"id": project_id, "kind": "one_day", "fix": fix, "max_budget_usd": 3}
    )
    assert status == 200, payload
    hunt = payload["run"]
    instruction = (state.jobs.read_job(hunt) or {})["request"]["instruction"]
    assert "BEFORE YOU FINISH" in instruction
    assert "HOW TO WORK" not in instruction, "a 1-day follows its own order of work"
    _wait(lambda: any("down" in call for call in docker.calls), timeout=40.0)
    assert [p.stem for p in state.jobs.jobs_dir.glob("*.json")] == [hunt]


def test_the_two_kinds_are_scheduled_separately(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    """A project can chase silent fixes without paying to review every merge."""
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)
    client.post(
        "/api/lab/projects/update",
        {
            "id": project_id,
            "watch": {"per_scan_budget": 2, "daily_budget": 10},
            "testing": {"zero_day": {"mode": "off"}, "one_day": {"mode": "commit"}},
        },
    )
    client.post("/api/lab/watch", {"id": project_id, "enabled": True})
    _commit(upstream, {"app/ui.py": "dark\n"}, "Add dark mode")
    fix = _commit(upstream, {"app/upload.py": "safe\n"}, "Sanitize upload paths (traversal)")

    status, payload = client.post("/api/lab/watch/check", {"id": project_id})
    assert status == 200, payload
    assert [s["sha"] for s in payload["entry"]["suspects"]] == [fix]
    _wait(lambda: len(_scans(state)) == 1)
    (scan,) = _scans(state)
    assert "--scope-mode=diff" not in " ".join(scan["argv"]), (
        "the 0-day side is off, so no diff review was launched"
    )
    assert any(fix in a for a in scan["argv"] if a.startswith("--instruction="))


def test_a_scheduled_pass_runs_without_waiting_for_a_commit(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    """The point of a clock: a quiet fortnight still gets looked at."""
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)
    client.post(
        "/api/lab/projects/update",
        {"id": project_id, "testing": {"zero_day": {"mode": "timer", "every_days": 14}}},
    )

    state.watcher.tick()
    campaigns = state.campaigns.all()
    assert len(campaigns) == 1, "the clock had never run, so it runs now"
    assert campaigns[0]["project"] == project_id

    state.watcher.tick()
    assert len(state.campaigns.all()) == 1, "and not again until the fortnight is up"

    due = datetime.now(UTC) + timedelta(days=15)
    state.watcher.tick(now=due)
    assert len(state.campaigns.all()) == 2, "when it is up, it runs again"


def test_the_clock_will_not_spend_past_the_months_limit(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    """A schedule the operator approved still answers to the one ceiling."""
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)
    client.post(
        "/api/lab/projects/update",
        {"id": project_id, "testing": {"zero_day": {"mode": "timer", "every_days": 14}}},
    )
    state.limit.set(0.01, "usd")
    (state.jobs.runs_dir / "spent").mkdir(parents=True, exist_ok=True)
    (state.jobs.runs_dir / "spent" / "run.json").write_text(
        json.dumps({"llm_usage": {"cost": 5.0}}), encoding="utf-8"
    )
    (state.jobs.jobs_dir / "spent.json").write_text(
        json.dumps(
            {"started_at": datetime.now(UTC).isoformat(), "request": {"lab": {"kind": "zero_day"}}}
        ),
        encoding="utf-8",
    )

    state.watcher.tick()

    assert state.campaigns.all() == [], "the limit is reached, so nothing starts"
    history = (state.lab.projects.require(project_id).get("watch") or {}).get("history") or []
    assert any("limit is reached" in str(entry.get("message")) for entry in history), history


def test_without_a_limit_the_lab_runs_on_its_own(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    """No limit written means no limit: local models cost nothing per token."""
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)
    client.post(
        "/api/lab/projects/update",
        {"id": project_id, "testing": {"zero_day": {"mode": "timer", "every_days": 14}}},
    )
    state.limit.set(None)

    assert state.watcher._limit_blocked() == ""


def test_an_unset_policy_keeps_doing_what_it_did(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    """Projects set up before the policy existed are not quietly turned off."""
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)
    client.post("/api/lab/watch", {"id": project_id, "enabled": True})
    project = state.lab.projects.require(project_id)

    assert policy(project, "zero_day") == {"mode": "commit"}
    assert policy(project, "one_day") == {"mode": "commit"}

    client.post("/api/lab/projects/update", {"id": project_id, "watch": {"security_only": True}})
    older = state.lab.projects.require(project_id)
    assert policy(older, "zero_day") == {"mode": "off"}, "security-only still means 1-days only"
    assert policy(older, "one_day") == {"mode": "commit"}

    client.post("/api/lab/watch", {"id": project_id, "enabled": False})
    off = state.lab.projects.require(project_id)
    assert policy(off, "one_day") == {"mode": "off"}


def test_a_testing_policy_is_checked_before_it_is_stored(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)

    status, payload = client.post(
        "/api/lab/projects/update",
        {"id": project_id, "testing": {"zero_day": {"mode": "whenever"}}},
    )
    assert status == 400 and "off, commit, timer" in payload["error"]

    status, payload = client.post(
        "/api/lab/projects/update",
        {"id": project_id, "testing": {"zero_day": {"mode": "timer", "every_days": 900}}},
    )
    assert status == 400 and "six hours and a year" in payload["error"]
    assert not (state.lab.projects.require(project_id).get("testing") or {}), "nothing was stored"


_LabWeb = tuple[Client, WebState, FakeDocker]


# -- vendor builds: software with no source ------------------------------------------


def test_a_vendor_build_needs_no_repository(lab_web: _LabWeb) -> None:
    """Confluence is worth hunting in and is not on GitHub."""
    lab = lab_web[1].lab
    project = lab.projects.create(
        {"kind": "product", "image": "atlassian/confluence", "name": "Confluence"}
    )

    assert project["kind"] == "product"
    assert project["repo_url"] == ""
    # Nothing to clone, so nothing to wait for.
    assert project["state"] == "ready"
    assert project["deploy"]["mode"] == "image"
    assert project["deploy"]["image"] == "atlassian/confluence"


def test_a_version_of_a_vendor_build_travels_as_a_commit_would(lab_web: _LabWeb) -> None:
    """Runs, slots and deployments all key on a commit; a tag becomes one."""
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "image": "atlassian/confluence"})

    sha = lab.projects.resolve(project["id"], "8.5.4")

    assert len(sha) == 40, "a version has to look like a commit downstream"
    assert lab.projects.resolve(project["id"], "8.5.4") == sha, "the same version, the same id"
    assert lab.projects.resolve(project["id"], "8.5.0") != sha
    assert lab.projects.require(project["id"])["tags"][sha] == "8.5.4"


def test_each_slot_of_a_vendor_build_runs_its_own_version(lab_web: _LabWeb) -> None:
    """The whole point of a 1-day pair: vulnerable beside patched."""
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    old = lab.projects.resolve(project["id"], "8.5.0")
    new = lab.projects.resolve(project["id"], "8.5.4")
    record = lab.projects.require(project["id"])
    tree = lab.projects.checkout(project["id"], "target", old)

    target, _ = lab.deployer.render(record, "target", tree, None, old)
    patched, _ = lab.deployer.render(record, "patched", tree, None, new)

    assert target["services"]["app"]["image"] == "atlassian/confluence:8.5.0"
    assert patched["services"]["app"]["image"] == "atlassian/confluence:8.5.4"


def test_a_vendor_build_still_has_somewhere_for_its_slot(lab_web: _LabWeb) -> None:
    """Everything downstream wants a directory; it gets one, saying what runs."""
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    sha = lab.projects.resolve(project["id"], "8.5.4")

    tree = lab.projects.checkout(project["id"], "target", sha)

    assert tree.is_dir()
    assert "atlassian/confluence:8.5.4" in (tree / "VERSION").read_text()


def test_the_agents_are_told_there_is_no_source(lab_web: _LabWeb) -> None:
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    sha = lab.projects.resolve(project["id"], "8.5.4")
    record = lab.projects.require(project["id"])

    where = lab._where(
        record,
        {"slots": {"target": sha}, "urls": {"target": "http://target.lab:8090"}, "deployed": True},
    )

    assert "version 8.5.4" in where
    assert "no source to read" in where
    assert "source checkout" not in where


@pytest.mark.parametrize(
    "bad",
    ["", "   ", "not a tag!", "../../etc", "a" * 200],
)
def test_a_version_that_is_not_a_version_is_refused(lab_web: _LabWeb, bad: str) -> None:
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "image": "atlassian/confluence"})

    with pytest.raises(LabError):
        lab.projects.resolve(project["id"], bad)


@pytest.mark.parametrize(
    "bad",
    ["", "   ", "UPPER/Case!", "../escape", "x" * 300],
)
def test_an_image_that_is_not_an_image_is_refused(lab_web: _LabWeb, bad: str) -> None:
    with pytest.raises(LabError):
        lab_web[1].lab.projects.create({"kind": "product", "image": bad})


def test_the_same_vendor_build_is_not_added_twice(lab_web: _LabWeb) -> None:
    lab = lab_web[1].lab
    lab.projects.create({"kind": "product", "image": "atlassian/confluence"})

    with pytest.raises(LabError, match="already"):
        lab.projects.create({"kind": "product", "image": "atlassian/confluence:8.5.4"})


def test_a_distribution_becomes_a_version(lab_web: _LabWeb, tmp_path: Path) -> None:
    """The vendor ships a tarball, not an image."""
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "name": "Confluence"})
    archive = tmp_path / "confluence-8.5.4.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        for name, data in (("confluence-8.5.4/bin/start.sh", b"#!/bin/sh\n"),):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

    record = lab.projects.adopt_dist(project["id"], "confluence-8.5.4.tar.gz", archive)
    sha = lab.projects.resolve(project["id"], "confluence-8.5.4.tar.gz")
    tree = lab.projects.checkout(project["id"], "target", sha)

    assert sha == record["id"], "the file names the version"
    assert (tree / "bin" / "start.sh").exists(), "the slot holds the unpacked distribution"


def test_a_product_can_be_archives_only(lab_web: _LabWeb) -> None:
    """Software with no published image at all still gets a project."""
    lab = lab_web[1].lab

    project = lab.projects.create({"kind": "product", "name": "Some appliance"})

    assert project["deploy"]["image"] == ""
    # Nothing to run yet, so the AI setup is the sensible starting point.
    assert project["deploy"]["mode"] == "auto"


def test_an_archive_version_is_not_asked_to_be_an_image(lab_web: _LabWeb, tmp_path: Path) -> None:
    """The error has to say what to do, not just that it went wrong."""
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    archive = tmp_path / "app.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("bin/run", b"x")
    lab.projects.adopt_dist(project["id"], "app.zip", archive)
    sha = lab.projects.resolve(project["id"], "app.zip")
    tree = lab.projects.checkout(project["id"], "target", sha)
    record = lab.projects.require(project["id"])

    with pytest.raises(LabError, match="Set up with AI"):
        lab.deployer.render(record, "target", tree, None, sha)


def test_a_distribution_in_use_is_not_deleted(lab_web: _LabWeb, tmp_path: Path) -> None:
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "name": "Appliance"})
    archive = tmp_path / "app.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("bin/run", b"x")
    record = lab.projects.adopt_dist(project["id"], "app.zip", archive)
    lab.projects.update(
        project["id"],
        lambda p: p.setdefault("deployments", {}).update(
            {"target": {"state": "up", "sha": record["id"]}}
        ),
    )

    with pytest.raises(LabError, match="running this version"):
        lab.projects.remove_dist(project["id"], str(record["id"]))


def test_a_repository_takes_no_distributions(lab_web: _LabWeb, tmp_path: Path) -> None:
    """A project with source has commits; mixing the two would be confusing."""
    lab = lab_web[1].lab
    project = lab.projects.create({"repo_url": "https://github.com/example/app"})
    archive = tmp_path / "app.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("bin/run", b"x")

    with pytest.raises(LabError, match="vendor build"):
        lab.projects.adopt_dist(project["id"], "app.zip", archive)


def test_distributions_are_offered_as_versions(lab_web: _LabWeb, tmp_path: Path) -> None:
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    lab.projects.resolve(project["id"], "8.5.4")
    archive = tmp_path / "confluence-8.5.5.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("bin/run", b"x")
    lab.projects.adopt_dist(project["id"], "confluence-8.5.5.zip", archive)

    refs = lab.projects.list_refs(project["id"])

    names = [t["name"] for t in refs["tags"]]
    assert names == ["confluence-8.5.5.zip", "8.5.4"], "the upload is the likely pick, so first"
    assert refs["branches"] == []


# -- goals on lab runs ------------------------------------------------------------------


def test_a_lab_run_keeps_going_until_its_goals_are_met(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    """Without goals a hunt stops at its first dead end; with them it is resumed."""
    client, state, _ = lab_web
    project_id = _add_project(client, upstream, mode="image", image="nginx:alpine", port=80)

    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload

    goals = state.goals.status(payload["run"])
    assert goals is not None, "picked up at launch, whichever path launched it"
    assert goals["total"] == 2
    assert goals["max_rounds"] == lab_module.LAB_GOAL_ROUNDS
    request = state.jobs.read_job(payload["run"])["request"]
    assert "OPERATOR GOALS" not in request["instruction"], "the goals ride beside the task"


def test_a_lab_run_can_be_launched_without_goals(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, _ = lab_web
    project_id = _add_project(client, upstream, mode="image", image="nginx:alpine", port=80)

    _, payload = client.post(
        "/api/lab/launch", {"id": project_id, "kind": "zero_day", "goals": []}
    )

    assert state.goals.status(payload["run"]) is None


@pytest.mark.parametrize(
    ("lab", "count"),
    [
        ({"kind": "one_day", "slots": {"vulnerable": "a", "patched": "b"}}, 2),
        ({"kind": "one_day", "slots": {"patched": "b"}}, 1),
        ({"kind": "zero_day", "phase": ""}, 2),
        ({"kind": "zero_day", "phase": "review"}, 2),
        ({"kind": "zero_day", "phase": "map"}, 0),
        ({"kind": "zero_day", "phase": "verify"}, 0),
        ({"kind": "watch_diff"}, 1),
        ({"kind": "silent_fix"}, 2),
    ],
)
def test_which_lab_runs_get_goals(lab: dict[str, Any], count: int) -> None:
    goals = lab_module.lab_goals(lab, "api/import")
    assert len(goals) == count
    assert all(len(goal) <= MAX_GOAL_CHARS for goal in goals)


def test_the_goals_survive_a_long_task() -> None:
    request = LaunchRequest.from_payload(
        {"targets": ["https://example.com"], "instruction": "x" * 19_000, "goals": ["Do it all."]}
    )
    task = request.task()
    assert task.endswith(launch_block(["Do it all."]))
    assert len(task) <= MAX_INSTRUCTION_CHARS


def test_the_app_stays_up_while_the_goals_resume_the_run(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tearing the app down between rounds only to bring it back helps nobody."""
    client, state, docker = lab_web
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "0.5")
    # Nothing filed, ever: the goals loop resumes it, then gives up as stuck.
    reply = {"goals": [{"id": "g1", "met": False}, {"id": "g2", "met": False}], "progress": "no"}

    def ask(system: str, question: str) -> str:
        del system, question
        return json.dumps(reply)

    state.goals._ask = ask
    project_id = _add_project(client, upstream, mode="image", image="nginx:alpine", port=80)

    _, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    run = payload["run"]

    _wait(lambda: (state.goals.status(run) or {}).get("round") == 2, timeout=40.0)
    assert "keeping the app up" in state.jobs.read_log(run)
    assert "tore down" not in state.jobs.read_log(run)

    _wait(lambda: (state.goals.status(run) or {}).get("state") == "stopped", timeout=60.0)
    _wait(lambda: "tore down" in state.jobs.read_log(run), timeout=40.0)
    del docker


def test_the_watcher_waits_when_the_cap_on_lab_runs_is_reached(
    lab_web: tuple[Client, WebState, FakeDocker],
) -> None:
    client, state, _ = lab_web
    client.login()
    state.limit.set(None)
    assert state.watcher._limit_blocked() == ""

    status, _ = client.post("/api/automation/save", {"max_auto_runs": 1})
    assert status == 200
    state.automation.running = lambda: ["0day-p-1"]  # type: ignore[method-assign]

    assert "cap is 1" in state.watcher._limit_blocked()
    assert client.get("/api/automation")[1]["max_auto_runs"] == 1
    assert client.post("/api/automation/save", {"max_auto_runs": 99})[0] == 400


# -- uploading a distribution in pieces ------------------------------------------------


def _piece(client: Client, query: str, data: bytes) -> tuple[int, Any]:
    req = urllib.request.Request(  # noqa: S310 - local test server
        client.base + "/api/lab/dist/upload?" + query,
        data=data,
        method="POST",
        headers={"Content-Type": "application/octet-stream"},
    )
    try:
        with client.opener.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def _tarball() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        payload = os.urandom(300_000)  # does not compress: several pieces' worth
        info = tarfile.TarInfo("confluence/bin/start.sh")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _wait_upload(client: Client, project_id: str, token: str) -> dict[str, Any]:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        status, payload = client.get(f"/api/lab/dist/status?id={project_id}&upload={token}")
        assert status == 200, payload
        if payload["state"] in {"done", "failed"}:
            return payload
        time.sleep(0.05)
    raise AssertionError("the upload was never taken in")


def test_a_distribution_uploads_in_parallel_pieces_and_resumes(
    lab_web: _LabWeb, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dist_uploads, "PIECE_BYTES", 100_000)
    client, state, _ = lab_web
    project = state.lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    blob = _tarball()
    status, begun = client.post(
        "/api/lab/dist/begin", {"id": project["id"], "name": "confluence.tar.gz", "size": len(blob)}
    )
    assert status == 200, begun
    token, piece, pieces = begun["upload"], begun["piece"], begun["pieces"]
    assert pieces == -(-len(blob) // piece) and pieces >= 3
    # The space is reserved up front.
    incoming = state.lab.projects.dists_dir(project["id"]) / f".incoming-{token}"
    assert incoming.stat().st_size == len(blob)

    def send(index: int) -> tuple[int, Any]:
        part = blob[index * piece : (index + 1) * piece]
        return _piece(client, f"id={project['id']}&upload={token}&piece={index}", part)

    # Out of order, one of them twice (its answer was lost), several at once.
    assert send(2)[0] == 200
    assert send(0)[0] == 200
    assert send(0)[1]["have"] == [0, 2]
    # A piece of the wrong length is refused.
    status, wrong = _piece(client, f"id={project['id']}&upload={token}&piece=1", b"short")
    assert status == 400
    assert "must be" in wrong["error"]
    # Resuming: the server says which pieces it holds; only the rest are sent.
    status, where = client.get(f"/api/lab/dist/status?id={project['id']}&upload={token}")
    assert where["have"] == [0, 2]
    missing = [i for i in range(pieces) if i not in where["have"]]
    threads = [threading.Thread(target=send, args=(i,)) for i in missing]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    done = _wait_upload(client, project["id"], token)
    assert done["state"] == "done", done
    assert done["dist"]["size"] == len(blob)
    stored = state.lab.projects.require(project["id"])["dists"]
    kept = state.lab.projects.dists_dir(project["id"]) / next(iter(stored.values()))["file"]
    assert kept.read_bytes() == blob
    assert not incoming.exists()


def test_a_file_copied_into_the_inbox_is_imported(lab_web: _LabWeb) -> None:
    client, state, _ = lab_web
    project = state.lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    status, inbox = client.get("/api/lab/dist/inbox")
    assert status == 200
    assert inbox["files"] == []
    blob = _tarball()
    (Path(inbox["dir"]) / "confluence-9.2.1.tar.gz").write_bytes(blob)
    status, inbox = client.get("/api/lab/dist/inbox")
    assert [f["name"] for f in inbox["files"]] == ["confluence-9.2.1.tar.gz"]
    status, started = client.post(
        "/api/lab/dist/import", {"id": project["id"], "file": "confluence-9.2.1.tar.gz"}
    )
    assert status == 200, started
    done = _wait_upload(client, project["id"], started["upload"])
    assert done["state"] == "done", done
    assert client.get("/api/lab/dist/inbox")[1]["files"] == []
    # Nothing outside the inbox can be named.
    status, _ = client.post("/api/lab/dist/import", {"id": project["id"], "file": "../x.tar.gz"})
    assert status == 400


def test_the_size_cap_is_set_by_the_operator(
    lab_web: _LabWeb, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, _ = lab_web
    project = state.lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    monkeypatch.setenv("STRIX_LAB_MAX_DIST_GB", "2")
    status, payload = client.post(
        "/api/lab/dist/begin",
        {"id": project["id"], "name": "big.tar.gz", "size": 3 * 1024**3},
    )
    assert status == 400
    assert "2 GB" in payload["error"]


def test_an_upload_is_refused_before_it_starts_when_it_cannot_fit(
    lab_web: _LabWeb, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, _ = lab_web
    project = state.lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "5")
    monkeypatch.setattr(lab_projects, "disk_free", lambda _path: 3 * 1024**3)
    status, payload = client.post(
        "/api/lab/dist/begin",
        {"id": project["id"], "name": "confluence.tar.gz", "size": 1024**3},
    )
    assert status == 409
    assert "Not enough disk" in payload["error"]
    assert "3.0 GB free" in payload["error"]
    # And a file the lab cannot unpack is refused by name, before a byte is sent.
    status, payload = client.post(
        "/api/lab/dist/begin", {"id": project["id"], "name": "notes.docx", "size": 10}
    )
    assert status == 409


def test_a_vendor_build_with_no_version_picked_is_not_deployed_as_head(lab_web: _LabWeb) -> None:
    lab = lab_web[1].lab
    project = lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    sha = lab.projects.resolve(project["id"], "HEAD")
    assert lab.projects.require(project["id"])["tags"][sha] == "latest"
    # With a file uploaded, that file is the version meant.
    incoming = lab.projects.dists_dir(project["id"]) / ".incoming-0123456789abcdef"
    incoming.parent.mkdir(parents=True, exist_ok=True)
    incoming.write_bytes(_tarball())
    record = lab.projects.adopt_dist(project["id"], "confluence-9.2.1.tar.gz", incoming)
    assert lab.projects.resolve(project["id"], "HEAD") == record["id"]


# -- a 1-day on a vendor build -------------------------------------------------------


def test_a_vendor_one_day_runs_both_tags_and_hands_over_no_diff(lab_web: _LabWeb) -> None:
    """No source, no fix commit: the vulnerable and fixed images, side by side."""
    client, state, docker = lab_web
    project = state.lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    state.lab.projects.set_config(project["id"], {"deploy": {"port": 8090}})
    state.lab.projects.set_notes(project["id"], "## CVE-2023-22527\n- Vulnerable version: 8.5.3")
    status, payload = client.post(
        "/api/lab/launch",
        {"id": project["id"], "kind": "one_day", "vulnerable": "8.5.3", "fix": "8.5.4",
         "advisory": {"id": "CVE-2023-22527", "summary": "Template injection"}},
    )  # fmt: skip
    assert status == 200, payload
    scan = _wait(lambda: _scans(state))[0]
    argv = scan["argv"]
    assert f"--target=http://vulnerable.{project['id']}.lab:8090" in argv
    assert f"--target=http://patched.{project['id']}.lab:8090" in argv
    instruction = next(a for a in argv if a.startswith("--instruction="))
    assert "vendor build" in instruction
    assert "version 8.5.3" in instruction and "version 8.5.4" in instruction
    assert "Vulnerable version: 8.5.3" in instruction  # the lab's notes travel with it
    assert "```diff" not in instruction
    deploy_dir = state.data_dir / ".web/lab/deploy"
    for slot, tag in (("vulnerable", "8.5.3"), ("patched", "8.5.4")):
        compose = json.loads((deploy_dir / f"{project['id']}-{slot}.compose.json").read_text())
        assert compose["services"]["app"]["image"] == f"atlassian/confluence:{tag}"
    assert len([c for c in docker.calls if "up" in c]) == 2
    job = state.jobs.read_job(payload["run"])
    lab = job["request"]["lab"]
    assert set(lab["slots"]) == {"vulnerable", "patched"}
    assert len(job["request"]["goals"]) == 2


def test_a_vendor_one_day_without_a_fixed_image_reproduces_only(lab_web: _LabWeb) -> None:
    client, state, _ = lab_web
    project = state.lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    state.lab.projects.set_config(project["id"], {"deploy": {"port": 8090}})
    status, payload = client.post(
        "/api/lab/launch",
        {"id": project["id"], "kind": "one_day", "vulnerable": "8.5.3", "fix": ""},
    )
    assert status == 200, payload
    job = state.jobs.read_job(payload["run"])
    assert set(job["request"]["lab"]["slots"]) == {"vulnerable"}
    # Nothing to replay against, so no goal asks for it.
    assert len(job["request"]["goals"]) == 1
    assert "patched" not in job["request"]["goals"][0].lower()


def test_a_vendor_one_day_needs_a_version(lab_web: _LabWeb) -> None:
    client, state, _ = lab_web
    project = state.lab.projects.create({"kind": "product", "image": "atlassian/confluence"})
    status, payload = client.post(
        "/api/lab/launch", {"id": project["id"], "kind": "one_day", "fix": ""}
    )
    assert status in {400, 409}
    assert "vulnerable version" in payload["error"]
