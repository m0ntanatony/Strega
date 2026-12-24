"""Tests for the persistent web UI (strix.interface.web)."""

from __future__ import annotations

import asyncio
import base64
import gzip
import io
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from http.cookiejar import CookieJar
from typing import TYPE_CHECKING, Any

import pytest
from pypdf import PdfReader

from strix.config import loader
from strix.core.agents import AgentCoordinator
from strix.interface.scan_setup import _requested_run_name
from strix.interface.web import cve_lab, cves, settings_store, transcripts, versions
from strix.interface.web import scope as scope_module
from strix.interface.web.auth import WebAuth, hash_password
from strix.interface.web.control import (
    ControlUnavailableError,
    ScanControlServer,
    ScanEndingError,
    call_control,
    control_file,
    read_control,
)
from strix.interface.web.jobs import JobManager, LaunchError, LaunchRequest
from strix.interface.web.scope import build_instructions, heuristic_parse, normalize
from strix.interface.web.server import WebState, serve_in_thread
from strix.report.traffic import TrafficStore


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


PASSWORD = "correct-horse-battery"  # noqa: S105 - test fixture


def _make_run(data_dir: Path, name: str, *, status: str = "completed", end: bool = True) -> Path:
    run_dir = data_dir / "strix_runs" / name
    (run_dir / ".state").mkdir(parents=True)
    record = {
        "run_name": name,
        "status": status,
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T01:00:00Z" if end else None,
        "targets_info": [{"original": "https://example.com"}],
        "scan_mode": "quick",
    }
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps([{"id": "v1", "title": "XSS", "severity": "high"}]), encoding="utf-8"
    )
    (run_dir / "penetration_test_report.md").write_text("# Report\n\nAll good.", encoding="utf-8")
    return run_dir


# A stand-in for ``strix -n``: writes run.json for the requested run name and
# waits for SIGINT, so job management can be tested without Docker or an LLM.
_FAKE_SCAN = r"""
import json, os, signal, sys, time, pathlib
resume = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--resume=")]
name = os.environ.get("STRIX_RUN_NAME") or resume[0]
run = pathlib.Path("strix_runs") / name
run.mkdir(parents=True, exist_ok=True)
(run / "run.json").write_text(json.dumps({"run_name": name, "status": "running", "end_time": None}))
print("fake scan started", " ".join(sys.argv[1:]), flush=True)
# Let tests assert on what the web server actually passed to the CLI.
pathlib.Path("argv.json").write_text(json.dumps(sys.argv[1:]))
def stop(*_):
    record = {"run_name": name, "status": "interrupted", "end_time": "x"}
    (run / "run.json").write_text(json.dumps(record))
    sys.exit(1)
signal.signal(signal.SIGINT, stop)
assert "STRIX_WEB_PASSWORD" not in os.environ
time.sleep(60)
"""


@pytest.fixture
def fake_scan(tmp_path: Path) -> list[str]:
    script = tmp_path / "fake_scan.py"
    script.write_text(_FAKE_SCAN, encoding="utf-8")
    return [sys.executable, str(script)]


@pytest.fixture
def config_file(tmp_path: Path) -> Iterator[Path]:
    path = tmp_path / "cli-config.json"
    previous = loader._override
    loader.apply_config_override(path)
    yield path
    loader._override = previous
    loader._cached = None


class Client:
    """A cookie-keeping JSON client for the web server."""

    def __init__(self, base: str) -> None:
        self.base = base
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def request(
        self,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, dict[str, str]]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(  # noqa: S310 - local test server
            self.base + path,
            data=data,
            method="POST" if body is not None else "GET",
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with self.opener.open(req, timeout=10) as resp:
                raw = resp.read()
                status, hdrs = resp.status, dict(resp.headers)
        except urllib.error.HTTPError as exc:
            raw, status, hdrs = exc.read(), exc.code, dict(exc.headers)
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            payload = raw
        return status, payload, hdrs

    def get(self, path: str) -> tuple[int, Any]:
        status, payload, _ = self.request(path)
        return status, payload

    def post(self, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        status, payload, _ = self.request(path, body)
        return status, payload

    def login(self) -> None:
        status, payload, _ = self.request(
            "/api/web/login", {"username": "admin", "password": PASSWORD}
        )
        assert status == 200, payload


@pytest.fixture
def web(
    tmp_path: Path, fake_scan: list[str], config_file: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[Client, WebState]]:
    del config_file
    # WebState exports its custom skills dir. Setting it first makes monkeypatch
    # restore the variable (to unset) afterwards; delenv alone records nothing.
    monkeypatch.setenv("STRIX_SKILLS_DIR", "")
    monkeypatch.delenv("STRIX_SKILLS_DIR")
    monkeypatch.setenv("STRIX_MCP_CONFIG", str(tmp_path / "mcp-servers.json"))
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    jobs = JobManager(data_dir, strix_command=fake_scan)
    state = WebState(
        data_dir=data_dir,
        auth=WebAuth(secret=b"s" * 48, password=PASSWORD),
        jobs=jobs,
    )
    httpd, url = serve_in_thread(state)
    try:
        yield Client(url), state
    finally:
        jobs.shutdown()
        httpd.shutdown()
        httpd.server_close()


def _wait(predicate: Any, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("condition not met in time")


# -- auth -----------------------------------------------------------------------


def test_sessions_are_signed_and_expire() -> None:
    auth = WebAuth(secret=b"k" * 48, password=PASSWORD)
    cookie = auth.mint_session(now=1000.0)
    assert auth.session_valid(cookie, now=1001.0)
    assert not auth.session_valid(cookie, now=1000.0 + 8 * 24 * 3600)
    assert not auth.session_valid(cookie[:-1] + ("0" if cookie[-1] != "0" else "1"), now=1001.0)
    other = WebAuth(secret=b"x" * 48, password=PASSWORD)
    assert not other.session_valid(cookie, now=1001.0)


def test_password_hash_round_trip() -> None:
    encoded = hash_password(PASSWORD, iterations=1000)
    auth = WebAuth(secret=b"k" * 48, password_hash=encoded)
    assert auth.check_credentials("admin", PASSWORD)
    assert not auth.check_credentials("admin", "wrong")
    assert not auth.check_credentials("root", PASSWORD)


def test_api_requires_login(web: tuple[Client, WebState]) -> None:
    client, _ = web
    for path in ("/api/runs", "/api/run", "/api/settings", "/api/transcript"):
        status, payload, _ = client.request(path)
        assert status == 401, path
        assert payload == {"error": "login_required"}
    status, _, _ = client.request("/api/scans", {"targets": ["x"]})
    assert status == 401


def test_login_logout_and_throttling(web: tuple[Client, WebState]) -> None:
    client, _ = web
    status, payload, _ = client.request("/api/web/session")
    assert payload == {"authenticated": False, "username": None}
    for _ in range(5):
        status, _, _ = client.request("/api/web/login", {"username": "admin", "password": "nope"})
        assert status == 401
    status, payload, _ = client.request(
        "/api/web/login", {"username": "admin", "password": PASSWORD}
    )
    assert status == 429, "correct password must also be refused while throttled"


def test_login_sets_httponly_strict_cookie(web: tuple[Client, WebState]) -> None:
    client, _ = web
    status, _, headers = client.request(
        "/api/web/login", {"username": "admin", "password": PASSWORD}
    )
    assert status == 200
    cookie = headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    _, payload, _ = client.request("/api/web/session")
    assert payload == {"authenticated": True, "username": "admin"}
    client.request("/api/web/logout", {})
    _, payload, _ = client.request("/api/web/session")
    assert payload["authenticated"] is False


def test_cross_origin_and_non_json_posts_are_refused(web: tuple[Client, WebState]) -> None:
    client, _ = web
    client.login()
    status, payload, _ = client.request(
        "/api/scans", {"targets": ["https://a"]}, {"Origin": "https://evil.example"}
    )
    assert (status, payload) == (403, {"error": "cross_origin"})
    status, _, _ = client.request(
        "/api/scans", {"targets": ["https://a"]}, {"Content-Type": "text/plain"}
    )
    assert status == 403


# -- runs -----------------------------------------------------------------------


def test_the_scan_list_is_ordered_by_findings_then_start_not_by_file_writes(
    web: tuple[Client, WebState],
) -> None:
    # Repro: the list was sorted by run.json's mtime, which a running scan
    # rewrites constantly, so rows jumped under the operator on every poll.
    client, state = web
    for name, start, found in (
        ("old-find", "2026-01-01T00:00:00Z", "2026-03-01 09:00:00 UTC"),
        ("new-find", "2026-01-02T00:00:00Z", "2026-03-02 09:00:00 UTC"),
        ("quiet-new", "2026-06-01T00:00:00Z", None),
        ("quiet-old", "2026-05-01T00:00:00Z", None),
    ):
        run_dir = _make_run(state.data_dir, name)
        record = json.loads((run_dir / "run.json").read_text())
        record["start_time"] = start
        (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
        findings = [{"id": "v1", "severity": "high", "timestamp": found}] if found else []
        (run_dir / "vulnerabilities.json").write_text(json.dumps(findings), encoding="utf-8")
    # Touch the quietest run last: under the old ordering it would lead the list.
    os.utime(state.data_dir / "strix_runs" / "quiet-old" / "run.json", (9_000, 9_000))
    client.login()

    order = [r["name"] for r in client.request("/api/runs")[1]["runs"]]

    # Scans that found something lead, newest finding first; the rest follow by start.
    assert order == ["new-find", "old-find", "quiet-new", "quiet-old"]
    # The same list again is the same order: nothing here moves with a file write.
    assert [r["name"] for r in client.request("/api/runs")[1]["runs"]] == order


def test_runs_listing_is_unlocked_and_downloads_work(web: tuple[Client, WebState]) -> None:
    client, state = web
    _make_run(state.data_dir, "alpha")
    client.login()
    _, payload, _ = client.request("/api/runs")
    assert payload["locked"] is False
    assert [r["name"] for r in payload["runs"]] == ["alpha"]
    assert payload["runs"][0]["severity_counts"]["high"] == 1

    _, summary, _ = client.request("/api/run?run=alpha")
    assert summary["finished"] is True
    assert summary["web"]["active"] is False

    status, body, headers = client.request("/api/report/download?run=alpha&format=md")
    assert status == 200
    assert b"All good." in body
    assert "attachment" in headers["Content-Disposition"]
    status, body, headers = client.request("/api/report/download?run=alpha&format=pdf")
    assert status == 200
    assert body[:5] == b"%PDF-"

    status, _, _ = client.request("/api/run?run=../alpha")
    assert status == 404


def test_launch_stop_resume_delete_lifecycle(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    status, payload, _ = client.request(
        "/api/scans",
        {"targets": ["https://example.com"], "scan_mode": "quick", "run_name": "demo-run"},
    )
    assert status == 200, payload
    assert payload["run"] == "demo-run"
    _wait((state.runs_dir / "demo-run" / "run.json").is_file)

    _, summary, _ = client.request("/api/run?run=demo-run")
    assert summary["web"]["active"] is True
    assert summary["finished"] is False

    _, log, _ = client.request("/api/scans/log?run=demo-run")
    _wait(lambda: "fake scan started" in client.request("/api/scans/log?run=demo-run")[1]["log"])
    assert log["job"]["request"]["scan_mode"] == "quick"

    status, payload, _ = client.request("/api/scans/delete", {"run": "demo-run"})
    assert status == 409, "an active run must not be deletable"

    status, _, _ = client.request("/api/scans/stop", {"run": "demo-run"})
    assert status == 200
    _wait(lambda: not state.jobs.is_active("demo-run"))
    _, summary, _ = client.request("/api/run?run=demo-run")
    assert summary["finished"] is True
    assert summary["status"] == "interrupted"
    assert summary["web"]["resumable"] is True

    status, _, _ = client.request("/api/scans/resume", {"run": "demo-run"})
    assert status == 200
    _wait(lambda: state.jobs.is_active("demo-run"))
    client.request("/api/scans/stop", {"run": "demo-run"})
    _wait(lambda: not state.jobs.is_active("demo-run"))

    status, _, _ = client.request("/api/scans/delete", {"run": "demo-run"})
    assert status == 200
    assert not (state.runs_dir / "demo-run").exists()
    _, payload, _ = client.request("/api/runs")
    assert payload["runs"] == []


def test_dead_web_job_is_reported_finished(web: tuple[Client, WebState]) -> None:
    client, state = web
    _make_run(state.data_dir, "ghost", status="running", end=False)
    (state.jobs.jobs_dir / "ghost.json").write_text(
        json.dumps({"run_name": "ghost", "state": "running", "pid": 2**22 + 12345})
    )
    client.login()
    _, summary, _ = client.request("/api/run?run=ghost")
    assert summary["finished"] is True
    assert summary["web"]["stale"] is True
    assert summary["status"] == "interrupted"


def test_a_resumed_run_is_live_before_the_engine_rewrites_run_json(
    web: tuple[Client, WebState],
) -> None:
    """Resume must not leave the page on "finished": it would stop polling."""
    client, state = web
    _make_run(state.data_dir, "again", status="interrupted")  # ended 2026-01-01T01:00Z
    job = state.jobs.jobs_dir / "again.json"
    # A lab resume is "preparing" while its app comes up; run.json is untouched.
    job.write_text(json.dumps(
        {"run_name": "again", "state": "preparing", "started_at": "2026-01-02T00:00:00+00:00"}
    ))  # fmt: skip
    client.login()
    _, summary, _ = client.request("/api/run?run=again")
    assert summary["finished"] is False
    assert summary["status"] == "running"
    assert summary["web"]["resumable"] is False
    _, runs, _ = client.request("/api/runs")
    entry = next(r for r in runs["runs"] if r["name"] == "again")
    assert entry["finished"] is False and entry["active"] is True

    # A process still winding down after it ended is not a new session.
    job.write_text(json.dumps(
        {"run_name": "again", "state": "preparing", "started_at": "2026-01-01T00:30:00+00:00"}
    ))  # fmt: skip
    _, summary, _ = client.request("/api/run?run=again")
    assert summary["finished"] is True
    assert summary["status"] == "interrupted"


def test_the_goals_of_a_run_are_served_and_settled_over_http(
    web: tuple[Client, WebState],
) -> None:
    client, state = web
    client.login()
    status, payload, _ = client.request(
        "/api/scans",
        {
            "targets": ["https://example.com"],
            "run_name": "goal-run",
            "goals": ["Read every public repo for secrets", "Prove what the secrets unlock"],
            "goal_rounds": 3,
        },
    )
    assert status == 200, payload
    _wait((state.runs_dir / "goal-run" / "run.json").is_file)

    entry = next(r for r in client.request("/api/runs")[1]["runs"] if r["name"] == "goal-run")
    assert entry["goals"]["total"] == 2
    assert entry["goals"]["state"] == "pursuing"
    assert entry["goals"]["max_rounds"] == 3
    assert entry["goals"]["goals"][0]["text"] == "Read every public repo for secrets"
    # The goals reached the scan as part of its instruction, not as a new flag.
    argv = json.loads((state.data_dir / "argv.json").read_text(encoding="utf-8"))
    assert any("Read every public repo for secrets" in a for a in argv)

    status, payload, _ = client.request(
        "/api/goals/waive", {"run": "goal-run", "goal": "g2"}
    )
    assert status == 200, payload
    assert payload["goals"]["goals"][1]["waived"] is True

    status, payload, _ = client.request(
        "/api/goals/set", {"run": "goal-run", "goals": ["Read every public repo for secrets"]}
    )
    assert status == 200, payload
    assert payload["goals"]["total"] == 1

    status, payload, _ = client.request("/api/goals/pause", {"run": "goal-run"})
    assert status == 200
    assert payload["goals"]["state"] == "paused"

    # Continuing while the scan is still running is refused, not queued.
    status, payload, _ = client.request("/api/goals/continue", {"run": "goal-run"})
    assert status == 409, payload

    status, _, _ = client.request("/api/goals/set", {"run": "missing", "goals": ["x"]})
    assert status == 404

    client.request("/api/scans/stop", {"run": "goal-run"})
    _wait(lambda: not state.jobs.is_active("goal-run"))
    client.request("/api/scans/delete", {"run": "goal-run"})
    assert state.goals.status("goal-run") is None


def test_the_dashboard_aggregates_every_run_and_honours_triage(
    web: tuple[Client, WebState],
) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "scan-a")
    _make_run(state.data_dir, "scan-b")

    status, payload, _ = client.request("/api/dashboard")
    assert status == 200, payload
    assert payload["scans_total"] == 2
    # _make_run files one high finding per run, untouched, so both are open.
    assert payload["open_issues"] == 2
    assert payload["open_by_severity"]["high"] == 2
    assert payload["security_score"] == 86.0
    # Two found and none fixed is a real 0%, not "no data".
    assert payload["fix_rate"] == 0.0
    assert len(payload["recent"]) == 2
    assert len(payload["series"]) == 30, "the default window is 30 days"

    # Marking one fixed moves the score, the open count and the fix rate.
    status, _, _ = client.request(
        "/api/issues/update", {"run": "scan-a", "id": "v1", "changes": {"status": "fixed"}}
    )
    assert status == 200
    _, payload, _ = client.request("/api/dashboard")
    assert payload["open_issues"] == 1
    assert payload["security_score"] == 93.0
    assert payload["fix_rate"] == 50.0

    # Dismissing the other takes it out of both sides of the rate.
    status, _, _ = client.request("/api/issues/hide", {"run": "scan-b", "id": "v1"})
    assert status == 200
    _, payload, _ = client.request("/api/dashboard")
    assert payload["open_issues"] == 0
    assert payload["security_score"] == 100.0
    assert payload["fix_rate"] == 100.0

    _, short, _ = client.request("/api/dashboard?range=7d")
    assert short["range"] == "7d"
    assert len(short["series"]) == 7
    _, bad, _ = client.request("/api/dashboard?range=wat")
    assert bad["range"] == "30d", "an unknown range falls back instead of failing"


def test_launch_validation() -> None:
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": []})
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": ["x"], "scan_mode": "ultra"})
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": ["x"], "run_name": "../escape"})
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": ["x"], "max_budget_usd": -1})
    request = LaunchRequest.from_payload(
        {"targets": ["--help", "https://a"], "instruction": "-x", "max_budget_usd": "2.5"}
    )
    argv = request.argv()
    # Values that look like flags stay values.
    assert "--target=--help" in argv
    assert "--instruction=-x" in argv
    assert "--max-budget=2.5" in argv
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"instruction": "no target"})


# -- settings -------------------------------------------------------------------


def test_settings_round_trip_keeps_secrets_private(
    web: tuple[Client, WebState], config_file: Path
) -> None:
    client, _ = web
    client.login()
    status, payload, _ = client.request(
        "/api/settings",
        {
            "values": {
                "STRIX_LLM": "openai/gpt-5",
                "LLM_API_KEY": "sk-secret",
                "STRIX_TELEMETRY": "false",
            }
        },
    )
    assert status == 200, payload
    stored = json.loads(config_file.read_text())["env"]
    assert stored["LLM_API_KEY"] == "sk-secret"
    assert oct(config_file.stat().st_mode & 0o777) == "0o600"

    _, described, _ = client.request("/api/settings")
    fields = {f["key"]: f for f in described["fields"]}
    assert fields["STRIX_LLM"]["value"] == "openai/gpt-5"
    assert fields["LLM_API_KEY"]["is_set"] is True
    assert fields["LLM_API_KEY"]["value"] is None
    assert "sk-secret" not in json.dumps(described)

    status, payload, _ = client.request(
        "/api/settings", {"values": {"STRIX_REASONING_EFFORT": "ludicrous"}}
    )
    assert status == 400
    assert "STRIX_REASONING_EFFORT" in payload["errors"]

    client.request("/api/settings", {"values": {"LLM_API_KEY": None}})
    assert "LLM_API_KEY" not in json.loads(config_file.read_text())["env"]


def test_settings_catalogue_covers_engine_settings(config_file: Path) -> None:
    del config_file
    keys = {f["key"] for f in settings_store.describe()["fields"]}
    assert {"STRIX_LLM", "LLM_API_KEY", "STRIX_IMAGE", "PERPLEXITY_API_KEY"} <= keys


# -- control channel ------------------------------------------------------------


class _FakeGuard:
    class settings:  # noqa: N801 - mimics the attribute shape
        on_timeout = "block"

    def __init__(self) -> None:
        self.decisions: list[tuple[str, bool]] = []

    def pending(self) -> list[dict[str, Any]]:
        return [
            {"approval_id": "a1", "agent_id": "root", "agent_name": "strix", "summary": "rm -rf"}
        ]

    def resolve(self, approval_id: str, approved: bool, decided_by: str | None = None) -> bool:
        assert decided_by == "web"
        self.decisions.append((approval_id, approved))
        return approval_id == "a1"


class _FakeCoordinator:
    _lock = asyncio.Lock()

    def _unreachable_locked(self, agent_id: str) -> bool:
        return self.statuses.get(agent_id) == "completed" and agent_id not in self.runtimes

    def __init__(self) -> None:
        self.names: dict[str, str] = {}
        self.parent_of: dict[str, str | None] = {}
        self.runtimes: dict[str, Any] = {}
        self.statuses = {"root": "running", "done": "completed"}
        self.action_approvals = _FakeGuard()
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self.cancelled: list[str] = []

    async def send(self, agent_id: str, message: dict[str, Any]) -> bool:
        self.sent.append((agent_id, message))
        return agent_id in self.statuses

    async def cancel_descendants_graceful(self, agent_id: str) -> list[str]:
        self.cancelled.append(agent_id)
        return [agent_id]


@pytest.fixture
def scan_loop() -> Iterator[asyncio.AbstractEventLoop]:
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    yield loop
    loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=5)
    loop.close()


def test_control_channel_steers_decides_and_stops(
    tmp_path: Path, scan_loop: asyncio.AbstractEventLoop
) -> None:
    run_dir = tmp_path / "strix_runs" / "live"
    run_dir.mkdir(parents=True)
    coordinator = _FakeCoordinator()
    server = ScanControlServer(run_dir, coordinator, scan_loop)
    server.start()
    try:
        info = read_control(run_dir)
        assert info is not None
        assert oct(control_file(run_dir).stat().st_mode & 0o777) == "0o600"

        result = call_control(run_dir, "/steer", {"agent_id": "root", "message": "check /admin"})
        assert result == {"ok": True}
        assert coordinator.sent[0][1]["content"] == "check /admin"

        approvals = call_control(run_dir, "/approvals")
        assert approvals["can_decide"] is True
        assert approvals["pending"][0]["approval_id"] == "a1"
        assert call_control(run_dir, "/approvals/decide", {"approval_id": "a1", "approved": False})[
            "ok"
        ]
        assert coordinator.action_approvals.decisions == [("a1", False)]

        assert call_control(run_dir, "/agents/stop", {"agent_id": "root"})["ok"] is True
        assert call_control(run_dir, "/agents/stop", {"agent_id": "done"})["ok"] is False

        # A caller without the token is refused.
        req = urllib.request.Request(f"http://127.0.0.1:{info['port']}/approvals")
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(req, timeout=5)  # noqa: S310
        assert excinfo.value.code == 403
    finally:
        server.stop()
    assert not control_file(run_dir).exists()
    with pytest.raises(ControlUnavailableError):
        call_control(run_dir, "/approvals")


def test_web_proxies_steering_to_live_scan(
    web: tuple[Client, WebState], scan_loop: asyncio.AbstractEventLoop
) -> None:
    client, state = web
    run_dir = _make_run(state.data_dir, "live", status="running", end=False)
    coordinator = _FakeCoordinator()
    server = ScanControlServer(run_dir, coordinator, scan_loop)
    server.start()
    try:
        client.login()
        _, summary, _ = client.request("/api/run?run=live")
        assert summary["web"]["controllable"] is True
        status, payload, _ = client.request(
            "/api/agents/steer", {"run": "live", "agent_id": "root", "message": "go"}
        )
        assert status == 200
        _, approvals, _ = client.request("/api/approvals?run=live")
        assert approvals["pending"][0]["approval_id"] == "a1"
        status, _, _ = client.request(
            "/api/approvals/decide", {"run": "live", "approval_id": "a1", "approved": True}
        )
        assert status == 200
        assert payload == {"ok": True, "delivery": "steered"}
    finally:
        server.stop()
    # With the scan down, a message to a sub-agent has nothing to read it.
    status, payload, _ = client.request(
        "/api/agents/steer", {"run": "live", "agent_id": "child", "message": "go"}
    )
    assert status == 409
    assert payload["error"] == "sub_agent_needs_a_running_scan"


def test_scan_setup_honors_requested_run_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_RUN_NAME", "web-run_1")
    assert _requested_run_name() == "web-run_1"
    for bad in ("../x", "a/b", "-flag", ""):
        monkeypatch.setenv("STRIX_RUN_NAME", bad)
        assert _requested_run_name() is None
    taken = tmp_path / "strix_runs" / "taken"
    taken.mkdir(parents=True)
    (taken / "run.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("STRIX_RUN_NAME", "taken")
    assert _requested_run_name() is None, "an existing run must never be reused"
    # A directory is not a run because it exists: the launcher makes one before
    # the scan starts (tests/test_launch_name.py). What is in it decides.
    (taken / "run.json").unlink()
    assert _requested_run_name() == "taken"


# -- scope import, MCP servers, skills ------------------------------------------


SCOPE_TEXT = """Acme Bug Bounty
In Scope
*.acme.com
https://api.acme.io/v2
10.1.0.0/24
iOS app: com.acme.mobile
Out of scope
blog.acme.com
Rules
No denial of service.
"""


def test_heuristic_scope_parse_and_instructions() -> None:
    parsed = normalize(heuristic_parse(SCOPE_TEXT))
    by_asset = {e["asset"]: e for e in parsed["in_scope"]}
    assert by_asset["*.acme.com"]["kind"] == "wildcard"
    assert by_asset["*.acme.com"]["target"] == "acme.com"
    assert by_asset["https://api.acme.io/v2"]["selected"] is True
    # Ranges stay in scope but cannot be a starting target.
    assert by_asset["10.1.0.0/24"]["scannable"] is False
    assert by_asset["10.1.0.0/24"]["selected"] is False
    assert by_asset["com.acme.mobile"]["kind"] == "mobile"
    assert by_asset["com.acme.mobile"]["selected"] is False
    assert [e["asset"] for e in parsed["out_of_scope"]] == ["blog.acme.com"]
    assert "blog.acme.com" not in by_asset
    text = build_instructions(parsed)
    assert "OUT OF SCOPE" in text
    assert "blog.acme.com" in text
    assert "No denial of service." in text


def test_scope_endpoints_fall_back_without_llm(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def no_model(_text: str) -> dict[str, Any]:
        raise RuntimeError("no LLM configured")

    monkeypatch.setattr(scope_module, "_ask_model", no_model)
    client, _ = web
    client.login()
    status, body = client.post("/api/scope/parse", {"text": SCOPE_TEXT})
    assert status == 200
    assert body["method"] == "heuristic"
    assert body["warning"]
    assert "OUT OF SCOPE" in body["instructions"]

    body["in_scope"][0]["selected"] = False
    status, regen = client.post("/api/scope/instructions", {"scope": body})
    assert status == 200
    assert "*.acme.com" in regen["instructions"]

    assert client.post("/api/scope/parse", {"text": "  "})[0] == 400


def test_mcp_settings_keep_secrets(web: tuple[Client, WebState], tmp_path: Path) -> None:
    client, _ = web
    client.login()
    servers = [
        {
            "name": "recon",
            "transport": "http",
            "url": "https://mcp.example.com/mcp",
            "auth": {"kind": "bearer", "token": "tok-123"},
        },
        {"name": "local", "transport": "stdio", "command": "uvx", "env": {"API_KEY": "k-9"}},
    ]
    status, body = client.post("/api/mcp", {"servers": servers})
    assert status == 200, body
    stored = json.loads((tmp_path / "mcp-servers.json").read_text())
    assert stored[0]["auth"]["token"] == "tok-123"  # noqa: S105

    status, listed = client.get("/api/mcp")
    assert status == 200
    dumped = json.dumps(listed)
    assert "tok-123" not in dumped
    assert "k-9" not in dumped

    # Saving the masked values back keeps the stored secrets.
    status, body = client.post("/api/mcp", {"servers": listed["servers"]})
    assert status == 200, body
    stored = json.loads((tmp_path / "mcp-servers.json").read_text())
    assert stored[0]["auth"]["token"] == "tok-123"  # noqa: S105
    assert stored[1]["env"]["API_KEY"] == "k-9"

    status, body = client.post("/api/mcp", {"servers": [servers[0], servers[0]]})
    assert status == 400
    assert "duplicate" in json.dumps(body["errors"])


def test_custom_skills_crud(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    status, body = client.post(
        "/api/skills/save",
        {"category": "custom", "name": "acme_notes", "content": "Use header X-BB."},
    )
    assert status == 200, body
    assert body["id"] == "custom/acme_notes"
    assert (state.data_dir / "skills" / "custom" / "acme_notes.md").is_file()

    status, listing = client.get("/api/skills")
    ids = {s["id"]: s for g in listing["groups"] for s in g["skills"]}
    assert ids["custom/acme_notes"]["custom"] is True
    assert any(not s["custom"] for s in ids.values())

    status, content = client.get("/api/skills/content?id=custom/acme_notes")
    assert status == 200
    assert "Use header X-BB." in content["content"]

    assert (
        client.post("/api/skills/save", {"category": "../x", "name": "a", "content": "x"})[0] == 400
    )
    assert (
        client.post("/api/skills/save", {"category": "scan_modes", "name": "a", "content": "x"})[0]
        == 400
    )
    assert client.post("/api/skills/delete", {"id": "custom/acme_notes"})[0] == 200
    assert client.post("/api/skills/delete", {"id": "custom/acme_notes"})[0] == 404


def test_launch_request_title_and_mcp_servers() -> None:
    request = LaunchRequest.from_payload(
        {"targets": ["acme.com"], "title": "Acme BB", "mcp_servers": ["recon"]}
    )
    assert "--mcp-server=recon" in request.argv()
    assert request.public()["title"] == "Acme BB"
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": ["a.com"], "mcp_servers": ["bad name"]})


# -- steering sub-agents in an autonomous run -----------------------------------


def test_steerable_run_interrupts_and_resumes_any_agent() -> None:
    """A web-attached headless scan must deliver a message to a sub-agent.

    Autonomous runs have no message loop, so without ``steerable`` a steer
    parks the agent and ends it. ``take_user_redirect`` is what the driver
    loops on to pick the message up instead.
    """

    async def scenario() -> None:
        coordinator = AgentCoordinator()
        coordinator.steerable = True
        await coordinator.register("root", "strix", None)
        await coordinator.register("child", "recon", "root")
        # Autonomous: the runtime itself does not interrupt on messages...
        await coordinator.attach_runtime("child", interrupt_on_message=False, resumable=False)
        await coordinator.attach_runtime("root", interrupt_on_message=False, resumable=False)

        class Stream:
            def __init__(self) -> None:
                self.cancelled: list[str] = []

            def cancel(self, mode: str) -> None:
                self.cancelled.append(mode)

        root_stream, child_stream = Stream(), Stream()
        coordinator.runtimes["root"].stream = root_stream  # type: ignore[assignment]
        coordinator.runtimes["child"].stream = child_stream  # type: ignore[assignment]

        # ...a sub-agent reporting back must not cut its parent's turn short:
        # an autonomous loop ends on an interrupted turn, and with the root
        # the whole scan would end.
        assert await coordinator.send("root", {"from": "child", "content": "done"})
        assert root_stream.cancelled == []
        await coordinator.consume_pending("root")

        # ...but the operator's message interrupts the agent it addresses.
        assert await coordinator.send("child", {"from": "user", "content": "test /admin"})
        assert child_stream.cancelled == ["immediate"]
        assert coordinator.statuses["child"] == "waiting"
        assert await coordinator.take_user_redirect("child") is True
        # The root was not addressed, so nothing is waiting for it.
        assert await coordinator.take_user_redirect("root") is False

        count, items = await coordinator.consume_pending("child", include_items=True)
        assert count == 1
        assert "test /admin" in json.dumps(items)
        # Drained: the driver stops looping and the agent runs on.
        assert await coordinator.take_user_redirect("child") is False

        # A peer message is not a human redirect and must not revive an agent.
        await coordinator.send("child", {"from": "root", "content": "status?"})
        assert await coordinator.take_user_redirect("child") is False
        assert child_stream.cancelled == ["immediate"]

    asyncio.run(scenario())


def test_control_channel_lists_every_agent_for_steering(
    scan_loop: asyncio.AbstractEventLoop, tmp_path: Path
) -> None:
    coordinator = _FakeCoordinator()
    coordinator.names = {"root": "strix", "done": "scribe"}
    coordinator.parent_of = {"root": None, "done": "root"}
    coordinator.runtimes = {}
    server = ScanControlServer(tmp_path, coordinator, scan_loop)
    listed = {a["agent_id"]: a for a in server.agents()}
    assert listed["root"]["status"] == "running"
    assert listed["root"]["reachable"] is True
    assert listed["done"]["parent_id"] == "root"


def test_a_request_racing_the_scan_shutdown_is_not_an_error(tmp_path: Path) -> None:
    """The web UI polls approvals; the scan may cancel the call while exiting."""
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    server = ScanControlServer(tmp_path, _FakeCoordinator(), loop)

    async def cancelled() -> None:
        raise asyncio.CancelledError

    with pytest.raises(ScanEndingError):
        server._run(cancelled(), timeout=5)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)
    loop.close()
    with pytest.raises(ScanEndingError):
        server._run(cancelled(), timeout=5)


# -- scan retry / rename --------------------------------------------------------


def test_retry_relaunches_a_failed_scan(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    status, body = client.post("/api/scans", {"targets": ["https://example.com"], "title": "Acme"})
    assert status == 200, body
    first = body["run"]
    _wait(lambda: state.jobs.is_active(first))
    assert client.post("/api/scans/retry", {"run": first})[0] == 409  # still running
    assert client.post("/api/scans/stop", {"run": first})[0] == 200
    _wait(lambda: not state.jobs.is_active(first))

    status, body = client.post("/api/scans/retry", {"run": first})
    assert status == 200, body
    second = body["run"]
    assert second != first
    job = state.jobs.read_job(second)
    assert job["retry_of"] == first
    # The retry keeps every launch parameter, including the display title.
    assert job["request"]["targets"] == ["https://example.com"]
    assert job["request"]["title"] == "Acme"
    _wait(lambda: state.jobs.is_active(second))
    client.post("/api/scans/stop", {"run": second})
    _wait(lambda: not state.jobs.is_active(second))


def test_a_restarted_scan_replaces_the_attempt_that_failed(
    web: tuple[Client, WebState]
) -> None:
    """Restarting from scratch must not leave two entries for one scan."""
    client, state = web
    client.login()
    _, body = client.post("/api/scans", {"targets": ["https://example.com"], "title": "Acme"})
    first = body["run"]
    _wait(lambda: state.jobs.is_active(first))
    client.post("/api/scans/stop", {"run": first})
    _wait(lambda: not state.jobs.is_active(first))

    second = client.post("/api/scans/retry", {"run": first})[1]["run"]
    _wait(lambda: state.jobs.is_active(second))
    client.post("/api/scans/stop", {"run": second})
    _wait(lambda: not state.jobs.is_active(second))

    payload = client.get("/api/runs")[1]
    listed = {r["name"] for r in payload["runs"]} | {p["name"] for p in payload["pending"]}
    assert second in listed
    assert first not in listed, "the failed attempt is still doubling the list"

    # Stood down, not thrown away: its log is why the first one failed, and
    # it is still served -- only the list stops carrying a line for it.
    assert state.jobs.read_job(first) is not None
    assert client.get(f"/api/scans/log?run={first}")[0] == 200
    assert state.jobs.job_status(first)["superseded_by"] == second


def test_a_failed_attempt_comes_back_if_its_replacement_is_deleted(
    web: tuple[Client, WebState]
) -> None:
    """Otherwise deleting the retry would lose the scan altogether."""
    client, state = web
    client.login()
    _, body = client.post("/api/scans", {"targets": ["https://example.com"]})
    first = body["run"]
    _wait(lambda: state.jobs.is_active(first))
    client.post("/api/scans/stop", {"run": first})
    _wait(lambda: not state.jobs.is_active(first))
    second = client.post("/api/scans/retry", {"run": first})[1]["run"]
    _wait(lambda: state.jobs.is_active(second))
    client.post("/api/scans/stop", {"run": second})
    _wait(lambda: not state.jobs.is_active(second))
    assert state.jobs.superseded(first) == second

    state.jobs.delete(second)

    assert state.jobs.superseded(first) is None
    payload = client.get("/api/runs")[1]
    listed = {r["name"] for r in payload["runs"]} | {p["name"] for p in payload["pending"]}
    assert first in listed


def test_a_run_deleted_while_its_exit_is_being_recorded_stays_deleted(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The process is gone a moment before its exit is written down.

    Deleting in that moment used to remove the record, then the exit was
    written into a fresh one: the deleted run came back, and the attempt it
    had replaced stayed hidden behind it.
    """
    client, state = web
    client.login()
    jobs = state.jobs
    go = threading.Event()
    record = JobManager._update_job

    def slow_exit_record(self: JobManager, name: str, **changes: Any) -> None:
        if "exit_code" in changes:
            go.wait(10)
        record(self, name, **changes)

    monkeypatch.setattr(JobManager, "_update_job", slow_exit_record)
    _, body = client.post("/api/scans", {"targets": ["https://example.com"]})
    run = body["run"]
    _wait(lambda: jobs.is_active(run))
    jobs.stop(run)
    with jobs._lock:
        proc = jobs._procs[run]
    _wait(lambda: proc.poll() is not None)
    # The process has exited but its exit is not recorded: still active.
    assert jobs.is_active(run)

    deleted: list[bool] = []
    deleting = threading.Thread(target=lambda: deleted.append(jobs.delete(run)))
    deleting.start()
    time.sleep(0.3)
    assert deleting.is_alive()  # waiting for the exit to be recorded
    go.set()
    deleting.join(10)
    assert deleted == [True]
    time.sleep(0.3)
    assert jobs.read_job(run) is None
    assert not (state.runs_dir / run).exists()
    payload = client.get("/api/runs")[1]
    listed = {r["name"] for r in payload["runs"]} | {p["name"] for p in payload["pending"]}
    assert run not in listed


def test_deleting_waits_for_a_finished_runs_exit_hooks(web: tuple[Client, WebState]) -> None:
    """Teardown and harvesting run after the exit is recorded; delete waits for them."""
    client, state = web
    client.login()
    jobs = state.jobs
    release, hooked = threading.Event(), threading.Event()
    seen: list[bool] = []

    def hook(name: str) -> None:
        hooked.set()
        release.wait(10)
        seen.append((state.runs_dir / name).is_dir() or jobs.read_job(name) is not None)

    jobs.exit_hooks.append(hook)
    _, body = client.post("/api/scans", {"targets": ["https://example.com"]})
    run = body["run"]
    _wait(lambda: jobs.is_active(run))
    jobs.stop(run)
    assert hooked.wait(30)
    deleting = threading.Thread(target=jobs.delete, args=(run,))
    deleting.start()
    time.sleep(0.3)
    assert deleting.is_alive()
    release.set()
    deleting.join(10)
    # The hook ran on the run while it still existed; then it was deleted.
    assert seen == [True]
    assert jobs.read_job(run) is None


def test_a_zero_day_suggestion_starts_one_run_not_a_phased_campaign(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A map run, a run per area and a verify run was a crowd for one suggestion."""
    _, state = web
    launched: list[tuple[str, dict[str, Any]]] = []

    def launch(project_id: str, body: dict[str, Any]) -> str:
        launched.append((project_id, body))
        return "0day-app-1"

    def phased(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        pytest.fail("a suggestion started a phased campaign")

    project = {"id": "p1", "name": "app"}
    monkeypatch.setattr(cve_lab, "ensure_project", lambda _lab, _repo: (project, True))
    monkeypatch.setattr(state.lab, "launch_zero_day", launch)
    monkeypatch.setattr(state.campaigns, "start", phased)
    result = state.approve_candidate(
        {"kind": "zero_day", "repo": "https://github.com/acme/app"}, {"focus": "webhooks"}
    )
    assert result == {"run": "0day-app-1", "project": "p1", "project_name": "app"}
    assert launched == [("p1", {"ref": "", "focus": "webhooks", "max_budget_usd": None})]


def test_a_scan_stopped_the_moment_it_launches_still_stops(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Between the process starting and its pid being written down, Stop used to say no."""
    client, state = web
    client.login()
    jobs = state.jobs
    record = JobManager._update_job
    gate = threading.Event()

    def slow_pid(self: JobManager, name: str, **changes: Any) -> None:
        if "pid" in changes:
            gate.wait(10)
        record(self, name, **changes)

    monkeypatch.setattr(JobManager, "_update_job", slow_pid)
    launching = threading.Thread(
        target=client.post, args=("/api/scans", {"targets": ["https://example.com"]})
    )
    launching.start()
    _wait(lambda: bool(jobs._procs))
    run = next(iter(jobs._procs))
    proc = jobs._procs[run]
    assert jobs.stop(run)
    gate.set()
    launching.join(10)
    _wait(lambda: proc.poll() is not None)


def test_rename_shows_in_the_run_list(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "cli_run")
    assert (
        client.post("/api/scans/rename", {"run": "cli_run", "title": "  Acme  bounty "})[0] == 200
    )
    entry = next(r for r in client.get("/api/runs")[1]["runs"] if r["name"] == "cli_run")
    assert entry["title"] == "Acme bounty"
    assert client.post("/api/scans/rename", {"run": "../etc", "title": "x"})[0] == 400


# -- issue editing and follow-up scans ------------------------------------------


def test_issue_edits_overlay_the_scan_findings(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "r1")

    status, body = client.post(
        "/api/issues/update",
        {
            "run": "r1",
            "id": "v1",
            "changes": {
                "severity": "critical",
                "status": "confirmed",
                "note": "Chained to admin takeover.",
            },
        },
    )
    assert status == 200, body

    found = client.get("/api/vulnerabilities?run=r1")[1]
    assert found[0]["severity"] == "critical"
    assert found[0]["web"]["original"]["severity"] == "high"
    assert found[0]["web"]["edited"] is True
    # The scan's own file is never rewritten.
    on_disk = json.loads(
        (state.data_dir / "strix_runs" / "r1" / "vulnerabilities.json").read_text()
    )
    assert on_disk[0]["severity"] == "high"

    assert (
        client.post(
            "/api/issues/update", {"run": "r1", "id": "v1", "changes": {"severity": "spicy"}}
        )[0]
        == 400
    )

    assert client.post("/api/issues/hide", {"run": "r1", "id": "v1"})[0] == 200
    assert client.get("/api/vulnerabilities?run=r1")[1] == []
    assert client.post("/api/issues/hide", {"run": "r1", "id": "v1", "hidden": False})[0] == 200
    assert len(client.get("/api/vulnerabilities?run=r1")[1]) == 1


def test_follow_up_resumes_the_same_scan_with_the_task(web: tuple[Client, WebState]) -> None:
    """Extra work on a finding belongs to the scan that found it.

    A finished scan is resumed with the task as its instruction, so the agents
    keep their context and the results land in the same run.
    """
    client, state = web
    client.login()
    _make_run(state.data_dir, "r1", status="stopped")

    status, body = client.post(
        "/api/issues/follow-up",
        {"run": "r1", "id": "v1", "kind": "escalate", "instruction": "Test account: alice"},
    )
    assert status == 200, body
    assert body == {"ok": True, "delivery": "resumed", "run": "r1"}
    # No second run was created.
    assert {r["name"] for r in client.get("/api/runs")[1]["runs"]} == {"r1"}

    recorded = state.data_dir / "argv.json"
    _wait(recorded.is_file)
    argv = recorded.read_text()
    assert "--resume=r1" in argv
    assert "ESTABLISH THE REAL IMPACT" in argv
    assert "Test account: alice" in argv
    # The finding is identified for an agent that has lost the thread.
    assert "XSS" in argv
    client.post("/api/scans/stop", {"run": "r1"})
    _wait(lambda: not state.jobs.is_active("r1"))

    thread = client.get("/api/vulnerabilities?run=r1")[1][0]["web"]["activity"]
    assert thread[-1]["kind"] == "task"
    assert thread[-1]["task"] == "escalate"
    assert thread[-1]["delivery"] == "resumed"

    assert client.post("/api/issues/follow-up", {"run": "r1", "id": "v1", "kind": "nope"})[0] == 400
    unknown = client.post("/api/issues/follow-up", {"run": "r1", "id": "zz", "kind": "retest"})
    assert unknown[0] == 400


def test_issue_sections_and_metadata_are_editable(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "r4")

    def update(changes: dict[str, Any]) -> tuple[int, Any]:
        return client.post("/api/issues/update", {"run": "r4", "id": "v1", "changes": changes})

    status, body = update(
        {
            "impact": "  Steals the session of any user who opens the link.\r\n",
            "tags": ["XSS", "verified", "xss", "  stored  xss "],
            "priority": "high",
            "confidence": "certain",
        }
    )
    assert status == 200, body
    found = client.get("/api/vulnerabilities?run=r4")[1][0]
    assert found["impact"] == "Steals the session of any user who opens the link."
    assert found["tags"] == ["xss", "verified", "stored-xss"]
    assert (found["priority"], found["confidence"]) == ("high", "certain")

    # Rewriting a section keeps the scan's version for "revert", and the
    # history keeps both sides for the diff.
    assert update({"description": "Rewritten by the operator."})[0] == 200
    found = client.get("/api/vulnerabilities?run=r4")[1][0]
    assert found["description"] == "Rewritten by the operator."
    original = found["web"]["original"]["description"]
    assert original != found["description"]
    change = found["web"]["activity"][-1]["changes"]["description"]
    assert change == [original, "Rewritten by the operator."]

    assert update({"description": "   "})[0] == 400
    assert update({"tags": ["no spaces/slashes"]})[0] == 400
    assert update({"tags": "xss"})[0] == 400
    assert update({"priority": "whenever"})[0] == 400
    assert update({"status": "in_progress"})[0] == 200
    # Clearing an optional section is allowed; setting a value it already has is not logged.
    before = len(client.get("/api/vulnerabilities?run=r4")[1][0]["web"]["activity"])
    assert update({"impact": ""})[0] == 200
    assert update({"impact": ""})[0] == 200
    after = client.get("/api/vulnerabilities?run=r4")[1][0]["web"]["activity"]
    assert len(after) == before + 1


def test_a_comment_mentioning_strix_hands_the_scan_a_task(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "r5", status="stopped")

    plain = client.post(
        "/api/issues/comment", {"run": "r5", "id": "v1", "text": "mail@strix.example"}
    )
    assert plain[0] == 200 and "task" not in plain[1]

    status, body = client.post(
        "/api/issues/comment",
        {"run": "r5", "id": "v1", "text": "@strix check whether the admin panel is reachable too"},
    )
    assert status == 200, body
    assert body["task"] == "resumed"
    recorded = state.data_dir / "argv.json"
    _wait(recorded.is_file)
    argv = recorded.read_text()
    assert "--resume=r5" in argv
    assert "THE OPERATOR HAS A TASK" in argv
    assert "admin panel is reachable" in argv

    # The scan is busy now; a second task is refused but the comment is kept.
    status, body = client.post(
        "/api/issues/comment", {"run": "r5", "id": "v1", "text": "@strix and the API"}
    )
    assert status == 200
    assert body.get("task_error") or body.get("task") == "steered"
    client.post("/api/scans/stop", {"run": "r5"})
    _wait(lambda: not state.jobs.is_active("r5"))
    kinds = [e["kind"] for e in client.get("/api/vulnerabilities?run=r5")[1][0]["web"]["activity"]]
    assert kinds.count("comment") == 3
    assert kinds.count("task") >= 1

    # A bare mention with nothing to do is just a comment.
    status, body = client.post("/api/issues/comment", {"run": "r5", "id": "v1", "text": "@strix"})
    assert status == 200 and "task_error" in body


def test_issue_activity_records_edits_and_comments(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "r3")

    client.post(
        "/api/issues/update", {"run": "r3", "id": "v1", "changes": {"severity": "critical"}}
    )
    status, body = client.post(
        "/api/issues/comment", {"run": "r3", "id": "v1", "text": "  Reported to the program.  "}
    )
    assert status == 200, body
    client.post("/api/issues/hide", {"run": "r3", "id": "v1"})

    thread = client.get("/api/vulnerabilities?run=r3&hidden=1")[1][0]["web"]["activity"]
    assert [e["kind"] for e in thread] == ["edit", "comment", "dismissed"]
    assert thread[0]["changes"] == {"severity": ["high", "critical"]}
    assert thread[1]["text"] == "Reported to the program."
    assert all(e["at"] and e["id"] for e in thread)

    # An unchanged value is not worth an entry.
    same = {"run": "r3", "id": "v1", "changes": {"severity": "critical"}}
    client.post("/api/issues/update", same)
    assert len(client.get("/api/vulnerabilities?run=r3&hidden=1")[1][0]["web"]["activity"]) == 3

    assert client.post("/api/issues/comment", {"run": "r3", "id": "v1", "text": " "})[0] == 400
    # Comments are the operator's to remove; the record of an edit is not.
    drop = {"run": "r3", "id": "v1"}
    assert client.post("/api/issues/comment-delete", {**drop, "entry": thread[0]["id"]})[0] == 404
    assert client.post("/api/issues/comment-delete", {**drop, "entry": thread[1]["id"]})[0] == 200
    left = client.get("/api/vulnerabilities?run=r3&hidden=1")[1][0]["web"]["activity"]
    assert [e["kind"] for e in left] == ["edit", "dismissed"]


def test_run_list_counts_follow_issue_edits(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "r2")
    before = next(r for r in client.get("/api/runs")[1]["runs"] if r["name"] == "r2")
    assert before["severity_counts"]["high"] == 1

    client.post(
        "/api/issues/update", {"run": "r2", "id": "v1", "changes": {"severity": "critical"}}
    )
    after = next(r for r in client.get("/api/runs")[1]["runs"] if r["name"] == "r2")
    assert after["severity_counts"] == {**before["severity_counts"], "high": 0, "critical": 1}

    client.post("/api/issues/hide", {"run": "r2", "id": "v1"})
    emptied = next(r for r in client.get("/api/runs")[1]["runs"] if r["name"] == "r2")
    assert emptied["severity_counts"]["critical"] == 0


def test_follow_up_steers_a_live_scan_instead_of_resuming(
    web: tuple[Client, WebState], scan_loop: asyncio.AbstractEventLoop
) -> None:
    """A running scan is given the task directly; nothing is restarted."""
    client, state = web
    run_dir = _make_run(state.data_dir, "live", status="running", end=False)
    coordinator = _FakeCoordinator()
    coordinator.names = {"root": "strix", "done": "scribe"}
    coordinator.parent_of = {"root": None, "done": "root"}
    server = ScanControlServer(run_dir, coordinator, scan_loop)
    server.start()
    try:
        client.login()
        status, body = client.post(
            "/api/issues/follow-up", {"run": "live", "id": "v1", "kind": "retest"}
        )
        assert status == 200, body
        assert body["delivery"] == "steered"
        # Delivered to the root agent of this scan, not a new process.
        agent_id, message = coordinator.sent[-1]
        assert agent_id == "root"
        assert "RETEST ONE OF YOUR FINDINGS" in message["content"]
        assert message["from"] == "user"
        assert not state.jobs.is_active("live")
    finally:
        server.stop()

    thread = client.get("/api/vulnerabilities?run=live")[1][0]["web"]["activity"]
    assert thread[-1] == {**thread[-1], "kind": "task", "task": "retest", "delivery": "steered"}


def test_message_to_a_stopped_scan_picks_it_back_up(web: tuple[Client, WebState]) -> None:
    """The live prompt still works once a scan has finished.

    There is no agent to steer, so the message becomes the instruction the run
    resumes with -- the same route a follow-up on a finding takes.
    """
    client, state = web
    run_dir = _make_run(state.data_dir, "done_run", status="completed")
    (run_dir / ".state" / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "completed", "child": "completed"},
                "names": {"root": "strix", "child": "recon"},
                "parent_of": {"root": None, "child": "root"},
            }
        ),
        encoding="utf-8",
    )
    client.login()

    status, body = client.post(
        "/api/agents/steer",
        {"run": "done_run", "agent_id": "root", "message": "Check the admin panel too."},
    )
    assert status == 200, body
    assert body == {"ok": True, "delivery": "resumed"}

    recorded = state.data_dir / "argv.json"
    _wait(recorded.is_file)
    argv = json.loads(recorded.read_text())
    assert "--resume=done_run" in argv
    assert "--instruction=Check the admin panel too." in argv

    # Already running again: there is nothing to resume a second time.
    again = client.post(
        "/api/agents/steer", {"run": "done_run", "agent_id": "root", "message": "more"}
    )
    assert again[0] == 409
    client.post("/api/scans/stop", {"run": "done_run"})
    _wait(lambda: not state.jobs.is_active("done_run"))


def test_a_stopped_scan_says_why_it_stopped(web: tuple[Client, WebState]) -> None:
    """A scan that went quiet should not look the same as one that finished."""
    client, state = web
    # No end_time and no live process: the engine never settled this run.
    _make_run(state.data_dir, "cut_run", status="running")
    (state.data_dir / ".web" / "logs").mkdir(parents=True, exist_ok=True)
    (state.data_dir / ".web" / "logs" / "cut_run.log").write_text(
        "working...\nScan cut_run stopped: persistent rate limit from the LLM provider\n",
        encoding="utf-8",
    )
    (state.data_dir / ".web" / "jobs" / "cut_run.json").write_text(
        json.dumps({"run_name": "cut_run", "kind": "scan", "state": "exited", "pid": 1}),
        encoding="utf-8",
    )
    client.login()

    _, run, _ = client.request("/api/run?run=cut_run")
    reason = run["web"]["stop_reason"]
    assert reason is not None
    assert "rate-limited" in reason["title"]
    assert "clears on its own" in reason["detail"]

    # The run list carries it too, so the sidebar can show it without a second call.
    _, runs, _ = client.request("/api/runs")
    entry = next(r for r in runs["runs"] if r["name"] == "cut_run")
    assert entry["stop_reason"]["title"] == reason["title"]


def test_a_completed_scan_has_nothing_to_explain(web: tuple[Client, WebState]) -> None:
    client, state = web
    _make_run(state.data_dir, "good_run", status="completed")
    client.login()
    _, run, _ = client.request("/api/run?run=good_run")
    assert run["web"]["stop_reason"] is None


def test_the_engines_own_exit_reason_wins_over_the_log(web: tuple[Client, WebState]) -> None:
    """coverage.json is what the engine decided; the log is only a fallback."""
    client, state = web
    run_dir = _make_run(state.data_dir, "broke_run", status="interrupted")
    (run_dir / "coverage.json").write_text(
        json.dumps({"completeness": {"exit_reason": "budget_exceeded"}}), encoding="utf-8"
    )
    (state.data_dir / ".web" / "logs").mkdir(parents=True, exist_ok=True)
    (state.data_dir / ".web" / "logs" / "broke_run.log").write_text(
        "persistent rate limit\n", encoding="utf-8"
    )
    client.login()
    _, run, _ = client.request("/api/run?run=broke_run")
    assert run["web"]["stop_reason"]["title"] == "Spending limit reached"


# -- load: transcripts, payload size --------------------------------------------


def test_transcripts_are_rebuilt_only_when_files_change_and_sent_as_deltas(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(transcripts, "_MIN_REBUILD_SECONDS", 0.0)
    run_dir = _make_run(tmp_path, "r")
    db = run_dir / ".state" / "agents.db"
    events = [{"id": "e-1", "type": "chat", "data": {"content": "hi"}}]
    builds: list[int] = []

    def build(_: Path) -> dict[str, Any]:
        builds.append(1)
        copied = [dict(e) for e in events]
        return {"agents": [{"id": "a"}], "events": copied, "approval_history": []}

    cache = transcripts.TranscriptCache(build)
    first = cache.payload(run_dir)
    assert first["delta"] is False
    assert [e["id"] for e in first["events"]] == ["e-1"]
    # Nothing on disk changed: no rebuild, and a poller gets an empty delta.
    again = cache.payload(run_dir, first["cursor"])
    assert len(builds) == 1
    assert again == {**again, "delta": True, "events": [], "cursor": first["cursor"]}

    # One event changes, one is new: only those two go out.
    events[0]["data"] = {"content": "hi there"}
    events.append({"id": "e-2", "type": "tool", "data": {}})
    db.write_bytes(b"changed")
    changed = cache.payload(run_dir, first["cursor"])
    assert len(builds) == 2
    assert changed["delta"] is True
    assert [e["id"] for e in changed["events"]] == ["e-1", "e-2"]
    assert changed["events"][0]["data"]["content"] == "hi there"
    assert cache.payload(run_dir, changed["cursor"])["events"] == []

    # A cursor from another run, a restart or a future generation gets everything.
    future = first["cursor"].rsplit(".", 1)[0] + ".99"
    for stale in ("junk", "deadbeef.0000.1", future):
        full = cache.payload(run_dir, stale)
        assert full["delta"] is False
        assert len(full["events"]) == 2


def test_run_payload_drops_the_per_request_usage_log(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    run_dir = _make_run(state.data_dir, "usage-run")
    record = json.loads((run_dir / "run.json").read_text())
    entry = {"input_tokens": 10, "output_tokens": 2}
    record["llm_usage"] = {
        "requests": 2,
        "input_tokens": 20,
        "request_usage_entries": [entry, entry],
        "agents": [
            {"agent_id": "a", "model": "m", "requests": 2, "request_usage_entries": [entry]}
        ],
    }
    (run_dir / "run.json").write_text(json.dumps(record))
    status, payload = client.get("/api/run?run=usage-run")
    assert status == 200
    usage = payload["llm_usage"]
    assert usage["requests"] == 2
    assert usage["input_tokens"] == 20
    assert "request_usage_entries" not in usage
    assert usage["agents"] == [{"agent_id": "a", "model": "m", "requests": 2}]


def test_large_json_is_gzipped_for_clients_that_accept_it(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    run_dir = _make_run(state.data_dir, "big-run")
    findings = [{"id": f"v{i}", "title": "X" * 200, "severity": "low"} for i in range(50)]
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings))

    status, raw, headers = client.request(
        "/api/vulnerabilities?run=big-run", headers={"Accept-Encoding": "gzip"}
    )
    assert status == 200
    assert headers.get("Content-Encoding") == "gzip"
    assert len(json.loads(gzip.decompress(raw))) == 50
    # Without the header the body is plain JSON, as before.
    status, plain, headers = client.request("/api/vulnerabilities?run=big-run")
    assert "Content-Encoding" not in headers
    assert len(plain) == 50


def test_unchanged_answers_are_not_sent_again(web: tuple[Client, WebState]) -> None:
    client, state = web
    run_dir = _make_run(state.data_dir, "etag-run")
    client.login()
    for path in (
        "/api/run?run=etag-run",
        "/api/vulnerabilities?run=etag-run",
        "/api/report?run=etag-run",
        "/api/runs",
    ):
        status, _, headers = client.request(path)
        assert status == 200
        etag = headers["ETag"]
        assert "Server-Timing" in headers
        status, body, headers = client.request(path, headers={"If-None-Match": etag})
        assert (status, body) == (304, b""), path
        assert headers["ETag"] == etag
    # The engine writes a new finding: the answer changes, and so does its tag.
    _, _, headers = client.request("/api/vulnerabilities?run=etag-run")
    old = headers["ETag"]
    findings = [{"id": "v1", "title": "XSS", "severity": "high"}, {"id": "v2", "title": "SQLi"}]
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings))
    status, body, headers = client.request(
        "/api/vulnerabilities?run=etag-run", headers={"If-None-Match": old}
    )
    assert status == 200
    assert [v["id"] for v in body] == ["v1", "v2"]
    assert headers["ETag"] != old


def test_engine_files_are_read_once_per_change(web: tuple[Client, WebState]) -> None:
    client, state = web
    run_dir = _make_run(state.data_dir, "cached-run")
    client.login()
    client.request("/api/run?run=cached-run")
    misses = state.files.misses
    for _ in range(3):
        client.request("/api/run?run=cached-run")
        client.request("/api/runs")
    client.request("/api/runs")
    first_list = state.files.misses
    client.request("/api/runs")
    assert state.files.misses == first_list  # nothing changed: nothing re-read
    assert state.files.misses - misses <= 3  # the list entry and its findings, once
    record = json.loads((run_dir / "run.json").read_text())
    record["scan_mode"] = "deep"
    (run_dir / "run.json").write_text(json.dumps(record))
    _, summary = client.get("/api/run?run=cached-run")
    assert summary["scan_mode"] == "deep"


def test_the_process_log_is_read_from_an_offset(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    log = state.jobs.log_path("log-run")
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_bytes(b"first line\n")
    _, first = client.get("/api/scans/log?run=log-run")
    assert first["log"] == "first line\n"
    assert first["reset"] is True
    # Appended text, ending in half of a two-byte character.
    euro = "é".encode()
    with log.open("ab") as handle:
        handle.write(b"second " + euro[:1])
    _, more = client.get(f"/api/scans/log?run=log-run&from={first['offset']}")
    assert (more["log"], more["reset"]) == ("second ", False)
    with log.open("ab") as handle:
        handle.write(euro[1:] + b" done\n")
    _, rest = client.get(f"/api/scans/log?run=log-run&from={more['offset']}")
    assert rest["log"] == "é done\n"
    # The log was replaced (a retry): the reader is told to start over.
    log.write_bytes(b"new\n")
    _, fresh = client.get(f"/api/scans/log?run=log-run&from={rest['offset']}")
    assert (fresh["log"], fresh["reset"]) == ("new\n", True)


def test_the_bundle_is_served_gzipped(web: tuple[Client, WebState]) -> None:
    client, state = web
    assets = sorted((state.assets_dir / "assets").glob("*.js"))
    if not assets:
        pytest.skip("no built bundle")
    path = "/assets/" + assets[0].name
    status, body, headers = client.request(path, headers={"Accept-Encoding": "gzip"})
    assert status == 200
    assert headers["Content-Encoding"] == "gzip"
    assert gzip.decompress(body) == assets[0].read_bytes()
    assert "immutable" in headers["Cache-Control"]


def test_version_endpoints(web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch) -> None:
    client, state = web
    client.login()
    monkeypatch.setattr(state.versions, "_remote_head", lambda *_: "b" * 40)

    def offline(*_: Any, **__: Any) -> bytes:
        raise versions.CheckError("offline")

    monkeypatch.setattr(state.versions, "_get", offline)
    _, payload = client.get("/api/version")
    assert payload["running"]["engine_version"]
    assert payload["config"]["mode"] == "check"
    assert payload["updater"]["available"] is False  # not in a compose container here
    assert "token" not in json.dumps(payload["config"]).replace("token_set", "")

    status, saved = client.post(
        "/api/version/config", {"values": {"repo": "someone/strix-web", "token": "ghp_" + "y" * 36}}
    )
    assert status == 200
    assert saved["config"]["repo"] == "https://github.com/someone/strix-web"
    assert saved["config"]["token_set"] is True
    assert "ghp_" not in json.dumps(saved)
    status, _ = client.post("/api/version/config", {"values": {"mode": "always"}})
    assert status == 400

    status, checked = client.post("/api/version/check", {})
    assert status == 200
    assert checked["web"]["head"] == "b" * 40
    _, runs = client.get("/api/runs")
    assert "update_available" in runs

    status, refused = client.post("/api/version/update", {})
    assert status == 400
    assert refused["error"]


def test_traffic_tab_links_findings_and_report_evidence(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    run_dir = _make_run(state.data_dir, "traffic-run")
    store = TrafficStore(run_dir)
    session = store.new_session()
    store.save(
        session,
        [
            {
                "id": i,
                "created_at": "2026-12-11T10:00:00+00:00",
                "method": "POST" if i == 2 else "GET",
                "tls": False,
                "host": "app.test",
                "port": 80,
                "path": f"/p{i}",
                "query": "",
                "req_raw": f"GET /p{i} HTTP/1.1\r\nHost: app.test\r\n\r\n".encode(),
                "status": 200,
                "resp_len": 2,
                "resp_raw": b"HTTP/1.1 200 OK\r\n\r\n<script>alert(1)</script>",
            }
            for i in (1, 2, 3)
        ],
    )
    store.close()
    (run_dir / "evidence").mkdir()
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
    (run_dir / "evidence" / "v1-1.png").write_bytes(png)
    findings = [
        {
            "id": "v1",
            "title": "XSS",
            "severity": "high",
            "http_exchange_ids": ["2"],
            "traffic_session": session,
            "screenshots": [{"file": "v1-1.png", "caption": "alert", "source": "/workspace/a.png"}],
        }
    ]
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings))

    status, listing = client.get("/api/traffic?run=traffic-run")
    assert status == 200
    assert [i["ref"] for i in listing["items"]] == ["1:3", "1:2", "1:1"]
    assert listing["items"][1]["findings"] == [{"id": "v1", "title": "XSS", "severity": "high"}]
    assert client.get("/api/traffic?run=traffic-run&method=POST")[1]["total"] == 1
    assert client.get("/api/traffic?run=traffic-run&finding=v1")[1]["total"] == 1
    status, item = client.get("/api/traffic/item?run=traffic-run&ref=1:2")
    assert (status, item["response"]["body"]) == (200, "<script>alert(1)</script>")
    assert client.get("/api/traffic/item?run=traffic-run&ref=9:9")[0] == 404
    status, raw, headers = client.request("/api/traffic/raw?run=traffic-run&ref=1:2&part=response")
    assert (status, raw) == (200, b"HTTP/1.1 200 OK\r\n\r\n<script>alert(1)</script>")
    assert headers["Content-Type"] == "application/octet-stream"
    assert "attachment" in headers["Content-Disposition"]

    # The operator links one more request and drops the agent's.
    assert (
        client.post(
            "/api/issues/traffic", {"run": "traffic-run", "id": "v1", "ref": "1:3", "linked": True}
        )[0]
        == 200
    )
    assert (
        client.post(
            "/api/issues/traffic", {"run": "traffic-run", "id": "v1", "ref": "1:2", "linked": False}
        )[0]
        == 200
    )
    assert (
        client.post("/api/issues/traffic", {"run": "traffic-run", "id": "nope", "ref": "1:3"})[0]
        == 400
    )
    finding = client.get("/api/vulnerabilities?run=traffic-run")[1][0]
    assert finding["traffic_refs"] == ["1:3"]
    change = finding["web"]["activity"][-1]["changes"]["http_evidence"]
    assert change == ["POST http://app.test/p2 (#2)", None]

    # Screenshots: served as images only, uploaded, removed.
    status, body, headers = client.request("/api/evidence?run=traffic-run&file=v1-1.png")
    assert (status, body, headers["Content-Type"]) == (200, png, "image/png")
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert client.get("/api/evidence?run=traffic-run&file=../run.json")[0] == 404
    status, up = client.post(
        "/api/issues/screenshot-upload",
        {"run": "traffic-run", "id": "v1", "data": base64.b64encode(png).decode(), "caption": "x"},
    )
    assert status == 200, up
    bad = base64.b64encode(b"<svg onload=alert(1)>").decode()
    assert (
        client.post(
            "/api/issues/screenshot-upload", {"run": "traffic-run", "id": "v1", "data": bad}
        )[0]
        == 400
    )
    assert (
        client.post(
            "/api/issues/screenshot-remove", {"run": "traffic-run", "id": "v1", "file": "v1-1.png"}
        )[0]
        == 200
    )
    shots = client.get("/api/vulnerabilities?run=traffic-run")[1][0]["screenshots"]
    assert [s["file"] for s in shots] == [up["screenshot"]["file"]]

    # The PDF carries the linked request.
    status, pdf, _ = client.request("/api/report/download?run=traffic-run&format=pdf")
    assert status == 200
    text = "".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages)
    assert "HTTP EVIDENCE" in text
    assert "/p3" in text


def test_the_exploit_feed_is_served_from_cache_and_never_fetches_in_a_request(
    web: tuple[Client, WebState],
) -> None:
    """The one network-facing panel must not put the network in a request's path."""
    client, state = web
    client.login()

    # Nothing cached yet: the panel says it is loading rather than blocking.
    status, payload, _ = client.request("/api/feed")
    assert status == 200, payload
    assert payload["enabled"] is True
    assert payload["loading"] is True
    assert payload["items"] == []

    # Once the background refresh has written a cache, the same request serves it.
    state.feeds._write(
        {
            "updated_at": "2026-12-14T12:00:00+00:00",
            "counts": {"last_7_days": 11, "kev_total": 3},
            "items": [{"cve": "CVE-2024-0001", "kev": True, "nuclei": False, "poc_count": 0}],
            "sources": {"kev": {"ok": True}},
        }
    )
    status, payload, _ = client.request("/api/feed")
    assert status == 200
    assert payload["loading"] is False
    assert payload["counts"]["last_7_days"] == 11
    assert [item["cve"] for item in payload["items"]] == ["CVE-2024-0001"]


def test_the_exploit_feed_can_be_switched_off_entirely(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state = web
    client.login()
    state.feeds._write({"updated_at": "2026-12-14T12:00:00+00:00", "items": [{"cve": "x"}]})

    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    status, payload, _ = client.request("/api/feed")
    assert status == 200
    assert payload["enabled"] is False
    # Even with a cache sitting on disk, nothing is served.
    assert payload["items"] == []


def test_the_cve_tracker_needs_a_login_and_refuses_a_bad_id(
    web: tuple[Client, WebState],
) -> None:
    client, _ = web

    # The tracker reaches outside, so it must not answer an anonymous caller.
    status, _, _ = client.request("/api/cve?cve=CVE-2021-44228")
    assert status == 401

    client.login()
    status, payload, _ = client.request("/api/cve?cve=../../etc/passwd")
    assert status == 400
    assert "not a CVE id" in payload["error"]


def test_an_unknown_cve_with_nvd_down_is_a_404_not_a_hang(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = web
    client.login()

    def unreachable(*_a: object, **_k: object) -> object:
        raise OSError("name or service not known")

    monkeypatch.setattr(cves, "fetch_nvd", unreachable)
    status, payload, _ = client.request("/api/cve?cve=CVE-2021-44228")
    assert status == 404
    assert "could not be asked" in payload["error"]


def _cve(cve: str, **over: object) -> dict[str, object]:
    return {
        "cve": cve, "published": "2026-06-01", "severity": "high", "score": 8.0,
        "description": f"Something in {cve}", "vendor": "acme", "weaknesses": [],
        "affected": [], "references": [], **over,
    }  # fmt: skip


def test_a_cve_search_lists_everything_from_the_local_database(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No filter means every CVE, newest first, and nothing asked of NVD."""
    client, state = web
    client.login()

    def unreachable(*_a: object, **_k: object) -> object:
        raise AssertionError("a search went to the network")

    monkeypatch.setattr(cves, "_get_json", unreachable)
    monkeypatch.setattr(cves, "nvd", unreachable)
    state.cves.db.store(
        [_cve(f"CVE-2026-{i:04d}", published=f"2026-06-{1 + i:02d}") for i in range(25)]
    )
    state.cves.db.store_kev([{"cve": "CVE-2026-0003"}])
    state.cves.db.store_nuclei(["CVE-2026-0004"])

    status, payload, _ = client.request("/api/cve/search?size=10")
    assert status == 200, payload
    assert payload["total"] == 25
    assert [r["cve"] for r in payload["rows"]][:2] == ["CVE-2026-0024", "CVE-2026-0023"]
    assert len(payload["rows"]) == 10

    status, page3, _ = client.request("/api/cve/search?size=10&start=20")
    assert [r["cve"] for r in page3["rows"]] == [f"CVE-2026-{i:04d}" for i in range(4, -1, -1)]
    flags = {r["cve"]: (r["kev"], r["nuclei"]) for r in page3["rows"]}
    assert flags["CVE-2026-0003"] == (True, False)
    assert flags["CVE-2026-0004"] == (False, True)

    status, kev, _ = client.request("/api/cve/search?kev=1")
    assert [r["cve"] for r in kev["rows"]] == ["CVE-2026-0003"]
    status, nuclei, _ = client.request("/api/cve/search?nuclei=1&severity=high")
    assert [r["cve"] for r in nuclei["rows"]] == ["CVE-2026-0004"]


def test_the_tracker_reports_how_complete_its_copy_is(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    state.cves.db.store([_cve("CVE-2026-0001")])
    status, payload, _ = client.request("/api/cve/status")
    assert status == 200
    assert payload["counts"]["cves"] == 1
    assert payload["built"] is False


def test_a_cve_with_no_fixing_commit_offers_no_hunt(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state = web
    client.login()
    state.cves.db.store([_cve("CVE-2026-1234")])
    monkeypatch.setattr(cves, "fetch_osv", lambda cve: {"id": cve, "fixes": [], "missing": True})

    status, payload, _ = client.request("/api/cve/osv?cve=CVE-2026-1234")
    assert status == 200
    assert payload == {"cve": "CVE-2026-1234", "checked": True, "one_day": None}

    status, payload = client.post("/api/cve/hunt", {"cve": "CVE-2026-1234"})
    assert status == 404
    assert "no public fixing commit" in payload["error"]
    status, payload, _ = client.request("/api/cve/hunt?cve=CVE-2026-1234")
    assert payload == {"hunt": None}


def test_one_click_starts_a_hunt_and_a_second_click_finds_it(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state = web
    client.login()
    state.cves.db.store([_cve("CVE-2021-44228")])
    monkeypatch.setattr(
        cves,
        "fetch_osv",
        lambda cve: {"id": cve, "aliases": [], "summary": "", "packages": [],
                     "fixes": [{"repo": "https://github.com/apache/logging-log4j2",
                                "fix": "38513a7d"}]},
    )  # fmt: skip
    # The pipeline itself is tested in test_cves; here, only the route's wiring,
    # without cloning anything from the internet.
    import threading  # noqa: PLC0415

    gate = threading.Event()

    def pipeline(self: cve_lab.Hunts, hunt: dict[str, object], _wanted: object) -> None:
        gate.wait(5)
        self._save(hunt, stage="running", state="running", run="run-9")

    monkeypatch.setattr(cve_lab.Hunts, "_pipeline", pipeline)

    status, first = client.post("/api/cve/hunt", {"cve": "cve-2021-44228"})
    assert status == 200, first
    assert first["state"] == "working"
    assert first["repo"] == "https://github.com/apache/logging-log4j2"
    status, second = client.post("/api/cve/hunt", {"cve": "CVE-2021-44228"})
    assert second["started_at"] == first["started_at"]

    gate.set()
    state.hunts.wait("CVE-2021-44228", 5)
    status, payload, _ = client.request("/api/cve/hunt?cve=CVE-2021-44228")
    assert payload["hunt"]["state"] == "running"
    assert payload["hunt"]["run"] == "run-9"
    # And it is listed, so a page that never saw it start can still find it.
    status, listed, _ = client.request("/api/cve/hunts")
    assert status == 200, listed
    assert [h["cve"] for h in listed["hunts"]] == ["CVE-2021-44228"]
    # Stop and skip are reachable, and say so when there is no such hunt.
    status, payload = client.post("/api/cve/hunt/stop", {"cve": "CVE-2021-44228"})
    assert status == 200 and payload["state"] == "running", payload
    status, payload = client.post("/api/cve/hunt/stop", {"cve": "CVE-2000-1111"})
    assert status == 404, payload
    status, payload = client.post("/api/cve/hunt/skip-deploy", {"cve": "CVE-2000-1111"})
    assert status == 404, payload


def test_the_overview_is_served_and_the_cost_card_remembers_its_choices(
    web: tuple[Client, WebState],
) -> None:
    """The page an instance that works on its own is read through."""
    client, _ = web

    status, _, _ = client.request("/api/overview")
    assert status == 401, "nobody reads this without logging in"

    client.login()
    status, page, _ = client.request("/api/overview")
    assert status == 200, page
    assert page["prefs"] == {"unit": "usd", "period": "7d"}
    assert page["spend"]["limit"] is None
    assert not any(item["kind"] == "limit" for item in page["needs_you"]), (
        "no limit is not a problem to report: it means no limit"
    )

    status, saved, _ = client.request(
        "/api/overview/prefs", {"unit": "tokens", "period": "30d", "limit": 2_000_000}
    )
    assert status == 200, saved
    assert saved["limit"] == {"amount": 2_000_000, "unit": "tokens"}

    # The choices live on the server, so the next reader sees the same ones.
    _, page, _ = client.request("/api/overview")
    assert page["prefs"] == {"unit": "tokens", "period": "30d"}
    assert "last_visit" not in page, "a window, not a mark that moves per reader"
    assert page["spend"]["unit"] == "tokens"
    assert not any(item["kind"] == "limit" for item in page["needs_you"])

    status, error, _ = client.request("/api/overview/prefs", {"unit": "euros"})
    assert status == 400, error


# -- exploit register: reported --------------------------------------------------


def test_an_exploit_can_be_marked_reported_and_unmarked(
    web: tuple[Client, WebState],
) -> None:
    client, state = web
    client.login()
    state.register().record(
        identifier="HHV-2026-0042", kind="zero_day", path="p/a", title="RCE"
    )

    status, _ = client.post(
        "/api/research/pocs/reported", {"id": "HHV-2026-0042", "ref": "H1-9"}
    )
    assert status == 200
    entry = next(e for e in client.get("/api/research/pocs")[1]["entries"])
    assert entry["reported_at"] and entry["report_ref"] == "H1-9"

    client.post("/api/research/pocs/reported", {"id": "HHV-2026-0042", "reported": False})
    entry = next(e for e in client.get("/api/research/pocs")[1]["entries"])
    assert not entry.get("reported_at")

    status, _ = client.post("/api/research/pocs/reported", {"id": "HHV-2026-9999"})
    assert status == 404


# -- failed hunts are suggested again, later ----------------------------------------


def _write_hunt(state: WebState, cve: str, *, failed_days_ago: float) -> None:
    stamp = (datetime.now(UTC) - timedelta(days=failed_days_ago)).isoformat(timespec="seconds")
    path = state.hunts.dir / f"{cve}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"cve": cve, "state": "failed", "started_at": stamp, "updated_at": stamp}),
        encoding="utf-8",
    )


def test_a_failed_hunt_is_not_suggested_again_at_once(web: tuple[Client, WebState]) -> None:
    _, state = web
    _write_hunt(state, "CVE-2026-1001", failed_days_ago=1)
    assert "CVE-2026-1001" in state._hunted()


def test_a_hunt_that_failed_a_week_ago_may_be_suggested_again(
    web: tuple[Client, WebState],
) -> None:
    """The clone timed out, the setup agent gave up: neither is a verdict."""
    _, state = web
    _write_hunt(state, "CVE-2026-1002", failed_days_ago=8)
    assert "CVE-2026-1002" not in state._hunted()


# -- needs you: what broke ------------------------------------------------------


def test_a_failed_scan_needs_you_until_dismissed(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    run_dir = _make_run(state.data_dir, "broke", status="failed")
    record = json.loads((run_dir / "run.json").read_text())
    record["end_time"] = datetime.now(UTC).isoformat(timespec="seconds")
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")

    items = client.get("/api/overview")[1]["needs_you"]
    failed = [i for i in items if i["kind"] == "run_failed"]
    assert [i["run"] for i in failed] == ["broke"]

    status, _ = client.post("/api/overview/dismiss", {"key": failed[0]["key"]})
    assert status == 200
    items = client.get("/api/overview")[1]["needs_you"]
    assert not [i for i in items if i["kind"] == "run_failed"]

    assert client.post("/api/overview/dismiss", {"key": ""})[0] == 400


def test_notification_channels_are_managed_and_their_secrets_kept(
    web: tuple[Client, WebState],
) -> None:
    client, _ = web
    client.login()

    status, reply = client.post(
        "/api/notify/save",
        {"kind": "ntfy", "url": "https://ntfy.sh/very-secret-topic", "events": ["finding"]},
    )
    assert status == 200, reply
    (channel,) = client.get("/api/notify")[1]["channels"]
    assert "very-secret" not in json.dumps(channel)

    assert client.post("/api/notify/save", {"kind": "ntfy", "events": ["finding"]})[0] == 400
    assert client.post("/api/notify/delete", {"id": channel["id"]})[0] == 200
    assert client.get("/api/notify")[1]["channels"] == []
    assert client.post("/api/notify/delete", {"id": channel["id"]})[0] == 400


def test_a_repeat_scan_starts_from_what_earlier_scans_found(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "first", status="completed")  # found an XSS on example.com

    status, payload = client.post(
        "/api/scans", {"targets": ["https://example.com/app"], "instruction": "Go."}
    )
    assert status == 200, payload
    request = state.jobs.read_job(payload["run"])["request"]
    assert request["instruction"].startswith("Go.")
    assert "WHAT EARLIER SCANS OF THIS TARGET ALREADY KNOW" in request["instruction"]
    assert "XSS" in request["instruction"]

    _, payload = client.post(
        "/api/scans", {"targets": ["https://example.com"], "use_memory": False}
    )
    assert "EARLIER SCANS" not in state.jobs.read_job(payload["run"])["request"]["instruction"]


def test_goals_can_be_written_for_a_run_that_has_none(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "no-goals")
    asked: list[Any] = []

    def ask(system: str, user: Any) -> str:
        del system
        asked.append(user)
        return '{"goals": ["Every page under /account is tested as a second user"]}'

    monkeypatch.setattr(state.goals, "_ask", ask)
    status, payload, _ = client.request("/api/goals/write", {"run": "no-goals"})
    assert status == 200, payload
    assert payload == {"ok": True, "goals": None}
    state.goals.wait("no-goals")
    # The web password never reaches the model.
    assert PASSWORD not in json.dumps(asked)

    entry = next(r for r in client.request("/api/runs")[1]["runs"] if r["name"] == "no-goals")
    assert entry["goals"]["written"] == "auto"
    assert entry["goals"]["goals"][0]["text"].startswith("Every page under /account")
    assert entry["goals"]["state"] == "paused"

    # A run that already has goals keeps them.
    status, payload, _ = client.request("/api/goals/write", {"run": "no-goals"})
    assert status == 409, payload
    assert payload["error"] == "This run already has goals."
    status, _, _ = client.request("/api/goals/write", {"run": "missing"})
    assert status == 404


def test_a_launch_asking_for_goals_starts_at_once_and_gets_them_later(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state = web
    client.login()
    release = threading.Event()

    def ask(system: str, user: Any) -> str:
        del system, user
        release.wait(20)
        return '{"goals": ["Every API endpoint is tested unauthenticated"]}'

    monkeypatch.setattr(state.goals, "_ask", ask)
    status, payload, _ = client.request(
        "/api/scans",
        {"targets": ["https://example.com"], "run_name": "auto-run", "auto_goals": True},
    )
    # The launch answered while the model was still thinking.
    assert status == 200, payload
    _wait((state.runs_dir / "auto-run" / "run.json").is_file)
    assert state.goals.status("auto-run") is None
    release.set()
    state.goals.wait("auto-run")
    goals = state.goals.status("auto-run") or {}
    assert goals["written"] == "auto"
    assert goals["state"] == "pursuing"
    client.request("/api/scans/stop", {"run": "auto-run"})
    _wait(lambda: not state.jobs.is_active("auto-run"))


def test_goals_being_written_are_not_written_twice(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state = web
    client.login()
    _make_run(state.data_dir, "slow-goals")
    release = threading.Event()
    calls: list[Any] = []

    def ask(system: str, user: Any) -> str:
        del system
        calls.append(user)
        release.wait(20)
        return '{"goals": ["Every form is tested"]}'

    monkeypatch.setattr(state.goals, "_ask", ask)
    status, payload, _ = client.request("/api/goals/write", {"run": "slow-goals"})
    assert status == 200, payload
    status, payload, _ = client.request("/api/goals/write", {"run": "slow-goals"})
    assert status == 409, payload
    assert payload["error"] == "Goals are already being written for this run."

    # The operator types goals while the model is still writing: theirs stand.
    status, payload, _ = client.request(
        "/api/goals/set", {"run": "slow-goals", "goals": ["Find an RCE"]}
    )
    assert status == 200, payload
    release.set()
    state.goals.wait("slow-goals")
    assert len(calls) == 1
    goals = state.goals.status("slow-goals") or {}
    assert [goal["text"] for goal in goals["goals"]] == ["Find an RCE"]
    assert goals["written"] == ""


def test_models_are_set_up_one_card_each_over_http(
    web: tuple[Client, WebState], config_file: Path
) -> None:
    client, _ = web
    client.login()
    card = {
        "name": "small-mac",
        "model": "openai/qwen3-8b",
        "api_base": "http://mac.lan:11434/v1",
        "api_key": "sk-small",
        "api_type": "auto",
        "size": "small",
        "uses": ["hunting", "quick"],
    }
    status, payload = client.post("/api/models", {"models": [card]})
    assert status == 200, payload

    status, page = client.get("/api/models")
    assert status == 200
    assert page["saved"] is True
    assert page["models"][0]["uses"] == ["hunting", "quick"]
    assert "sk-small" not in json.dumps(page)
    assert (config_file.parent / "models.json").is_file()

    status, payload = client.post("/api/models", {"models": [card, {**card, "name": "twin"}]})
    assert status == 400
    assert "a job runs on one model" in payload["error"]

    _, described = client.get("/api/settings")
    assert described["models_saved"] is True
    # Written for each scan by the Models page, never typed in General.
    assert "STRIX_EFFORT_LLM_CONNECTIONS" not in {f["key"] for f in described["fields"]}


# -- what kind of software a project is -----------------------------------------


def _product_project(client: Client, name: str = "libxml2") -> str:
    """A vendor project: ready the moment it is made, with no clone to wait for."""
    status, payload = client.post("/api/lab/projects/create", {"kind": "product", "name": name})
    assert status == 200, payload
    return str(payload["project"]["id"])


def test_the_operator_can_change_a_projects_software_kind(web: tuple[Client, WebState]) -> None:
    client, _ = web
    client.login()
    project_id = _product_project(client)
    # Nothing said, so it is what the lab has always assumed: a deployable service.
    _, page = client.get(f"/api/lab/project?id={project_id}")
    assert page["project"]["software"] == "service"

    status, payload = client.post(
        "/api/lab/projects/update", {"id": project_id, "software": "library"}
    )
    assert status == 200, payload
    assert payload["project"]["software"] == "library"
    _, page = client.get(f"/api/lab/project?id={project_id}")
    assert page["project"]["software"] == "library"

    client.post("/api/lab/projects/update", {"id": project_id, "software": "local"})
    _, page = client.get(f"/api/lab/project?id={project_id}")
    assert page["project"]["software"] == "local"


def test_a_nonsense_software_kind_is_normalised_to_service(web: tuple[Client, WebState]) -> None:
    client, _ = web
    client.login()
    project_id = _product_project(client, "banana-co")
    client.post("/api/lab/projects/update", {"id": project_id, "software": "library"})

    status, payload = client.post(
        "/api/lab/projects/update", {"id": project_id, "software": "banana"}
    )
    assert status == 200, payload
    _, page = client.get(f"/api/lab/project?id={project_id}")
    assert page["project"]["software"] == "service"


def test_changing_the_software_kind_leaves_the_rest_of_the_project_alone(
    web: tuple[Client, WebState],
) -> None:
    """A Setup panel posts one field; the deployment recipe must survive it."""
    client, _ = web
    client.login()
    project_id = _product_project(client, "nexus")
    client.post(
        "/api/lab/projects/update",
        {"id": project_id, "name": "Nexus", "deploy": {"mode": "image", "image": "sonatype/nexus"}},
    )

    client.post("/api/lab/projects/update", {"id": project_id, "software": "local"})
    _, page = client.get(f"/api/lab/project?id={project_id}")
    assert page["project"]["software"] == "local"
    assert page["project"]["name"] == "Nexus"
    assert page["project"]["deploy"]["image"] == "sonatype/nexus"
