"""Persistent, password-protected web UI for Strix (``strix web``).

Builds on the local viewer: the same SPA bundle and the same run readers, but
served by a long-running process that

- keeps every run under ``<data>/strix_runs`` browsable (no email gate),
- launches, stops, resumes and deletes headless scans (see ``jobs``),
- steers agents and settles action approvals of web-launched scans through
  each scan's loopback control channel (see ``control``),
- edits the Strix configuration (see ``settings_store``),
- downloads reports (PDF, Markdown, JSON, SARIF) directly.

Like the viewer it uses only the standard library HTTP server: the workload is
small JSON reads and file streaming, polled by a handful of browsers.

Security model: one operator password. Every ``/api`` endpoint except the
login handshake requires a signed session cookie (HttpOnly, SameSite=Strict).
State-changing requests must be JSON and, when the browser sends an Origin,
must be same-origin. Put a TLS-terminating reverse proxy in front before
exposing it beyond a trusted network.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import errno
import gzip
import json
import logging
import mimetypes
import re
import secrets
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from strix.core.paths import run_record_path
from strix.interface.viewer.server import bundle_dir, run_list_entry
from strix.interface.viewer.transcript import (
    read_report_markdown,
    read_run_summary,
    read_vulnerabilities,
    severity_counts,
)
from strix.interface.web import (
    analytics,
    cve_lab,
    cves,
    extensions,
    feeds,
    goals,
    issues,
    lab_docs,
    lab_projects,
    lab_routes,
    models_store,
    sandbox,
    scan_memory,
    settings_store,
    stops,
    transcripts,
)
from strix.interface.web.attention import Attention
from strix.interface.web.auth import SESSION_COOKIE, SESSION_TTL_SECONDS, WebAuth
from strix.interface.web.automation import Automation
from strix.interface.web.control import ControlUnavailableError, call_control, read_control
from strix.interface.web.dist_uploads import UploadError, Uploads, max_bytes
from strix.interface.web.jobs import (
    MAX_INSTRUCTION_CHARS,
    JobManager,
    LaunchError,
    LaunchRequest,
    valid_run_name,
)
from strix.interface.web.lab import Lab
from strix.interface.web.lab_campaign import Campaigns
from strix.interface.web.lab_projects import LabError
from strix.interface.web.lab_watch import Watcher
from strix.interface.web.notify import Notifier, NotifyError
from strix.interface.web.overview import Overview
from strix.interface.web.research import Store
from strix.interface.web.research_cve import CveKnowledge
from strix.interface.web.research_harvest import Harvester
from strix.interface.web.research_pocs import CHAINS, CLASSES, Pocs
from strix.interface.web.research_scout import Scout
from strix.interface.web.research_scout import policy_for as scout_policy
from strix.interface.web.revive import Reviver
from strix.interface.web.runcache import Encoded, EncodedCache, FileCache
from strix.interface.web.spend import Ledger, Limit
from strix.interface.web.transcripts import TranscriptCache
from strix.interface.web.updater import ScansActive, UpdateError, Updater
from strix.interface.web.versions import VersionService, build_info_path
from strix.report import traffic
from strix.tools.reporting import evidence as finding_evidence


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_TERMINAL = {"completed", "stopped", "failed", "interrupted"}


def _started_after(job: dict[str, Any] | None, end_time: Any) -> bool:
    """Whether the web job began after the run last ended, i.e. it resumed the run.

    A job that started before the end is the same process winding down (it
    can spend minutes removing its sandbox), not a new session.
    """
    if not job or not isinstance(end_time, str) or not isinstance(job.get("started_at"), str):
        return False
    try:
        started = datetime.fromisoformat(str(job["started_at"]).replace("Z", "+00:00"))
        ended = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
    except ValueError:
        return False
    if started.tzinfo is None or ended.tzinfo is None:
        return False
    return started > ended


_MAX_BODY_BYTES = 1024 * 1024
#: A failed 1-day hunt is left alone this long before it is suggested again.
FAILED_HUNT_RETRY_DAYS = 7
#: Less room than this left in a task and earlier scans' memory is left out.
MIN_MEMORY_CHARS = 500


def _after(stamp: Any, cutoff: datetime) -> bool:
    try:
        when = datetime.fromisoformat(str(stamp))
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when >= cutoff
#: A vendor distribution: an application server, an installer, a VM-sized zip.
_UPLOAD_CHUNK = 1024 * 1024
#: Requests whose body is a file rather than JSON, and what each one brings.
_BINARY_UPLOADS = {
    "/api/lab/dist/upload": "dist",
    "/api/lab/doc/upload": "document",
    "/api/lab/key/upload": "key",
}
_STEER_MESSAGE_MAX = 4000

_DOWNLOADS: dict[str, tuple[str, str]] = {
    # format -> (file in run dir, content type)
    "md": ("penetration_test_report.md", "text/markdown; charset=utf-8"),
    "json": ("vulnerabilities.json", "application/json"),
    "sarif": ("findings.sarif", "application/sarif+json"),
}


def _with_traffic_refs(run_dir: Path, findings: list[Any]) -> list[Any]:
    """Name each finding's linked exchanges as refs into the run's traffic file."""
    for finding in findings:
        if isinstance(finding, dict):
            try:
                finding["traffic_refs"] = traffic.finding_refs(run_dir, finding)
            except sqlite3.Error:
                finding["traffic_refs"] = []
    return findings


def _traffic_links(findings: list[Any]) -> dict[str, list[dict[str, str]]]:
    """ref -> the findings that cite it, for the Traffic tab."""
    links: dict[str, list[dict[str, str]]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        for ref in finding.get("traffic_refs") or []:
            links.setdefault(ref, []).append(
                {
                    "id": str(finding.get("id") or ""),
                    "title": str(finding.get("title") or ""),
                    "severity": str(finding.get("severity") or ""),
                }
            )
    return links


_IMAGE_TYPES = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "webp": "image/webp",
    "gif": "image/gif",
}
_MAX_UPLOAD_BYTES = 12 * 1024 * 1024


class WebState:
    def __init__(
        self,
        *,
        data_dir: Path,
        auth: WebAuth,
        jobs: JobManager,
        secure_cookies: bool = False,
        trust_proxy: bool = False,
        lab: Lab | None = None,
    ) -> None:
        self.data_dir = data_dir
        self.runs_dir = jobs.runs_dir
        self.assets_dir = bundle_dir()
        self.auth = auth
        self.jobs = jobs
        self.secure_cookies = secure_cookies
        self.trust_proxy = trust_proxy
        # Custom skills edited in the UI are visible to this process (for the
        # catalogue) and inherited by every scan it launches.
        extensions.register_custom_skills_dir(data_dir)
        # The open-source research lab; ``cli`` starts its commit watcher.
        self.lab = lab or Lab(data_dir, jobs)
        self.uploads = Uploads(self.lab.projects, data_dir)
        # Phased 0-day hunts; ``cli`` resumes any that outlived a restart.
        self.campaigns = Campaigns(data_dir, self.lab, jobs)
        # One ceiling for the whole month, and the ledger that reads what
        # every run cost from its own record.
        self.limit = Limit(data_dir)
        self.ledger = Ledger(jobs)
        # The watcher runs both schedules: commits as they land, and the
        # projects whose clock has come round. Neither may spend past the
        # limit, when one is set.
        self.watcher = Watcher(self.lab, self.campaigns, self.limit)
        # What happened while nobody was watching, assembled from the records
        # the rest of the server already keeps.
        self.overview = Overview(self)
        # Scans and hunts that broke, or wait on the operator.
        self.attention = Attention(self)
        # ... and the same, sent to the operator's own channels.
        self.notifier = Notifier(self)
        # What the lab may start by itself, and how much at once.
        self.automation = Automation(self)
        self.watcher.capacity = self.automation.capacity_blocked
        # Findings, exploits and what the lab learned, as a git repository
        # under <data>/research: filed automatically as runs end.
        self.research = Store(data_dir)
        self.lab.research = self.research
        self.harvester = Harvester(self.research, jobs, self.lab)
        jobs.exit_hooks.append(self.harvester.on_scan_exit)
        self.transcripts = TranscriptCache()
        self.files = FileCache()
        self._encoded = EncodedCache()
        # Settings -> Version: what runs here, what is newer, and the updater.
        # ``cli`` starts the periodic check.
        self.versions = VersionService(data_dir)
        self.updater = Updater(data_dir, jobs, self.versions)
        # Goals: what a scan must reach before it is allowed to stop.
        self.goals = goals.GoalKeeper(data_dir, jobs)
        # A lab run with open goals keeps its app until they settle.
        self.lab.goals_pending = self.goals.will_continue
        self.goals.settle_hooks.append(self.lab.on_scan_exit)
        # A scan that died of a model-server outage or a rate limit is picked
        # back up by itself, a few times, with growing waits.
        self.reviver = Reviver(data_dir, jobs)
        self.reviver.goals_pending = self.goals.will_continue
        self.reviver.blocked = lambda: str(self.limit.check(self.ledger) or "")
        # The exploit feed: the only part of the UI that reaches the network.
        self.feeds = feeds.FeedService(data_dir)
        # Shells opened into running scans' sandboxes, one set per run.
        self.shells = sandbox.Shells()
        # The CVE tracker, over a local database the feed's cycle keeps fed.
        self.cves = cves.CveTracker(data_dir)
        self.feeds.tracker = self.cves
        # One-click 1-days: clone, deploy and hand a CVE's fix to the agents.
        self.hunts = cve_lab.Hunts(
            data_dir, self.lab, self.cves, knowledge=CveKnowledge(self.research)
        )
        # What to hunt next, worked out on a timer; ``cli`` starts it.
        self.scout = Scout(
            data_dir,
            self.cves,
            self.research,
            already=self._hunted,
            projects=self.lab.projects.all,
            hunted=self.lab.memory.hunted,
        )

    # -- run helpers -----------------------------------------------------------

    def remembered(self, body: dict[str, Any]) -> dict[str, Any]:
        """A launch body with what earlier scans of the same host already know.

        On unless the form says ``use_memory: false``. Only the task changes;
        a scan that has nothing to learn from launches exactly as asked.
        """
        if body.get("use_memory") is False:
            return body
        targets = [str(t) for t in body.get("targets") or [] if isinstance(t, str)]
        try:
            block, runs = scan_memory.digest(self.data_dir, self.runs_dir, targets)
        except (OSError, ValueError):
            logger.warning("scan memory failed", exc_info=True)
            return body
        instruction = str(body.get("instruction") or "").strip()
        room = MAX_INSTRUCTION_CHARS - len(instruction) - 2
        if not block or room < MIN_MEMORY_CHARS:
            return body
        block = block[:room]
        joined = f"{instruction}\n\n{block}" if instruction else block
        return {**body, "instruction": joined, "memory_from": runs}

    def approve_candidate(
        self, candidate: dict[str, Any], options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Start what a suggestion proposes: a 1-day hunt, or one 0-day run.

        One run, not a phased campaign (a map run, a run per area, a verify
        run): a suggestion is one hunt, and the operator who wants phases
        starts them from the project.
        """
        if candidate.get("kind") == "one_day":
            return {"hunt": self.hunts.start(candidate["cve"])}
        project, _created = cve_lab.ensure_project(self.lab, candidate["repo"])
        opts = dict(options or {})
        run = self.lab.launch_zero_day(
            project["id"],
            {
                "ref": str(opts.get("ref") or ""),
                "focus": str(opts.get("focus") or "")[:4000],
                "max_budget_usd": opts.get("max_budget_usd"),
            },
        )
        return {"run": run, "project": project["id"], "project_name": project["name"]}

    def _hunted(self) -> set[str]:
        """CVEs and repositories the lab has already been pointed at.

        A hunt that failed -- the clone timed out, the setup agent gave up --
        is not "done": after a week it may be suggested again, by which time
        the mirror, OSV or the setup agent may know better.
        """
        cutoff = datetime.now(UTC) - timedelta(days=FAILED_HUNT_RETRY_DAYS)
        done = {
            str(hunt.get("cve") or "")
            for hunt in self.hunts.all()
            if hunt.get("state") != "failed" or _after(hunt.get("updated_at"), cutoff)
        }
        done |= {
            str(project.get("repo_url") or "").rstrip("/") for project in self.lab.projects.all()
        }
        return {item for item in done if item}

    def run_dirs(self) -> list[Path]:
        if not self.runs_dir.is_dir():
            return []
        dirs = [d for d in self.runs_dir.iterdir() if run_record_path(d).is_file()]
        dirs.sort(key=lambda d: run_record_path(d).stat().st_mtime, reverse=True)
        return dirs

    def resolve_run(self, name: str | None) -> Path | None:
        if not name:
            dirs = self.run_dirs()
            return dirs[0] if dirs else None
        if not valid_run_name(name):
            return None
        candidate = (self.runs_dir / name).resolve()
        if candidate.parent != self.runs_dir.resolve() or not run_record_path(candidate).is_file():
            return None
        return candidate

    def run_activity(self, run_dir: Path, record: dict[str, Any]) -> dict[str, Any]:
        """Liveness as the web server sees it, independent of run.json."""
        name = run_dir.name
        job = self.jobs.job_status(name)
        controllable = read_control(run_dir) is not None
        active = controllable or (job is not None and job["active"])
        status = record.get("status")
        finished = bool(record.get("finished"))
        stale = False
        if not finished and job is not None and not active:
            # A web-launched scan whose process is gone (crash, server or
            # container restart) never writes a terminal status: stop polling.
            finished, stale = True, True
        if finished and active and _started_after(job, record.get("end_time")):
            # Resumed (or being prepared to resume): run.json still holds the
            # previous session's end until the engine starts and rewrites it,
            # and a page told "finished" stops following the scan.
            finished, status = False, "running"
        return {
            "active": active,
            "controllable": controllable and not finished,
            "finished": finished,
            "stale": stale,
            "status": status if not stale else (status if status in _TERMINAL else "interrupted"),
            "job": job,
            "resumable": finished and status != "completed" and not active,
        }

    # -- what the engine wrote, read once per change ----------------------------
    #
    # Values from ``self.files`` are shared between requests: copy before
    # changing them.

    def encoded(self, body: bytes) -> Encoded:
        """ETag and gzip form of a response body, kept for large ones sent again."""
        return self._encoded.get(body)

    def record(self, run_dir: Path) -> dict[str, Any]:
        """The run record (``read_run_summary``), without the per-request usage log."""

        def build() -> dict[str, Any]:
            record = read_run_summary(run_dir)
            usage = record.get("llm_usage")
            if isinstance(usage, dict):
                record["llm_usage"] = _usage_totals(usage)
            return record

        return dict(self.files.get(("record", str(run_dir)), [run_record_path(run_dir)], build))

    def findings(self, run_dir: Path, *, include_hidden: bool = False) -> list[Any]:
        """The scan's findings with the operator's edits and dismissals merged in."""
        paths = [run_dir / "vulnerabilities.json", issues.overlay_path(self.data_dir, run_dir.name)]
        return self.files.get(
            ("findings", str(run_dir), include_hidden),
            paths,
            lambda: _with_traffic_refs(
                run_dir,
                issues.apply_overlay(
                    read_vulnerabilities(run_dir),
                    issues.read_overlay(self.data_dir, run_dir.name),
                    include_hidden=include_hidden,
                ),
            ),
        )

    def report(self, run_dir: Path) -> str:
        return self.files.get(
            ("report", str(run_dir)),
            [run_dir / "penetration_test_report.md"],
            lambda: read_report_markdown(run_dir),
        )

    def summary_payload(self, run_dir: Path) -> dict[str, Any]:
        record = self.record(run_dir)
        activity = self.run_activity(run_dir, record)
        record["finished"] = activity["finished"]
        record["status"] = activity["status"]
        activity["stop_reason"] = self.stop_reason(run_dir, activity)
        record["web"] = activity
        return record

    def stop_reason(self, run_dir: Path, activity: dict[str, Any]) -> dict[str, str] | None:
        """Why this run is not running, read back from what the engine wrote."""
        if activity.get("active") or not activity.get("finished"):
            return None  # nothing to explain, and nothing to read
        log = self.jobs.log_path(run_dir.name)
        key = ("stop", str(run_dir), activity.get("status"), bool(activity.get("stale")))
        return self.files.get(
            key,
            [run_dir / "coverage.json", log],
            lambda: stops.explain_stop(run_dir, activity, log),
        )

    def _list_entry(self, run_dir: Path) -> dict[str, Any]:
        def build() -> dict[str, Any]:
            entry = run_list_entry(run_dir)
            # Counts the operator sees in the list must match the Issues tab:
            # both honour their edits and dismissals.
            overlay = issues.read_overlay(self.data_dir, run_dir.name)
            if overlay["edits"] or overlay["hidden"]:
                entry["severity_counts"] = severity_counts(self.findings(run_dir))
            return entry

        paths = [
            run_record_path(run_dir),
            run_dir / "vulnerabilities.json",
            issues.overlay_path(self.data_dir, run_dir.name),
        ]
        return dict(self.files.get(("entry", str(run_dir)), paths, build))

    def run_digest(self, run_dir: Path) -> dict[str, Any]:
        """One run's contribution to the dashboard, rebuilt only when it changes."""
        paths = [
            run_record_path(run_dir),
            run_dir / "vulnerabilities.json",
            issues.overlay_path(self.data_dir, run_dir.name),
        ]
        return self.files.get(
            ("digest", str(run_dir)),
            paths,
            lambda: analytics.run_digest(self.record(run_dir), self.findings(run_dir)),
        )

    def register(self) -> Pocs:
        """The exploit register, over the research repository."""
        return Pocs(self.research)

    def dashboard_payload(self, range_key: str | None) -> dict[str, Any]:
        run_dirs = self.run_dirs()
        digests = [self.run_digest(run_dir) for run_dir in run_dirs]
        payload = analytics.overview(digests, range_key=analytics.clean_range(range_key))
        # The list is already ordered findings-first, so its head is what the
        # operator most likely wants to reopen.
        payload["recent"] = self.runs_payload()["runs"][: analytics.RECENT_RUNS]
        return payload

    def runs_payload(self) -> dict[str, Any]:
        runs = []
        for run_dir in self.run_dirs():
            # A failed attempt that has been restarted from scratch stands
            # down in favour of the run replacing it; it is still reachable.
            if self.jobs.superseded(run_dir.name):
                continue
            entry = self._list_entry(run_dir)
            activity = self.run_activity(run_dir, self.record(run_dir))
            entry.update(
                title=(activity["job"] or {}).get("title"),
                lab=(activity["job"] or {}).get("lab"),
                stop_reason=self.stop_reason(run_dir, activity),
                finished=activity["finished"],
                status=activity["status"],
                active=activity["active"],
                resumable=activity["resumable"],
                goals=self.goals.status(run_dir.name),
            )
            runs.append(entry)
        runs.sort(key=_list_order, reverse=True)
        return {
            "locked": False,
            "count": len(runs),
            "runs": runs,
            "pending": self.jobs.pending_jobs(),
            "update_available": self.update_available(),
        }

    def update_available(self) -> bool:
        """For the sidebar's dot: re-judged only when a check or the build changed."""
        paths = [self.versions.dir / "status.json", build_info_path()]
        return bool(self.files.get(("update",), paths, self.versions.update_available))

    def version_payload(self, *, log: bool = False) -> dict[str, Any]:
        payload = {**self.versions.status(), "updater": self.updater.status()}
        if log:
            payload["log"] = self.updater.log()
        return payload


def _list_order(entry: dict[str, Any]) -> tuple[int, str, str]:
    """Scan-list order, newest first (sorted with ``reverse=True``).

    Ordering the list by the run file's mtime made every row jump: a running
    scan rewrites ``run.json`` continuously, so each poll reshuffled the list
    under the operator's cursor. Both keys here move only when something real
    happens - a finding is filed, or a scan starts.

    A scan that has found something outranks one that has not, so the newest
    finding sits at the top. The two timestamps are written in different
    formats, so they are never compared against each other.
    """
    found = entry.get("last_finding_at")
    started = entry.get("start_time")
    return (
        1 if isinstance(found, str) and found else 0,
        found if isinstance(found, str) else "",
        started if isinstance(started, str) else "",
    )


# Smaller bodies are not worth compressing.
_GZIP_MIN_BYTES = 2048
_COMPRESSIBLE = {".js", ".css", ".html", ".svg", ".json", ".map", ".txt"}


def _usage_totals(usage: dict[str, Any]) -> dict[str, Any]:
    """``llm_usage`` without its per-request log, which the UI never shows.

    The log grows with every model call (hundreds of KB on a long scan) and
    went out on every poll of the scan.
    """
    out = {k: v for k, v in usage.items() if k != "request_usage_entries"}
    agents = usage.get("agents")
    if isinstance(agents, list):
        out["agents"] = [
            {k: v for k, v in agent.items() if k != "request_usage_entries"}
            if isinstance(agent, dict)
            else agent
            for agent in agents
        ]
    return out


def _valid_agent_id(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _valid_steer_message(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= _STEER_MESSAGE_MAX


def _make_handler(state: WebState) -> type[BaseHTTPRequestHandler]:
    class WebHandler(BaseHTTPRequestHandler):
        server_version = "StrixWeb/1.0"

        # -- plumbing ------------------------------------------------------------

        def end_headers(self) -> None:
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                "form-action 'self'",
            )
            super().end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.debug("web %s - %s", self.client_ip(), format % args)

        def client_ip(self) -> str:
            if state.trust_proxy:
                forwarded = self.headers.get("X-Forwarded-For", "")
                if forwarded:
                    return forwarded.split(",")[0].strip()
            return str(self.client_address[0])

        def _send_json(
            self, status: HTTPStatus, payload: Any, headers: dict[str, str] | None = None
        ) -> None:
            self._send_json_body(status, json.dumps(payload).encode("utf-8"), headers)

        def _send_json_body(
            self, status: HTTPStatus, body: bytes, headers: dict[str, str] | None = None
        ) -> None:
            # A poller that already holds this exact answer gets "not modified"
            # and no body. Responses stay no-store, so the browser never keeps
            # them on disk; the UI holds the last body in memory (etagFetch.ts).
            etag = None
            if self.command == "GET" and status == HTTPStatus.OK:
                etag = state.encoded(body).etag
                if self.headers.get("If-None-Match") == etag:
                    self.send_response(HTTPStatus.NOT_MODIFIED)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-store")
                    self._timing()
                    for key, value in (headers or {}).items():
                        self.send_header(key, value)
                    self.end_headers()
                    return
            compress = len(body) >= _GZIP_MIN_BYTES and "gzip" in self.headers.get(
                "Accept-Encoding", ""
            )
            if compress:
                body = state.encoded(body).gzipped()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Vary", "Accept-Encoding")
            if etag:
                self.send_header("ETag", etag)
            self._timing()
            if compress:
                self.send_header("Content-Encoding", "gzip")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _version_action(self, path: str, body: dict[str, Any]) -> None:
            if path == "/api/version/check":
                state.versions.check()
            elif path == "/api/version/config":
                values = body.get("values")
                if not isinstance(values, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "values must be an object"})
                    return
                try:
                    state.versions.save_config(values)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
            elif path == "/api/version/update":
                try:
                    state.updater.start(stop_scans=body.get("stop_scans") is True)
                except ScansActive as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc), "scans": exc.names})
                    return
                except UpdateError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            self._send_json(HTTPStatus.OK, state.version_payload(log=True))

        def _timing(self) -> None:
            """How long the server took, for measuring a deployment from outside."""
            started = getattr(self, "_started", None)
            if started is not None:
                took = (time.perf_counter() - started) * 1000
                self.send_header("Server-Timing", f"app;dur={took:.1f}")

        def _send_bytes(self, data: bytes, content_type: str, filename: str | None = None) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if filename:
                self.send_header(
                    "Content-Disposition", f"attachment; filename*=UTF-8''{quote(filename)}"
                )
            self.end_headers()
            self.wfile.write(data)

        def _send_stream(self, chunks: Any, content_type: str, filename: str) -> None:
            """Send without buffering: a workspace can be larger than memory."""
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header(
                "Content-Disposition", f"attachment; filename*=UTF-8''{quote(filename)}"
            )
            self.end_headers()
            try:
                for chunk in chunks:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.write(b"0\r\n\r\n")
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _read_body(self, limit: int = _MAX_BODY_BYTES) -> dict[str, Any] | None:
            raw_length = self.headers.get("Content-Length") or "0"
            length = int(raw_length) if raw_length.isdigit() else limit + 1
            if length > limit:
                return None
            raw = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return None
            return body if isinstance(body, dict) else None

        def _cookies(self) -> dict[str, str]:
            jar: dict[str, str] = {}
            for chunk in (self.headers.get("Cookie") or "").split(";"):
                name, sep, value = chunk.strip().partition("=")
                if sep:
                    jar[name] = value
            return jar

        def _authenticated(self) -> bool:
            cookie = self._cookies().get(SESSION_COOKIE, "")
            return bool(cookie) and state.auth.session_valid(cookie)

        def _secure(self) -> bool:
            if state.secure_cookies:
                return True
            return state.trust_proxy and self.headers.get("X-Forwarded-Proto", "") == "https"

        def _cookie_header(self, value: str, max_age: int) -> str:
            parts = [
                f"{SESSION_COOKIE}={value}",
                "Path=/",
                "HttpOnly",
                "SameSite=Strict",
                f"Max-Age={max_age}",
            ]
            if self._secure():
                parts.append("Secure")
            return "; ".join(parts)

        def _same_origin(self, *, binary: bool = False) -> bool:
            """Reject cross-site writes. JSON-only bodies already force a CORS preflight.

            An uploaded distribution is sent as ``application/octet-stream``,
            which is no more a simple request type than JSON is: a page on
            another site still cannot send one without a preflight, and this
            server answers no preflight. The Origin check below still runs.
            """
            allowed = {"application/json", "application/octet-stream"} if binary else (
                {"application/json"}
            )
            content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if content_type not in allowed:
                return False
            origin = self.headers.get("Origin")
            if not origin:
                return True
            host = self.headers.get("X-Forwarded-Host") if state.trust_proxy else None
            host = host or self.headers.get("Host") or ""
            return urlsplit(origin).netloc.lower() == host.split(",")[0].strip().lower()

        def _query_run(self, query: dict[str, list[str]]) -> str | None:
            values = query.get("run")
            return values[0] if values else None

        # -- dispatch --------------------------------------------------------------

        def send_response(self, code: int, message: str | None = None) -> None:
            # Remembered so a failure after the reply began is not answered twice
            # (a second status line in the middle of a body corrupts both).
            self._responded = True
            super().send_response(code, message)

        def do_GET(self) -> None:
            self._started = time.perf_counter()
            self._responded = False
            parts = urlsplit(self.path)
            try:
                if parts.path.startswith("/api/"):
                    self._get_api(parts.path, parse_qs(parts.query))
                else:
                    self._static(parts.path)
            except ConnectionError:
                logger.debug("web client disconnected during %s", parts.path)
            except Exception as exc:  # noqa: BLE001 - every failure gets an answer
                self._fail(f"GET {parts.path}", exc)

        def do_POST(self) -> None:
            self._started = time.perf_counter()
            self._responded = False
            path = urlsplit(self.path).path
            try:
                self._post_api(path)
            except ConnectionError:
                logger.debug("web client disconnected during POST %s", path)
            except Exception as exc:  # noqa: BLE001 - every failure gets an answer
                self._fail(f"POST {path}", exc)

        def _fail(self, what: str, exc: Exception) -> None:
            """Answer an unexpected failure in words the UI can show, once."""
            ref = secrets.token_hex(3)
            logger.error("web %s failed [ref %s]", what, ref, exc_info=exc)
            if self._responded:
                self.close_connection = True  # the reply was cut short; drop it
                return
            status, message = server_error(exc)
            with contextlib.suppress(ConnectionError):
                self._send_json(status, {"error": f"{message} (ref {ref} in the server log)"})

        # -- GET -------------------------------------------------------------------

        def _get_api(  # noqa: PLR0912, PLR0915 - a route table
            self, path: str, query: dict[str, list[str]]
        ) -> None:
            if path == "/api/web/session":
                authed = self._authenticated()
                self._send_json(
                    HTTPStatus.OK,
                    {"authenticated": authed, "username": state.auth.username if authed else None},
                )
                return
            if not self._authenticated():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "login_required"})
                return

            if path == "/api/capabilities":
                self._send_json(HTTPStatus.OK, {"can_steer": True, "mode": "web"})
            elif path == "/api/auth/status":
                # The email gate does not apply to the self-hosted web UI.
                self._send_json(HTTPStatus.OK, {"verified": True, "email": None})
            elif path == "/api/runs":
                self._send_json(HTTPStatus.OK, state.runs_payload())
            elif path in {"/api/cve", "/api/cve/search", "/api/cve/status", "/api/cve/osv",
                          "/api/cve/exploits", "/api/cve/hunt", "/api/cve/hunts",
                          "/api/cve/vendor"}:  # fmt: skip
                self._cve_get(path, query)
            elif path in {"/api/research/targets", "/api/research/files", "/api/research/file",
                          "/api/research/log", "/api/research/pocs"}:  # fmt: skip
                self._research_get(path, query)
            elif path == "/api/feed":
                self._send_json(HTTPStatus.OK, state.feeds.payload())
            elif path == "/api/overview":
                self._send_json(HTTPStatus.OK, state.overview.build())
            elif path == "/api/automation":
                self._send_json(HTTPStatus.OK, state.automation.public())
            elif path == "/api/notify":
                self._send_json(HTTPStatus.OK, state.notifier.channels.public())
            elif path == "/api/overview/prefs":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        **state.overview.prefs.read(),
                        "limit": state.limit.get(),
                    },
                )
            elif path == "/api/dashboard":
                self._send_json(
                    HTTPStatus.OK, state.dashboard_payload((query.get("range") or [""])[0])
                )
            elif path == "/api/settings":
                self._send_json(HTTPStatus.OK, settings_store.describe())
            elif path == "/api/version":
                log = (query.get("log") or [""])[0] == "1"
                self._send_json(HTTPStatus.OK, state.version_payload(log=log))
            elif path == "/api/mcp":
                self._send_json(HTTPStatus.OK, extensions.describe_mcp())
            elif path == "/api/models":
                self._send_json(HTTPStatus.OK, models_store.describe())
            elif path == "/api/skills":
                self._send_json(HTTPStatus.OK, extensions.list_skills(state.data_dir))
            elif path == "/api/skills/content":
                try:
                    payload = extensions.read_skill(state.data_dir, (query.get("id") or [""])[0])
                except extensions.SkillError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, payload)
            elif path == "/api/scans/log":
                name = self._query_run(query) or ""
                if not valid_run_name(name):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                    return
                start = (query.get("from") or [""])[0]
                if start.isdigit():
                    # Only what was written since the reader's last offset.
                    text, end, reset = state.jobs.read_log_from(name, int(start))
                    payload = {"log": text, "offset": end, "reset": reset}
                else:
                    text, end, _ = state.jobs.read_log_from(name, -1)
                    payload = {"log": text, "offset": end, "reset": True}
                self._send_json(HTTPStatus.OK, {**payload, "job": state.jobs.job_status(name)})
            elif path in {"/api/lab/dist/status", "/api/lab/dist/inbox"}:
                self._upload_get(path, query)
            elif path == "/api/lab" or path.startswith("/api/lab/"):
                status, payload = lab_routes.handle_get(state.lab, state.campaigns, path, query)
                self._send_json(status, payload)
            elif path in {"/api/run", "/api/vulnerabilities", "/api/report", "/api/transcript",
                          "/api/transcript/event", "/api/transcript/image",
                          "/api/approvals", "/api/agents", "/api/report/download",
                          "/api/traffic", "/api/traffic/item", "/api/traffic/raw",
                          "/api/evidence", "/api/files", "/api/files/content",
                          "/api/files/download", "/api/terminal",
                          "/api/terminal/read"}:  # fmt: skip
                self._get_run_scoped(path, query)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})

        def _get_run_scoped(  # noqa: PLR0912 - a route table
            self, path: str, query: dict[str, list[str]]
        ) -> None:
            run_dir = state.resolve_run(self._query_run(query))
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return
            if path.startswith(("/api/files", "/api/terminal")):
                self._workspace_get(path, run_dir.name, query)
            elif path == "/api/run":
                self._send_json(HTTPStatus.OK, state.summary_payload(run_dir))
            elif path == "/api/vulnerabilities":
                # Operator edits live outside the scan's own file; merged in.
                hidden = (query.get("hidden") or [""])[0] == "1"
                self._send_json(HTTPStatus.OK, state.findings(run_dir, include_hidden=hidden))
            elif path == "/api/report":
                self._send_json(HTTPStatus.OK, {"markdown": state.report(run_dir)})
            elif path == "/api/transcript":
                cursor = (query.get("cursor") or [""])[0] or None
                body = state.transcripts.body(run_dir, cursor, light=True)
                self._send_json_body(HTTPStatus.OK, body)
            elif path in {"/api/transcript/event", "/api/transcript/image"}:
                self._transcript_part(run_dir, path, query)
            elif path == "/api/approvals":
                try:
                    payload = call_control(run_dir, "/approvals", timeout=6)
                except ControlUnavailableError:
                    payload = {}
                self._send_json(HTTPStatus.OK, {"pending": [], "can_decide": False, **payload})
            elif path == "/api/agents":
                # The live roster, so the UI offers every agent a message can
                # still reach -- not only the ones mid-turn.
                try:
                    agents = call_control(run_dir, "/agents", timeout=6)
                except ControlUnavailableError:
                    agents = {"agents": []}
                self._send_json(HTTPStatus.OK, {"live": bool(agents.get("agents")), **agents})
            elif path.startswith("/api/traffic"):
                self._traffic(run_dir, path, query)
            elif path == "/api/evidence":
                self._evidence_file(run_dir, (query.get("file") or [""])[0])
            else:
                self._download(run_dir, (query.get("format") or ["pdf"])[0])

        def _transcript_part(self, run_dir: Path, path: str, query: dict[str, list[str]]) -> None:
            """A tool result the transcript cut short, whole; or an image in one."""
            event = (query.get("event") or [""])[0]
            try:
                result = state.transcripts.event_result(run_dir, event)
            except KeyError:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown event"})
                return
            if path == "/api/transcript/event":
                self._send_json(HTTPStatus.OK, {"result": result})
                return
            image = transcripts.image_at(result, (query.get("path") or [""])[0])
            if image is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "no image there"})
                return
            kind, data = image
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            # A run's past output never changes, and it is private to this server.
            self.send_header("Cache-Control", "private, max-age=86400")
            self.send_header("X-Content-Type-Options", "nosniff")
            self._timing()
            self.end_headers()
            self.wfile.write(data)

        def _traffic(self, run_dir: Path, path: str, query: dict[str, list[str]]) -> None:
            def arg(name: str) -> str:
                return (query.get(name) or [""])[0].strip()

            ref = arg("ref")
            try:
                if path == "/api/traffic":
                    limit = int(arg("limit")) if arg("limit").isdigit() else 100
                    offset = int(arg("offset")) if arg("offset").isdigit() else 0
                    finding = arg("finding")
                    findings = state.findings(run_dir)
                    refs = None
                    if finding:
                        match = issues.find_issue(findings, finding)
                        refs = list((match or {}).get("traffic_refs") or [])
                    payload = traffic.list_exchanges(
                        run_dir,
                        q=arg("q")[:200],
                        method=arg("method")[:16],
                        status=arg("status"),
                        host=arg("host")[:255],
                        refs=refs,
                        limit=limit,
                        offset=offset,
                    )
                    links = _traffic_links(findings)
                    for item in payload["items"]:
                        item["findings"] = links.get(item["ref"], [])
                    self._send_json(HTTPStatus.OK, payload)
                elif path == "/api/traffic/item":
                    item = traffic.get_exchange(run_dir, ref)
                    if item is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not recorded"})
                        return
                    item["findings"] = _traffic_links(state.findings(run_dir)).get(ref, [])
                    self._send_json(HTTPStatus.OK, item)
                else:
                    part = arg("part")
                    raw = traffic.get_raw(run_dir, ref, part)
                    if raw is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not recorded"})
                        return
                    name = f"{run_dir.name}-{ref.replace(':', '-')}-{part}.http"
                    self._send_bytes(raw, "application/octet-stream", name)
            except sqlite3.Error as exc:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": f"traffic file: {exc}"})

        def _evidence_file(self, run_dir: Path, name: str) -> None:
            path = finding_evidence.evidence_path(run_dir, name)
            content_type = _IMAGE_TYPES.get(name.rsplit(".", 1)[-1].lower()) if path else None
            if path is None or content_type is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "no such file"})
                return
            data = path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "private, max-age=86400")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
            self.end_headers()
            self.wfile.write(data)

        def _report_findings(self, run_dir: Path) -> list[Any]:
            """Findings as triaged: edits in; dismissed and false positives out."""
            return [
                f
                for f in state.findings(run_dir)
                if not (isinstance(f, dict) and f.get("status") == "false_positive")
            ]

        def _download(self, run_dir: Path, fmt: str) -> None:
            name = run_dir.name
            if fmt == "pdf":
                from strix.interface.viewer.report_pdf import generate_report_pdf

                self._send_bytes(
                    generate_report_pdf(run_dir, self._report_findings(run_dir)),
                    "application/pdf",
                    f"strix-report-{name}.pdf",
                )
                return
            spec = _DOWNLOADS.get(fmt)
            if spec is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "unknown format"})
                return
            filename, content_type = spec
            path = run_dir / filename
            if not path.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not available for this run"})
                return
            self._send_bytes(path.read_bytes(), content_type, f"{name}-{filename}")

        # -- POST ------------------------------------------------------------------

        def _post_api(self, path: str) -> None:  # noqa: PLR0911, PLR0912, PLR0915
            if not self._same_origin(
                binary=path in _BINARY_UPLOADS
            ):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "cross_origin"})
                return
            # A vendor distribution is a file, often a large one. It is read
            # off the socket rather than parsed as JSON: a gigabyte of base64
            # in memory would be a poor way to receive a tarball.
            if path in _BINARY_UPLOADS:
                if not self._authenticated():
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                    return
                self._binary_upload(_BINARY_UPLOADS[path])
                return
            body = self._read_body(
                _MAX_UPLOAD_BYTES if path == "/api/issues/screenshot-upload" else _MAX_BODY_BYTES
            )
            if body is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_body"})
                return

            if path == "/api/web/login":
                self._login(body)
                return
            if path == "/api/web/logout":
                self._send_json(
                    HTTPStatus.OK, {"ok": True}, {"Set-Cookie": self._cookie_header("", 0)}
                )
                return
            if not self._authenticated():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "login_required"})
                return

            if path in {"/api/event", "/api/feedback"}:
                # Viewer telemetry and the cloud feedback relay are not used here.
                self._send_json(HTTPStatus.OK, {"ok": True})
            elif path == "/api/settings":
                values = body.get("values")
                if not isinstance(values, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "values must be an object"})
                    return
                result = settings_store.update(values)
                self._send_json(HTTPStatus.OK if result["ok"] else HTTPStatus.BAD_REQUEST, result)
            elif path.startswith("/api/version/"):
                self._version_action(path, body)
            elif path == "/api/mcp":
                result = extensions.save_mcp(body.get("servers"))
                self._send_json(HTTPStatus.OK if result["ok"] else HTTPStatus.BAD_REQUEST, result)
            elif path == "/api/models":
                result = models_store.save(body.get("models"))
                self._send_json(HTTPStatus.OK if result["ok"] else HTTPStatus.BAD_REQUEST, result)
            elif path == "/api/models/test":
                self._send_json(HTTPStatus.OK, models_store.probe(body.get("model")))
            elif path in {"/api/skills/save", "/api/skills/delete"}:
                self._skill_action(path, body)
            elif path == "/api/scope/parse":
                text = body.get("text")
                if not isinstance(text, str) or not text.strip():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST, {"error": "Paste the program scope first."}
                    )
                    return
                from strix.interface.web.scope import parse_scope

                self._send_json(HTTPStatus.OK, parse_scope(text))
            elif path == "/api/scope/instructions":
                from strix.interface.web.scope import build_instructions, normalize

                parsed = body.get("scope")
                if not isinstance(parsed, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "scope must be an object"})
                    return
                selected = {
                    str(e.get("asset")): bool(e.get("selected", True))
                    for e in parsed.get("in_scope") or []
                    if isinstance(e, dict)
                }
                normalized = normalize(parsed)
                for entry in normalized["in_scope"]:
                    wanted = selected.get(entry["asset"], entry["selected"])
                    entry["selected"] = wanted and entry["scannable"]
                self._send_json(HTTPStatus.OK, {"instructions": build_instructions(normalized)})
            elif path == "/api/scans":
                try:
                    name = state.jobs.launch(LaunchRequest.from_payload(state.remembered(body)))
                except LaunchError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "run": name})
            elif path in {"/api/scans/stop", "/api/scans/resume", "/api/scans/delete",
                          "/api/scans/retry", "/api/scans/rename"}:  # fmt: skip
                self._scan_action(path.rsplit("/", 1)[1], body)
            elif path in {"/api/goals/set", "/api/goals/continue", "/api/goals/pause",
                          "/api/goals/waive", "/api/goals/unwaive",
                          "/api/goals/write"}:  # fmt: skip
                self._goal_action(path.rsplit("/", 1)[1], body)
            elif path in {"/api/cve/hunt/stop", "/api/cve/hunt/skip-deploy"}:
                try:
                    cve = body.get("cve")
                    hunt = (
                        state.hunts.stop(cve)
                        if path.endswith("/stop")
                        else state.hunts.skip_deploy(cve)
                    )
                except cves.NotFoundError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                else:
                    self._send_json(HTTPStatus.OK, hunt)
            elif path == "/api/cve/vendor/project":
                try:
                    made = cve_lab.vendor_project(state.lab, state.cves, body.get("cve"))
                except cves.NotFoundError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                except (LabError, ValueError) as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                else:
                    self._send_json(HTTPStatus.OK, made)
            elif path == "/api/overview/prefs":
                self._overview_prefs(body)
            elif path in {"/api/notify/save", "/api/notify/delete", "/api/notify/test",
                          "/api/notify/settings"}:  # fmt: skip
                self._notify(path, body)
            elif path == "/api/automation/save":
                try:
                    self._send_json(HTTPStatus.OK, state.automation.update(body))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            elif path == "/api/overview/dismiss":
                try:
                    state.attention.dismissed.add(str(body.get("key") or ""))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                else:
                    self._send_json(HTTPStatus.OK, {"ok": True})
            elif path in {"/api/research/targets/refresh", "/api/research/targets/dismiss",
                          "/api/research/targets/hunt",
                          "/api/research/targets/schedule",
                          "/api/research/pocs/reported"}:  # fmt: skip
                self._research_post(path, body)
            elif path == "/api/cve/hunt":
                try:
                    hunt = state.hunts.start(body.get("cve"))
                except cves.NotFoundError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except (LabError, OSError) as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                else:
                    self._send_json(HTTPStatus.OK, hunt)
            elif path in {
                "/api/terminal/open",
                "/api/terminal/input",
                "/api/terminal/close",
                "/api/terminal/resize",
            }:
                self._terminal_action(path.rsplit("/", 1)[1], body)
            elif path in {"/api/agents/steer", "/api/agents/stop", "/api/approvals/decide"}:
                self._control_action(path, body)
            elif path in {"/api/lab/dist/begin", "/api/lab/dist/import"}:
                self._upload_post(path, body)
            elif path.startswith("/api/lab/"):
                status, payload = lab_routes.handle_post(
                    state.lab, state.watcher, state.campaigns, path, body
                )
                self._send_json(status, payload)
            elif path in {"/api/issues/update", "/api/issues/hide", "/api/issues/follow-up",
                          "/api/issues/comment", "/api/issues/comment-delete",
                          "/api/issues/traffic", "/api/issues/screenshot-upload",
                          "/api/issues/screenshot-remove"}:  # fmt: skip
                self._issue_action(path.rsplit("/", 1)[1], body)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})

        def _upload_get(self, path: str, query: dict[str, list[str]]) -> None:
            """Where an upload stands, or what is waiting in the inbox."""
            try:
                if path.endswith("/inbox"):
                    payload = state.uploads.inbox()
                else:
                    payload = state.uploads.status(
                        (query.get("id") or [""])[0], (query.get("upload") or [""])[0]
                    )
            except (UploadError, LabError) as exc:
                code = exc.status if isinstance(exc, UploadError) else 409
                self._send_json(HTTPStatus(code), {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, payload)

        def _upload_post(self, path: str, body: dict[str, Any]) -> None:
            """Agree an upload, or import a file from the inbox."""
            project_id = str(body.get("id") or "")
            what = {"version": str(body.get("version") or ""), "note": str(body.get("note") or "")}
            try:
                if path.endswith("/begin"):
                    payload = state.uploads.begin(
                        project_id, str(body.get("name") or ""), body.get("size"), **what
                    )
                else:
                    payload = state.uploads.import_file(
                        project_id, str(body.get("file") or ""), **what
                    )
            except (UploadError, LabError) as exc:
                code = exc.status if isinstance(exc, UploadError) else 409
                self._send_json(HTTPStatus(code), {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, payload)

        def _upload_piece(self, query: dict[str, list[str]]) -> None:
            raw_length = self.headers.get("Content-Length") or ""
            raw_index = (query.get("piece") or [""])[0]
            if not raw_length.isdigit() or not raw_index.isdigit():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "bad upload piece"})
                return
            try:
                payload = state.uploads.write_piece(
                    (query.get("id") or [""])[0],
                    (query.get("upload") or [""])[0],
                    int(raw_index),
                    int(raw_length),
                    self.rfile,
                )
            except (UploadError, LabError) as exc:
                # Refused before the body was read: drop the connection rather
                # than leave the rest of the piece to be read as a request.
                self.close_connection = True
                code = exc.status if isinstance(exc, UploadError) else 409
                self._send_json(HTTPStatus(code), {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, payload)

        def _binary_upload(self, kind: str) -> None:
            """Receive a distribution, an install document or key material, straight to disk."""
            document, key = kind == "document", kind == "key"
            query = parse_qs(urlsplit(self.path).query)
            project_id = (query.get("id") or [""])[0]
            name = (query.get("name") or [""])[0]
            if kind == "dist" and query.get("upload"):
                self._upload_piece(query)
                return
            length = int(self.headers.get("Content-Length") or 0)
            if refused := self._binary_refusal(kind, project_id, name, length, query):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": refused})
                return
            projects = state.lab.projects
            if key:
                # Key material never sits anywhere less protected than its own folder.
                folder = projects.keys_dir(project_id)
            elif document:
                folder = projects.docs.dir(project_id)
            else:
                folder = projects.dists_dir(project_id)
            incoming = folder / f".incoming-{secrets.token_hex(8)}"
            if not self._spool(incoming, length):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "the upload was cut short"})
                return
            what: dict[str, str] = {}
            if kind == "dist":
                what = projects.described(
                    (query.get("version") or [""])[0], (query.get("note") or [""])[0]
                )
            try:
                if key:
                    field, record = "key", self._take_key(project_id, name, incoming)
                elif document:
                    field, record = "doc", self._take_document(project_id, name, incoming)
                else:
                    field = "dist"
                    record = projects.adopt_dist(project_id, name, incoming, **what)
            except (LabError, lab_docs.DocError, OSError) as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, field: record})

        def _binary_refusal(
            self, kind: str, project_id: str, name: str, length: int, query: dict[str, list[str]]
        ) -> str | None:
            """Why this upload is not read, or None. Asked before a byte of it is taken."""
            if not project_id or not name:
                return "id and name are required"
            if kind == "key":
                return lab_projects.key_size_problem(length)
            limit = lab_docs.MAX_DOC_BYTES if kind == "document" else max_bytes()
            if length <= 0 or length > limit:
                readable = f"{limit // 2**20} MB" if kind == "document" else f"{limit // 2**30} GB"
                return f"The file must be between 1 byte and {readable}."
            if kind == "dist":
                try:
                    state.lab.projects.described(
                        (query.get("version") or [""])[0], (query.get("note") or [""])[0]
                    )
                except LabError as exc:
                    return str(exc)
            return None

        def _spool(self, incoming: Path, length: int) -> bool:
            """Read ``length`` bytes of the request body into ``incoming``; False if cut short."""
            remaining = length
            with incoming.open("wb") as handle:
                while remaining > 0:
                    chunk = self.rfile.read(min(_UPLOAD_CHUNK, remaining))
                    if not chunk:
                        break
                    handle.write(chunk)
                    remaining -= len(chunk)
            if not remaining:
                return True
            incoming.unlink(missing_ok=True)
            return False

        def _take_key(self, project_id: str, name: str, incoming: Path) -> dict[str, Any]:
            """Keep an uploaded key as it was sent, and leave no copy of it lying about."""
            try:
                return state.lab.projects.add_key_file(project_id, name, incoming.read_bytes())
            finally:
                incoming.unlink(missing_ok=True)

        def _take_document(self, project_id: str, name: str, incoming: Path) -> dict[str, Any]:
            try:
                text = lab_docs.read_document(incoming, name)
            finally:
                incoming.unlink(missing_ok=True)
            return state.lab.projects.add_doc(
                project_id, title=name, text=text, origin=f"uploaded: {name}"
            )

        def _skill_action(self, path: str, body: dict[str, Any]) -> None:
            try:
                if path.endswith("/save"):
                    skill_id = extensions.write_skill(
                        state.data_dir,
                        str(body.get("category") or ""),
                        str(body.get("name") or ""),
                        str(body.get("content") or ""),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "id": skill_id})
                elif extensions.delete_skill(state.data_dir, str(body.get("id") or "")):
                    self._send_json(HTTPStatus.OK, {"ok": True})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not a custom skill."})
            except extensions.SkillError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        def _login(self, body: dict[str, Any]) -> None:
            client = self.client_ip()
            if state.auth.throttled(client):
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "too_many_attempts"})
                return
            username = str(body.get("username") or "")
            password = str(body.get("password") or "")
            if not state.auth.check_credentials(username, password):
                state.auth.record_failure(client)
                logger.warning("web login failed from %s", client)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_credentials"})
                return
            state.auth.clear_failures(client)
            cookie = state.auth.mint_session()
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "username": state.auth.username},
                {"Set-Cookie": self._cookie_header(cookie, SESSION_TTL_SECONDS)},
            )

        def _scan_action(self, action: str, body: dict[str, Any]) -> None:
            name = str(body.get("run") or "")
            if not valid_run_name(name):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid run"})
                return
            result: dict[str, Any] = {"ok": True}
            try:
                if action == "stop":
                    ok = state.jobs.stop(name)
                    if not ok:
                        self._send_json(HTTPStatus.CONFLICT, {"error": "This run is not active."})
                        return
                elif action == "retry":
                    result["run"] = state.jobs.retry(name)
                elif action == "rename":
                    state.jobs.rename(name, str(body.get("title") or ""))
                elif action == "resume":
                    budget = body.get("max_budget_usd")
                    state.jobs.resume(
                        name, max_budget_usd=None if budget in (None, "") else float(str(budget))
                    )
                elif not state.jobs.delete(name):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                    return
                else:
                    state.goals.forget(name)
            except LaunchError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid parameters"})
                return
            self._send_json(HTTPStatus.OK, result)

        def _research_get(self, path: str, query: dict[str, list[str]]) -> None:
            """What the lab has learned, and what it suggests hunting next."""
            first = (query.get("path") or [""])[0]
            if path == "/api/research/targets":
                self._send_json(HTTPStatus.OK, state.scout.read())
            elif path == "/api/research/files":
                self._send_json(
                    HTTPStatus.OK, {"files": state.research.tree((query.get("under") or [""])[0])}
                )
            elif path == "/api/research/log":
                self._send_json(HTTPStatus.OK, {"commits": state.research.log()})
            elif path == "/api/research/pocs":
                register = Pocs(state.research)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "entries": register.find(
                            kind=(query.get("kind") or [""])[0],
                            bug_class=(query.get("class") or [""])[0],
                            status=(query.get("status") or [""])[0],
                            target=(query.get("target") or [""])[0],
                        ),
                        "summary": register.summary(),
                        "classes": sorted(set(CLASSES) | {c for _, _, c in CHAINS}),
                    },
                )
            else:
                try:
                    text = state.research.read(first)
                except LabError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"path": first, "text": text})

        def _overview_prefs(self, body: dict[str, Any]) -> None:
            """The cost card's unit and period, and the month's limit."""
            changes = {k: body[k] for k in ("unit", "period") if k in body}
            try:
                prefs = state.overview.prefs.update(**changes)
                limit = state.limit.get()
                if "limit" in body:
                    raw = body["limit"]
                    amount = None if raw in (None, "", 0) else float(raw)
                    limit = state.limit.set(amount, str(body.get("limit_unit") or prefs["unit"]))
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {**prefs, "limit": limit})

        def _research_post(self, path: str, body: dict[str, Any]) -> None:
            """Refresh the suggestions, drop one, or act on one."""
            if path == "/api/research/targets/refresh":
                self._send_json(HTTPStatus.OK, state.scout.refresh())
                return
            if path == "/api/research/targets/schedule":
                self._schedule(body)
                return
            if path == "/api/research/targets/dismiss":
                self._send_json(HTTPStatus.OK, state.scout.dismiss(str(body.get("id") or "")))
                return
            if path == "/api/research/pocs/reported":
                self._mark_reported(body)
                return
            candidate = self._candidate(str(body.get("id") or ""))
            if candidate is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "No such candidate."})
                return
            try:
                started = state.approve_candidate(candidate, dict(body.get("options") or {}))
                self._send_json(HTTPStatus.OK, {"ok": True, **started})
            except cves.NotFoundError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except (LabError, LaunchError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        def _notify(self, path: str, body: dict[str, Any]) -> None:
            channels = state.notifier.channels
            try:
                if path == "/api/notify/save":
                    channels.save(body)
                elif path == "/api/notify/settings":
                    channels.settings(body)
                elif path == "/api/notify/test":
                    # Sent from here, and slow when the service is: still a
                    # second or two, and the operator is waiting for it.
                    state.notifier.test(str(body.get("id") or ""))
                else:
                    channels.remove_or_raise(str(body.get("id") or ""))
            except NotifyError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            else:
                self._send_json(HTTPStatus.OK, {"ok": True, **channels.public()})

        def _mark_reported(self, body: dict[str, Any]) -> None:
            changed = Pocs(state.research).mark_reported(
                str(body.get("id") or ""),
                ref=str(body.get("ref") or ""),
                reported=body.get("reported", True) is not False,
            )
            if changed:
                self._send_json(HTTPStatus.OK, {"ok": True})
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "No such exploit."})

        def _schedule(self, body: dict[str, Any]) -> None:
            """Put a suggested cadence into effect for a project in the lab."""
            candidate = self._candidate(str(body.get("id") or ""))
            if candidate is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "No such candidate."})
                return
            project_id = str(candidate.get("project") or "")
            policy = scout_policy(candidate)
            try:
                if not project_id and candidate.get("repo"):
                    # Not in the lab yet. Scheduling it used to need two trips --
                    # add the project, come back, schedule -- for a decision
                    # already made in one click. Clone it and keep it on a
                    # weekly pass; the scout's next look can tighten that.
                    created, _ = cve_lab.ensure_project(state.lab, str(candidate["repo"]))
                    project_id = str(created["id"])
                    policy = policy or {
                        "testing": {"zero_day": {"mode": "timer", "every_days": 7}}
                    }
                if not project_id or not policy:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "This suggestion is a single pass, not a schedule."},
                    )
                    return
                project = state.lab.projects.set_config(project_id, policy)
            except LabError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "project": project})

        def _candidate(self, candidate_id: str) -> dict[str, Any] | None:
            suggestions = state.scout.read()
            for entry in [*suggestions.get("one_day", []), *suggestions.get("zero_day", [])]:
                if isinstance(entry, dict) and entry.get("id") == candidate_id:
                    return dict(entry)
            return None

        def _cve_get(self, path: str, query: dict[str, list[str]]) -> None:
            """Look a CVE up, search for one, or ask what a 1-day would be."""

            def first(key: str, default: str = "") -> str:
                return (query.get(key) or [default])[0]

            try:
                if path == "/api/cve/search":
                    wanted = cves.Query(
                        first("q"),
                        vendor=first("vendor"),
                        product=first("product"),
                        version=first("version"),
                        severity=first("severity"),
                        cwe=first("cwe"),
                        days=int(first("days", "0") or 0),
                        kev=first("kev") == "1",
                        ransomware=first("ransomware") == "1",
                        nuclei=first("nuclei") == "1",
                        exploit=first("exploit") == "1",
                        since=first("since"),
                        min_score=float(first("min_score", "0") or 0),
                        min_epss=float(first("min_epss", "0") or 0),
                    )
                    size = int(first("size", str(cves.PAGE_SIZE)) or cves.PAGE_SIZE)
                    start = int(first("start", "0") or 0)
                    found = state.cves.search(wanted, start=start, size=size)
                    self._send_json(HTTPStatus.OK, found)
                elif path == "/api/cve/status":
                    self._send_json(HTTPStatus.OK, state.cves.status())
                elif path == "/api/cve/osv":
                    self._send_json(HTTPStatus.OK, state.cves.one_day(first("cve")))
                elif path == "/api/cve/exploits":
                    self._send_json(HTTPStatus.OK, state.cves.exploits(first("cve")))
                elif path == "/api/cve/vendor":
                    self._send_json(HTTPStatus.OK, state.cves.vendor(first("cve")))
                elif path == "/api/cve/hunt":
                    self._send_json(HTTPStatus.OK, {"hunt": state.hunts.get(first("cve"))})
                elif path == "/api/cve/hunts":
                    self._send_json(HTTPStatus.OK, {"hunts": state.hunts.active()})
                else:
                    self._send_json(HTTPStatus.OK, state.cves.detail(first("cve")))
            except cves.NotFoundError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        def _workspace_get(self, path: str, run: str, query: dict[str, list[str]]) -> None:
            """Files and shells for one run, inside that run's own sandbox."""
            wanted = (query.get("path") or [sandbox.WORKSPACE])[0]
            try:
                if path == "/api/files":
                    self._send_json(HTTPStatus.OK, sandbox.list_files(run, wanted))
                elif path == "/api/files/content":
                    self._send_json(HTTPStatus.OK, sandbox.read_file(run, wanted))
                elif path == "/api/files/download":
                    self._send_stream(
                        sandbox.archive(run), "application/gzip", f"{run}-workspace.tar.gz"
                    )
                elif path == "/api/terminal":
                    self._send_json(HTTPStatus.OK, {"shells": state.shells.listing(run)})
                else:
                    since = (query.get("since") or ["0"])[0]
                    shell = state.shells.get(run, (query.get("shell") or [""])[0])
                    self._send_json(HTTPStatus.OK, shell.read(int(since) if since.isdigit() else 0))
            except sandbox.SandboxUnavailableError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        def _terminal_action(self, action: str, body: dict[str, Any]) -> None:
            """Open a shell, type into it, resize its window, or close it."""
            run = str(body.get("run") or "")
            if not valid_run_name(run) or state.resolve_run(run) is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return
            try:
                if action == "open":
                    self._send_json(HTTPStatus.OK, state.shells.open(run))
                    return
                shell_id = str(body.get("shell") or "")
                if action == "close":
                    state.shells.close(run, shell_id)
                    self._send_json(HTTPStatus.OK, {"ok": True})
                    return
                shell = state.shells.get(run, shell_id)
                if action == "resize":
                    shell.resize(int(body.get("rows") or 0), int(body.get("cols") or 0))
                    self._send_json(HTTPStatus.OK, {"ok": True})
                    return
                shell.write(str(body.get("data") or ""))
                self._send_json(HTTPStatus.OK, {"ok": True})
            except sandbox.SandboxUnavailableError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            except (OSError, ValueError) as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})

        def _goal_action(self, action: str, body: dict[str, Any]) -> None:
            """Set, pause, continue, waive or write the goals of one run."""
            run = str(body.get("run") or "")
            if not valid_run_name(run) or state.resolve_run(run) is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return
            try:
                if action == "set":
                    rounds = body.get("goal_rounds")
                    result = state.goals.set_goals(
                        run,
                        goals.clean_goals(body.get("goals")),
                        goals.clean_rounds(rounds) if rounds not in (None, "") else None,
                    )
                elif action == "continue":
                    result = state.goals.resume_pursuit(run)
                elif action == "pause":
                    result = state.goals.pause(run)
                elif action == "unwaive":
                    result = state.goals.unwaive(run, str(body.get("goal") or ""))
                elif action == "write":
                    # Answers at once; the goals show in /api/runs once written.
                    result = state.goals.write_for(run)
                else:
                    result = state.goals.waive(run, str(body.get("goal") or ""))
            except LaunchError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, result)

        def _issue_action(self, action: str, body: dict[str, Any]) -> None:
            run_dir = state.resolve_run(str(body.get("run") or "") or None)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return
            run = run_dir.name
            issue_id = str(body.get("id") or "")
            try:
                if action == "update":
                    changes = body.get("changes")
                    if not isinstance(changes, dict):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST, {"error": "changes must be an object"}
                        )
                        return
                    current = self._finding(run_dir, issue_id)
                    edit = issues.update_issue(state.data_dir, run, issue_id, changes, current)
                    self._send_json(HTTPStatus.OK, {"ok": True, "edit": edit})
                elif action == "hide":
                    issues.set_hidden(
                        state.data_dir, run, issue_id, hidden=bool(body.get("hidden", True))
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True})
                elif action == "comment":
                    text = str(body.get("text") or "")
                    entry = issues.add_comment(state.data_dir, run, issue_id, text)
                    result: dict[str, Any] = {"ok": True, "entry": entry}
                    if issues.mentions_strix(text):
                        # The comment is kept either way; say if the task was not sent.
                        try:
                            task = self._follow_up(
                                run_dir, issue_id, {"kind": "ask", "instruction": text}
                            )
                            result["task"] = task["delivery"]
                        except (issues.IssueError, LaunchError, ControlUnavailableError) as exc:
                            result["task_error"] = str(exc)
                    self._send_json(HTTPStatus.OK, result)
                elif action in {"traffic", "screenshot-upload", "screenshot-remove"}:
                    self._evidence_action(action, run_dir, issue_id, body)
                elif action == "comment-delete":
                    removed = issues.delete_comment(
                        state.data_dir, run, issue_id, str(body.get("entry") or "")
                    )
                    status = HTTPStatus.OK if removed else HTTPStatus.NOT_FOUND
                    self._send_json(status, {"ok": removed})
                else:
                    self._send_json(HTTPStatus.OK, self._follow_up(run_dir, issue_id, body))
            except issues.IssueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except LaunchError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})

        def _evidence_action(
            self, action: str, run_dir: Path, issue_id: str, body: dict[str, Any]
        ) -> None:
            """Link traffic to a finding, or add or remove one of its screenshots."""
            if self._finding(run_dir, issue_id) is None:
                raise issues.IssueError("Unknown finding.")
            run = run_dir.name
            if action == "traffic":
                ref = str(body.get("ref") or "")
                item = traffic.get_exchange(run_dir, ref)
                label = f"{item['method']} {item['url']} (#{item['id']})" if item else ref
                linked = bool(body.get("linked", True))
                issues.link_traffic(state.data_dir, run, issue_id, ref, linked=linked, label=label)
                self._send_json(HTTPStatus.OK, {"ok": True})
            elif action == "screenshot-upload":
                shot = self._save_upload(run_dir, issue_id, body)
                self._send_json(HTTPStatus.OK, {"ok": True, "screenshot": shot})
            else:
                file_name = str(body.get("file") or "")
                issues.remove_screenshot(state.data_dir, run, issue_id, file_name)
                self._send_json(HTTPStatus.OK, {"ok": True})

        def _save_upload(
            self, run_dir: Path, issue_id: str, body: dict[str, Any]
        ) -> dict[str, str]:
            """Save a pasted or dropped image under the run's evidence folder."""
            try:
                data = base64.b64decode(str(body.get("data") or ""), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise issues.IssueError("The image is not valid base64.") from exc
            ext = finding_evidence.image_kind(data)
            if ext is None:
                raise issues.IssueError("Only PNG, JPEG, WebP or GIF images.")
            if len(data) > finding_evidence.MAX_SCREENSHOT_BYTES:
                raise issues.IssueError("Images are limited to 8 MB.")
            safe_id = re.sub(r"[^A-Za-z0-9_-]", "", issue_id)[:60] or "issue"
            folder = run_dir / finding_evidence.EVIDENCE_DIR
            folder.mkdir(parents=True, exist_ok=True)
            name = f"{safe_id}-op-{secrets.token_hex(4)}.{ext}"
            (folder / name).write_bytes(data)
            return issues.add_screenshot(
                state.data_dir, run_dir.name, issue_id, name, str(body.get("caption") or "")
            )

        def _finding(self, run_dir: Path, issue_id: str) -> dict[str, Any] | None:
            overlay = issues.read_overlay(state.data_dir, run_dir.name)
            merged = issues.apply_overlay(
                read_vulnerabilities(run_dir), overlay, include_hidden=True
            )
            return issues.find_issue(merged, issue_id)

        def _follow_up(self, run_dir: Path, issue_id: str, body: dict[str, Any]) -> dict[str, Any]:
            """Hand more work on one finding to the scan that found it.

            A live scan is steered; a finished one is resumed with the task, so
            either way the work and its results stay in this run rather than
            starting a scan that would have to rediscover everything.
            """
            run = run_dir.name
            finding = self._finding(run_dir, issue_id)
            if finding is None:
                raise issues.IssueError("Unknown finding.")
            kind = str(body.get("kind") or "")
            message = issues.follow_up_message(kind, finding, str(body.get("instruction") or ""))
            root = self._root_agent(run_dir)
            if root is not None:
                call_control(run_dir, "/steer", {"agent_id": root, "message": message})
                delivery = "steered"
            else:
                state.jobs.resume(run, instruction=message)
                delivery = "resumed"
            issues.log_follow_up(state.data_dir, run, issue_id, kind, delivery)
            return {"ok": True, "delivery": delivery, "run": run}

        def _steer_by_resume(self, run_dir: Path, agent_id: str, message: str) -> None:
            """Resume a stopped scan with the operator's message as its instruction.

            The engine hands a resume instruction to the root agent's own
            session, so only the root can be addressed this way; a sub-agent of
            a scan that is not running has no loop to read its mailbox.
            """
            if self.run_is_active(run_dir):
                self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error": "steering_unavailable"})
                return
            if agent_id != self._snapshot_root(run_dir):
                self._send_json(
                    HTTPStatus.CONFLICT,
                    {"ok": False, "error": "sub_agent_needs_a_running_scan"},
                )
                return
            try:
                state.jobs.resume(run_dir.name, instruction=message)
            except LaunchError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "delivery": "resumed"})

        def run_is_active(self, run_dir: Path) -> bool:
            return bool(state.run_activity(run_dir, state.record(run_dir))["active"])

        def _snapshot_root(self, run_dir: Path) -> str | None:
            """The root agent recorded in the run's own state, with no scan running."""
            for agent in state.transcripts.agents(run_dir):
                if isinstance(agent, dict) and not agent.get("parent_id"):
                    return str(agent.get("id"))
            return None

        def _root_agent(self, run_dir: Path) -> str | None:
            """The live scan's root agent, or None when the scan is not running."""
            try:
                roster = call_control(run_dir, "/agents", timeout=6).get("agents") or []
            except ControlUnavailableError:
                return None
            for agent in roster:
                if agent.get("parent_id") is None and agent.get("reachable"):
                    return str(agent.get("agent_id"))
            return None

        def _control_action(self, path: str, body: dict[str, Any]) -> None:
            run_dir = state.resolve_run(str(body.get("run") or "") or None)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return
            agent_id = body.get("agent_id")
            payload: dict[str, Any]
            if path == "/api/agents/steer":
                message = body.get("message")
                if not _valid_agent_id(agent_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_agent_id"})
                    return
                if not _valid_steer_message(message):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_message"})
                    return
                remote, payload = "/steer", {"agent_id": agent_id, "message": message}
            elif path == "/api/agents/stop":
                if not _valid_agent_id(agent_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_agent_id"})
                    return
                remote, payload = "/agents/stop", {"agent_id": agent_id}
            else:
                approval_id, approved = body.get("approval_id"), body.get("approved")
                if not isinstance(approval_id, str) or not isinstance(approved, bool):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_decision"})
                    return
                remote, payload = (
                    "/approvals/decide",
                    {"approval_id": approval_id, "approved": approved},
                )
            self._dispatch_control(run_dir, path, remote, payload)

        def _dispatch_control(
            self, run_dir: Path, path: str, remote: str, payload: dict[str, Any]
        ) -> None:
            try:
                result = call_control(run_dir, remote, payload)
            except ControlUnavailableError:
                # A message to a scan that is not running picks it back up with
                # that message, the same way a follow-up on a finding does.
                if path == "/api/agents/steer":
                    self._steer_by_resume(
                        run_dir, str(payload["agent_id"]), str(payload["message"])
                    )
                    return
                self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error": "steering_unavailable"})
                return
            if result.get("ok") is True:
                self._send_json(HTTPStatus.OK, {"ok": True, "delivery": "steered"})
            elif path == "/api/approvals/decide":
                self._send_json(
                    HTTPStatus.CONFLICT,
                    {"ok": False, "error": "approval_already_settled_or_unknown"},
                )
            else:
                self._send_json(
                    HTTPStatus.OK, {"ok": False, "error": result.get("error") or "not_delivered"}
                )

        # -- static ----------------------------------------------------------------

        def _static(self, path: str) -> None:
            target = self._resolve_asset(path) or state.assets_dir / "index.html"
            if not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            content_type, _ = mimetypes.guess_type(str(target))
            gzipped = "gzip" in self.headers.get("Accept-Encoding", "") and (
                target.suffix in _COMPRESSIBLE
            )
            # The bundle is read (and compressed) once per build, not per request.
            content = state.files.get(
                ("static", str(target), gzipped),
                [target],
                lambda: gzip.compress(target.read_bytes(), 9) if gzipped else target.read_bytes(),
            )
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type or "application/octet-stream")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Vary", "Accept-Encoding")
            if gzipped:
                self.send_header("Content-Encoding", "gzip")
            if target.name == "index.html":
                self.send_header("Cache-Control", "no-store")
            else:
                self.send_header("Cache-Control", "public, max-age=31536000, immutable")
            self.end_headers()
            self.wfile.write(content)

        def _resolve_asset(self, path: str) -> Path | None:
            rel = unquote(path).lstrip("/")
            if not rel or rel.endswith("/"):
                return None
            root = state.assets_dir.resolve()
            candidate = (root / rel).resolve()
            if root != candidate and root not in candidate.parents:
                return None
            return candidate if candidate.is_file() else None

    return WebHandler



def server_error(exc: BaseException) -> tuple[HTTPStatus, str]:
    """An unexpected failure as a status and a sentence for the operator."""
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return (
            HTTPStatus.INSUFFICIENT_STORAGE,
            "The server's disk is full. Free some space (old runs, lab images, "
            "docker system prune) and try again.",
        )
    if isinstance(exc, PermissionError):
        where = f" ({exc.filename})" if exc.filename else ""
        return (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            f"The server is not allowed to read or write a file it needs{where}.",
        )
    if isinstance(exc, json.JSONDecodeError):
        return (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            f"A data file on the server is damaged and could not be read ({exc.msg}).",
        )
    if isinstance(exc, TimeoutError):
        return HTTPStatus.GATEWAY_TIMEOUT, "Something the server waited on did not answer in time."
    detail = str(exc).strip().splitlines()[0][:200] if str(exc).strip() else ""
    name = exc.__class__.__name__
    return (
        HTTPStatus.INTERNAL_SERVER_ERROR,
        f"Something went wrong on the server: {name}{': ' + detail if detail else ''}.",
    )


def create_server(state: WebState, host: str, port: int) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), _make_handler(state))
    httpd.daemon_threads = True
    return httpd


def serve_in_thread(
    state: WebState, host: str = "127.0.0.1", port: int = 0
) -> tuple[ThreadingHTTPServer, str]:
    """Start the server on a background thread (used by tests)."""
    httpd = create_server(state, host, port)
    threading.Thread(target=httpd.serve_forever, name="strix-web", daemon=True).start()
    return httpd, f"http://{host}:{httpd.server_address[1]}"


__all__ = ["WebState", "create_server", "serve_in_thread"]
