"""Launch, track, stop and resume headless scans for the web UI.

Every scan runs as its own ``strix -n`` child process with the data directory
as its working directory, so its output lands in ``<data>/strix_runs/<name>``
exactly as a CLI run would. The web server only adds bookkeeping:

- ``<data>/.web/jobs/<name>.json``  launch parameters, pid, exit status
- ``<data>/.web/logs/<name>.log``   the child's stdout/stderr

A run counts as *active* while its process is alive. Children are started in
their own session, so a stop signals the whole process group.
"""

from __future__ import annotations

import contextlib
import errno
import json
import logging
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.core.paths import RUNS_DIR_NAME, run_record_path
from strix.interface.web import sandbox
from strix.interface.web.control import CONTROL_ENV
from strix.runtime import workspace_volume


if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger(__name__)

SCAN_MODES = ("quick", "standard", "deep")
SCOPE_MODES = ("auto", "diff", "full")
MAX_TARGETS = 100
MAX_INSTRUCTION_CHARS = 20_000
_RUN_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# How long deleting waits for a just-exited scan's exit to be recorded.
_REAP_WAIT_SECONDS = 15
_STOP_GRACE_SECONDS = 45.0
_LOG_TAIL_MAX_BYTES = 512 * 1024


class LaunchError(ValueError):
    """Invalid launch parameters; the message is safe to show to the user."""


def valid_run_name(name: str) -> bool:
    return bool(_RUN_NAME_RE.fullmatch(name))


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _slug(text: str) -> str:
    text = re.sub(r"^[a-z]+://", "", text.strip().lower())
    text = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return (text or "scan")[:40].strip("-") or "scan"


@dataclass
class LaunchRequest:
    targets: list[str]
    scan_mode: str = "deep"
    instruction: str = ""
    max_budget_usd: float | None = None
    max_turns: int | None = None
    scope_mode: str = "auto"
    diff_base: str | None = None
    skills: list[str] = field(default_factory=list)
    run_name: str | None = None
    # What the scan must achieve before it may stop. They ride along with the
    # instruction; the web server's goal keeper checks them each time the scan
    # ends and resumes it while any stands open (see ``goals``).
    goals: list[str] = field(default_factory=list)
    goal_rounds: int = 0
    # No goals typed: the goal keeper writes some after launch (never before,
    # so the scan starts at once). Always False when goals were typed.
    auto_goals: bool = False
    # Display name in the UI (e.g. the bug bounty program), not passed to strix.
    title: str | None = None
    # Restrict the run to these MCP connections (``--mcp-server``); empty = all.
    mcp_servers: list[str] = field(default_factory=list)
    # Set by the research lab, never read from a request body: the Docker
    # network the sandbox joins to reach the deployed app, and what the run is.
    sandbox_network: str | None = None
    lab: dict[str, Any] | None = None

    @classmethod
    def from_payload(cls, body: dict[str, Any]) -> LaunchRequest:  # noqa: PLR0912, PLR0915
        raw_targets = body.get("targets") or []
        if isinstance(raw_targets, str):
            raw_targets = raw_targets.splitlines()
        if not isinstance(raw_targets, list):
            raise LaunchError("targets must be a list")
        targets = [str(t).strip() for t in raw_targets if str(t).strip()]
        instruction = str(body.get("instruction") or "").strip()
        if not targets:
            # Headless scans (``strix -n``) always need a target.
            raise LaunchError("Add at least one target.")
        if len(targets) > MAX_TARGETS:
            raise LaunchError(f"At most {MAX_TARGETS} targets per scan.")
        if any(len(t) > 2048 or "\x00" in t for t in targets):
            raise LaunchError("A target is too long or contains invalid characters.")
        if len(instruction) > MAX_INSTRUCTION_CHARS:
            raise LaunchError(f"Instructions are limited to {MAX_INSTRUCTION_CHARS} characters.")

        scan_mode = str(body.get("scan_mode") or "deep")
        if scan_mode not in SCAN_MODES:
            raise LaunchError(f"scan_mode must be one of {', '.join(SCAN_MODES)}")
        scope_mode = str(body.get("scope_mode") or "auto")
        if scope_mode not in SCOPE_MODES:
            raise LaunchError(f"scope_mode must be one of {', '.join(SCOPE_MODES)}")

        budget = body.get("max_budget_usd")
        max_budget: float | None = None
        if budget not in (None, ""):
            try:
                max_budget = float(budget)  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                raise LaunchError("max_budget_usd must be a number") from exc
            if not (0 < max_budget < 1_000_000):
                raise LaunchError("max_budget_usd must be positive")

        turns = body.get("max_turns")
        max_turns: int | None = None
        if turns not in (None, ""):
            try:
                max_turns = int(turns)  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                raise LaunchError("max_turns must be an integer") from exc
            if max_turns <= 0:
                raise LaunchError("max_turns must be positive")

        raw_skills = body.get("skills") or []
        if isinstance(raw_skills, str):
            raw_skills = raw_skills.split(",")
        skills = [str(s).strip() for s in raw_skills if str(s).strip()]
        if any(not re.fullmatch(r"[A-Za-z0-9_./-]{1,128}", s) for s in skills):
            raise LaunchError("Invalid skill name.")

        diff_base = str(body.get("diff_base") or "").strip() or None
        if diff_base and (diff_base.startswith("-") or len(diff_base) > 256):
            raise LaunchError("Invalid diff base.")

        run_name = str(body.get("run_name") or "").strip() or None
        if run_name and not valid_run_name(run_name):
            raise LaunchError("Run name may contain letters, digits, '.', '_' and '-' only.")

        # Imported here, not at module scope: ``goals`` needs this module.
        from strix.interface.web import goals as goal_rules  # noqa: PLC0415

        try:
            goals = goal_rules.clean_goals(body.get("goals"))
            goal_rounds = goal_rules.clean_rounds(body.get("goal_rounds")) if goals else 0
        except ValueError as exc:
            raise LaunchError(str(exc)) from exc
        auto_goals = bool(body.get("auto_goals")) and not goals

        title = str(body.get("title") or "").strip()[:200] or None
        raw_mcp = body.get("mcp_servers") or []
        if not isinstance(raw_mcp, list):
            raise LaunchError("mcp_servers must be a list")
        mcp_servers = [str(m).strip() for m in raw_mcp if str(m).strip()]
        if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", m) for m in mcp_servers):
            raise LaunchError("Invalid MCP server name.")

        return cls(
            title=title,
            mcp_servers=mcp_servers,
            targets=targets,
            scan_mode=scan_mode,
            instruction=instruction,
            max_budget_usd=max_budget,
            max_turns=max_turns,
            scope_mode=scope_mode,
            diff_base=diff_base,
            skills=skills,
            run_name=run_name,
            goals=goals,
            goal_rounds=goal_rounds,
            auto_goals=auto_goals,
        )

    def task(self) -> str:
        """The instruction the scan starts with, goals included."""
        if not self.goals:
            return self.instruction
        from strix.interface.web.goals import launch_block  # noqa: PLC0415 - import cycle

        block = launch_block(self.goals)
        if not self.instruction:
            return block[:MAX_INSTRUCTION_CHARS]
        # The goals go last and must survive: a long lab task gives way to them.
        room = max(0, MAX_INSTRUCTION_CHARS - len(block) - 2)
        return f"{self.instruction[:room]}\n\n{block}"

    def argv(self) -> list[str]:
        # ``--flag=value`` keeps a value that starts with '-' from being parsed
        # as an option. No shell is involved anywhere.
        args = ["-n", f"--scan-mode={self.scan_mode}", f"--scope-mode={self.scope_mode}"]
        args.extend(f"--target={t}" for t in self.targets)
        task = self.task()
        if task:
            args.append(f"--instruction={task}")
        if self.max_budget_usd is not None:
            args.append(f"--max-budget={self.max_budget_usd!r}")
        if self.max_turns is not None:
            args.append(f"--max-turns={self.max_turns}")
        if self.diff_base:
            args.append(f"--diff-base={self.diff_base}")
        if self.skills:
            args.append(f"--skills={','.join(self.skills)}")
        args.extend(f"--mcp-server={m}" for m in self.mcp_servers)
        return args

    def public(self) -> dict[str, Any]:
        return {
            "targets": self.targets,
            "scan_mode": self.scan_mode,
            "instruction": self.instruction,
            "max_budget_usd": self.max_budget_usd,
            "max_turns": self.max_turns,
            "scope_mode": self.scope_mode,
            "diff_base": self.diff_base,
            "skills": self.skills,
            "goals": self.goals,
            "goal_rounds": self.goal_rounds,
            "auto_goals": self.auto_goals,
            "title": self.title,
            "mcp_servers": self.mcp_servers,
            "sandbox_network": self.sandbox_network,
            "lab": self.lab,
        }

    def env(self) -> dict[str, str]:
        """Environment the scan process needs on top of the server's."""
        if self.sandbox_network:
            return {"STRIX_DOCKER_SANDBOX_NETWORK": self.sandbox_network}
        return {}


class JobManager:
    def __init__(self, data_dir: Path, *, strix_command: list[str] | None = None) -> None:
        self.data_dir = data_dir
        self.runs_dir = data_dir / RUNS_DIR_NAME
        self.jobs_dir = data_dir / ".web" / "jobs"
        self.logs_dir = data_dir / ".web" / "logs"
        for directory in (self.runs_dir, self.jobs_dir, self.logs_dir):
            directory.mkdir(parents=True, exist_ok=True)
        self.strix_command = strix_command or _default_strix_command()
        self._procs: dict[str, subprocess.Popen[bytes]] = {}
        # Set once a scan's exit is written down and its exit hooks have run.
        # Until then the scan still counts as running, and deleting it waits:
        # see _reap.
        self._reaped: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        # Set by the research lab. ``preparer(name, lab, start)`` brings the
        # run's deployments up and then calls ``start`` (or fails the job);
        # ``exit_hooks`` see every scan process that ends.
        self.preparer: Callable[[str, dict[str, Any], Callable[[], None]], None] | None = None
        self.exit_hooks: list[Callable[[str], None]] = []
        # ``launch_hooks`` see every scan recorded for launch, before it starts,
        # however it was launched (the page, the lab, a schedule, a retry).
        self.launch_hooks: list[Callable[[str], None]] = []
        self._mark_orphans()

    # -- bookkeeping ---------------------------------------------------------

    def _job_path(self, name: str) -> Path:
        return self.jobs_dir / f"{name}.json"

    def log_path(self, name: str) -> Path:
        return self.logs_dir / f"{name}.log"

    def read_job(self, name: str) -> dict[str, Any] | None:
        if not valid_run_name(name):
            return None
        try:
            data = json.loads(self._job_path(name).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def _write_job(self, name: str, data: dict[str, Any]) -> None:
        path = self._job_path(name)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(path)

    def _update_job(self, name: str, *, create: bool = True, **changes: Any) -> None:
        """Change a run's record; with ``create=False``, only one that still exists."""
        with self._lock:
            data = self.read_job(name)
            if data is None and not create:
                return
            data = data or {"run_name": name}
            data.update(changes)
            self._write_job(name, data)

    def _mark_orphans(self) -> None:
        """Jobs left 'running' by a previous server process lost their child."""
        for path in self.jobs_dir.glob("*.json"):
            name = path.stem
            job = self.read_job(name)
            if job and job.get("state") == "preparing":
                # The thread that was bringing its lab deployment up is gone.
                job.update(state="failed", error="Interrupted by a server restart.",
                           ended_at=_now_iso())  # fmt: skip
                self._write_job(name, job)
                continue
            if not job or job.get("state") not in {"starting", "running", "stopping"}:
                continue
            pid = job.get("pid")
            if isinstance(pid, int) and _pid_alive(pid):
                continue
            job.update(state="lost", ended_at=job.get("ended_at") or _now_iso())
            self._write_job(name, job)

    # -- queries -------------------------------------------------------------

    def is_active(self, name: str) -> bool:
        job = self.read_job(name)
        if job and job.get("state") == "preparing":
            return True
        with self._lock:
            proc = self._procs.get(name)
        if proc is not None:
            # Held until its exit is recorded, not just until the process is
            # gone: in between, its record still says running and a delete
            # would race the exit being written into it.
            return True
        pid = job.get("pid") if job else None
        return bool(
            job and job.get("state") in {"starting", "running", "stopping"}
            and isinstance(pid, int) and _pid_alive(pid)
        )  # fmt: skip

    def job_status(self, name: str) -> dict[str, Any] | None:
        job = self.read_job(name)
        if job is None:
            return None
        return {
            "state": job.get("state"),
            "active": self.is_active(name),
            "exit_code": job.get("exit_code"),
            "started_at": job.get("started_at"),
            "ended_at": job.get("ended_at"),
            "request": job.get("request"),
            "title": self.title_of(name, job),
            "follow_up": job.get("follow_up"),
            "retry_of": job.get("retry_of"),
            "superseded_by": job.get("superseded_by"),
            "error": job.get("error"),
            "lab": (job.get("request") or {}).get("lab"),
            "has_log": self.log_path(name).is_file(),
        }

    @staticmethod
    def title_of(name: str, job: dict[str, Any] | None) -> str | None:
        """Display title: a rename wins over the title given at launch."""
        del name
        if not job:
            return None
        title = job.get("title") or (job.get("request") or {}).get("title")
        return str(title) if title else None

    def active_jobs(self) -> list[str]:
        """Names of the web-launched scans still running (or being prepared)."""
        return [p.stem for p in self.jobs_dir.glob("*.json") if self.is_active(p.stem)]

    def pending_jobs(self) -> list[dict[str, Any]]:
        """Web-launched jobs whose run directory does not exist yet (or never will)."""
        out = []
        for path in sorted(
            self.jobs_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True
        ):
            name = path.stem
            if run_record_path(self.runs_dir / name).is_file():
                continue
            job = self.read_job(name)
            if not job:
                continue
            if self.superseded(name, job):
                continue
            request = job.get("request") or {}
            targets = request.get("targets") or []
            out.append(
                {
                    "title": self.title_of(name, job),
                    "name": name,
                    "target": targets[0] if targets else None,
                    "scan_mode": request.get("scan_mode"),
                    "state": job.get("state"),
                    "active": self.is_active(name),
                    "exit_code": job.get("exit_code"),
                    "started_at": job.get("started_at"),
                    "error": job.get("error"),
                    "lab": request.get("lab"),
                }
            )
        return out

    def read_log(self, name: str, *, max_bytes: int = _LOG_TAIL_MAX_BYTES) -> str:
        if not valid_run_name(name):
            return ""
        path = self.log_path(name)
        try:
            size = path.stat().st_size
            with path.open("rb") as handle:
                if size > max_bytes:
                    handle.seek(size - max_bytes)
                data = handle.read()
        except OSError:
            return ""
        text = data.decode("utf-8", errors="replace")
        # Strip ANSI escape sequences Rich may still emit.
        return re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", text)

    def read_log_from(self, name: str, offset: int) -> tuple[str, int, bool]:
        """What the log gained since byte ``offset``: (text, new end, reset).

        ``reset`` is set when the file is shorter than ``offset`` (replaced, e.g.
        by a retry): the text is then a fresh tail and the reader starts over.
        """
        if not valid_run_name(name):
            return "", 0, True
        path = self.log_path(name)
        try:
            size = path.stat().st_size
        except OSError:
            return "", 0, offset > 0
        reset = offset < 0 or offset > size
        start = max(0, size - _LOG_TAIL_MAX_BYTES) if reset else offset
        if size - start > _LOG_TAIL_MAX_BYTES:
            # Too far behind to catch up: a fresh tail is all that is useful.
            start, reset = size - _LOG_TAIL_MAX_BYTES, True
        try:
            with path.open("rb") as handle:
                handle.seek(start)
                data = handle.read(size - start)
        except OSError:
            return "", offset, False
        # Never split a UTF-8 character: an incomplete one waits for the next read.
        cut = _complete_utf8(data)
        text = data[:cut].decode("utf-8", errors="replace")
        return re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", text), start + cut, reset

    # -- actions -------------------------------------------------------------

    def _unique_name(self, request: LaunchRequest) -> str:
        if request.run_name:
            if (self.runs_dir / request.run_name).exists() or self._job_path(
                request.run_name
            ).exists():
                raise LaunchError(f"A run named '{request.run_name}' already exists.")
            return request.run_name
        label = _slug(request.targets[0]) if request.targets else "instruction"
        for _ in range(20):
            name = f"{label}_{secrets.token_hex(2)}"
            if not (self.runs_dir / name).exists() and not self._job_path(name).exists():
                return name
        raise LaunchError("Could not allocate a run name.")

    def launch(self, request: LaunchRequest, **links: Any) -> str:
        """Start a scan. ``links`` (``retry_of``, ``follow_up``) are recorded as-is."""
        name = self.reserve(request, **links)
        for hook in list(self.launch_hooks):
            try:
                hook(name)
            except Exception:
                logger.exception("launch hook failed for %s", name)
        if request.lab and self.preparer is not None:
            self.preparer(name, request.lab, lambda: self.start(name, request))
        else:
            self.start(name, request)
        return name

    def reserve(self, request: LaunchRequest, **links: Any) -> str:
        """Record a scan that starts later (a lab app is still coming up)."""
        name = self._unique_name(request)
        self._update_job(
            name,
            run_name=name,
            kind="scan",
            state="preparing",
            request=request.public(),
            started_at=_now_iso(),
            ended_at=None,
            exit_code=None,
            error=None,
            **links,
        )
        return name

    def start(self, name: str, request: LaunchRequest) -> None:
        self._update_job(name, state="starting")
        self._spawn(name, request.argv(), run_name_env=name, extra_env=request.env())

    def note(self, name: str, message: str) -> None:
        """A line in the scan's log, for what happens before strix runs."""
        with self.log_path(name).open("a", encoding="utf-8") as log:
            log.write(f"[{_now_iso()}] {message}\n")

    def fail(self, name: str, message: str) -> None:
        """A reserved scan that could not start; the reason shows in its log."""
        self.note(name, f"Not started: {message}")
        self._update_job(name, state="failed", error=message, ended_at=_now_iso())

    def mark_preparing(self, name: str) -> None:
        self._update_job(name, state="preparing", error=None, ended_at=None)

    def superseded(self, name: str, job: dict[str, Any] | None = None) -> str | None:
        """The run that replaced this one, if it still exists.

        A successor that has since been deleted does not count: the attempt it
        replaced is then the only record there is, and hiding it would lose
        the scan altogether.
        """
        job = job if job is not None else self.read_job(name)
        successor = (job or {}).get("superseded_by")
        if not isinstance(successor, str) or not successor:
            return None
        if not valid_run_name(successor):
            return None
        exists = self._job_path(successor).is_file() or (self.runs_dir / successor).is_dir()
        return successor if exists else None

    def original_request(self, name: str) -> dict[str, Any] | None:
        """The launch parameters of a web-started run, or None for CLI runs."""
        request = (self.read_job(name) or {}).get("request")
        return request if isinstance(request, dict) else None

    def retry(self, name: str) -> str:
        """Run the same scan again from scratch as a new run.

        Unlike ``resume`` (which continues an interrupted run in place) this
        works for scans that never got going, such as a failed start.

        The attempt that failed is kept -- its log is usually the only record
        of *why* it failed -- but it stands down from the scan list in favour
        of the run replacing it. Two entries for one scan, one of them dead,
        is a list that grows a line every time something goes wrong.
        """
        if not valid_run_name(name):
            raise LaunchError("Unknown run.")
        if self.is_active(name):
            raise LaunchError("This run is still active.")
        previous = self.original_request(name)
        if previous is None:
            raise LaunchError("Only scans started from the web UI can be retried.")
        request = self.request_from_record(previous)
        started = self.launch(request, retry_of=name)
        self._update_job(name, superseded_by=started)
        return started

    @staticmethod
    def request_from_record(previous: dict[str, Any]) -> LaunchRequest:
        """Rebuild a stored request, keeping the fields only the server sets."""
        request = LaunchRequest.from_payload({**previous, "run_name": None})
        request.sandbox_network = previous.get("sandbox_network") or None
        request.lab = previous.get("lab") or None
        return request

    def rename(self, name: str, title: str) -> None:
        """Set a run's display title. Also works for runs started from the CLI."""
        if not valid_run_name(name) or not (
            (self.runs_dir / name).is_dir() or self._job_path(name).is_file()
        ):
            raise LaunchError("Unknown run.")
        cleaned = " ".join(title.split())[:200]
        self._update_job(name, run_name=name, title=cleaned or None)

    def resume(
        self, name: str, *, max_budget_usd: float | None = None, instruction: str | None = None
    ) -> None:
        """Pick a run back up. ``instruction`` is delivered to its root agent.

        The engine injects it into the root's own session, so the scan keeps
        everything it already knows and its findings stay in the same run.
        """
        if not valid_run_name(name) or not run_record_path(self.runs_dir / name).is_file():
            raise LaunchError("Unknown run.")
        if self.is_active(name):
            raise LaunchError("This run is already active.")
        argv = ["-n", f"--resume={name}"]
        if instruction:
            argv.append(f"--instruction={instruction}")
        previous = (self.read_job(name) or {}).get("request") or {}
        if max_budget_usd is None:
            max_budget_usd = previous.get("max_budget_usd")
        if max_budget_usd is not None:
            argv.append(f"--max-budget={float(max_budget_usd)!r}")
        self._update_job(
            name, run_name=name, state="starting", started_at=_now_iso(), ended_at=None,
            exit_code=None, resumed=True, error=None,
        )  # fmt: skip
        network = previous.get("sandbox_network")
        extra = {"STRIX_DOCKER_SANDBOX_NETWORK": network} if network else None

        def go() -> None:
            self._update_job(name, state="starting")
            self._spawn(name, argv, run_name_env=None, extra_env=extra)

        lab = previous.get("lab")
        if lab and self.preparer is not None:
            # Its lab app may have been torn down when it last finished.
            self._update_job(name, state="preparing")
            self.preparer(name, lab, go)
        else:
            go()

    def _spawn(
        self,
        name: str,
        argv: list[str],
        *,
        run_name_env: str | None,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        env = dict(os.environ)
        env.update(
            {
                CONTROL_ENV: "1",
                "NO_COLOR": "1",
                "TERM": "dumb",
                "COLUMNS": "120",
                "PYTHONUNBUFFERED": "1",
                "STRIX_NO_UPDATE_CHECK": "1",
            }
        )
        env.pop("STRIX_RUN_NAME", None)
        env.pop("STRIX_DOCKER_SANDBOX_NETWORK", None)
        # The models the operator set up on the Models page, job by job.
        from strix.interface.web import models_store  # noqa: PLC0415 - import cycle

        for key, value in models_store.scan_env().items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        env.update(extra_env or {})
        if run_name_env:
            env["STRIX_RUN_NAME"] = run_name_env
        # The run's identity, as opposed to the name the engine starts under: a
        # resume takes that from --resume and must not set STRIX_RUN_NAME at
        # all. The id is always known and always needed -- it names the kept
        # workspace volume and labels the sandbox container, which is the only
        # way the Files and Terminal tabs ever locate it (see ``sandbox``).
        # Tying it to run_name_env meant every resumed scan came up with an
        # empty workspace and an unreachable sandbox.
        env["STRIX_RUN_ID"] = name
        # Where the CVE tracker's local database lives, so the agents'
        # ``cve_search`` can answer from it instead of hitting NVD per scan.
        env["STRIX_WEB_DATA"] = str(self.data_dir)
        # A stopped run picks up again in a new sandbox: keep its files. The
        # server's own environment can turn this off with "0".
        env.setdefault(workspace_volume.KEEP_ENV, "1")
        # Never leak the web password into scan processes (and their sandbox).
        for key in ("STRIX_WEB_PASSWORD", "STRIX_WEB_PASSWORD_HASH"):
            env.pop(key, None)

        log_path = self.log_path(name)
        try:
            with log_path.open("ab") as log:
                log.write(f"\n=== {_now_iso()} strix {' '.join(argv[:3])} ...\n".encode())
                log.flush()
                proc = subprocess.Popen(  # noqa: S603 - fixed interpreter + validated args, no shell
                    [*self.strix_command, *argv],
                    cwd=self.data_dir,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
        except OSError as exc:
            # The engine is missing, or the log cannot be written (a full
            # disk): the scan never ran. Say so instead of leaving it starting.
            message = _start_failure(exc)
            with contextlib.suppress(OSError):
                self._update_job(name, state="failed", error=message, ended_at=_now_iso())
            self._run_exit_hooks(name)
            raise LaunchError(message) from exc
        with self._lock:
            self._procs[name] = proc
            self._reaped[name] = threading.Event()
        self._update_job(name, pid=proc.pid, state="running")
        threading.Thread(target=self._reap, args=(name, proc), daemon=True).start()
        logger.info("launched scan %s (pid %d)", name, proc.pid)

    def _reap(self, name: str, proc: subprocess.Popen[bytes]) -> None:
        with self._lock:
            reaped = self._reaped.get(name)
        code = proc.wait()
        try:
            job = self.read_job(name) or {}
            state = (
                "stopped"
                if job.get("state") == "stopping"
                else ("exited" if code in (0, 2) else "failed")
            )
            # A run deleted meanwhile stays deleted: no record is made for it.
            self._update_job(name, create=False, state=state, exit_code=code, ended_at=_now_iso())
        except Exception:
            # The record could not be written (a full disk, say). The hooks
            # still run: the lab app comes down and the goals see the exit.
            logger.exception("could not record the exit of %s", name)
        finally:
            with self._lock:
                if self._procs.get(name) is proc:
                    self._procs.pop(name, None)
        logger.info("scan %s exited with %s", name, code)
        try:
            self._run_exit_hooks(name)
        finally:
            # Only this scan's own signal: a hook (the goal keeper) may have
            # resumed the run already, and the resumed scan has its own.
            with self._lock:
                if reaped is not None and self._reaped.get(name) is reaped:
                    self._reaped.pop(name, None)
            if reaped is not None:
                reaped.set()

    def _run_exit_hooks(self, name: str) -> None:
        for hook in list(self.exit_hooks):
            try:
                hook(name)
            except Exception:
                logger.exception("exit hook failed for %s", name)

    def still_preparing(self, name: str) -> bool:
        return (self.read_job(name) or {}).get("state") == "preparing"

    def stop(self, name: str) -> bool:
        """SIGINT the scan's process group (graceful), escalating to SIGKILL."""
        job = self.read_job(name)
        if job and job.get("state") == "preparing":
            # Not started yet: the lab thread sees this and never starts it.
            self.note(name, "Cancelled before it started.")
            self._update_job(name, state="stopped", ended_at=_now_iso())
            return True
        pid = job.get("pid") if job else None
        if not isinstance(pid, int):
            # Just launched: the process is ours before its pid is written down.
            with self._lock:
                proc = self._procs.get(name)
            pid = proc.pid if proc is not None else None
        if not isinstance(pid, int) or not self.is_active(name):
            return False
        self._update_job(name, state="stopping")
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pid, signal.SIGINT)

        def escalate() -> None:
            deadline = time.monotonic() + _STOP_GRACE_SECONDS
            while time.monotonic() < deadline:
                if not _pid_alive(pid):
                    return
                time.sleep(0.5)
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pid, signal.SIGKILL)

        threading.Thread(target=escalate, daemon=True).start()
        return True

    def delete(self, name: str) -> bool:
        if not valid_run_name(name):
            return False
        with self._lock:
            reaping = self._reaped.get(name)
            proc = self._procs.get(name)
        if reaping is not None and (proc is None or proc.poll() is not None):
            # The process is gone and its exit is being written down, or its
            # exit hooks (lab teardown, findings harvest) are running: wait
            # for that rather than race it. Normally milliseconds.
            reaping.wait(_REAP_WAIT_SECONDS)
        if self.is_active(name):
            raise LaunchError("Stop the run before deleting it.")
        removed = False
        run_dir = (self.runs_dir / name).resolve()
        if run_dir.parent == self.runs_dir.resolve() and run_dir.is_dir():
            shutil.rmtree(run_dir)
            removed = True
        for path in (self._job_path(name), self.log_path(name)):
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
                removed = True
        # The files its sandbox kept between resumes go with it.
        if sandbox.remove_workspace(name):
            removed = True
        return removed

    def shutdown(self) -> None:
        """Interrupt every child this server started (used on server exit)."""
        with self._lock:
            names = list(self._procs)
        for name in names:
            self.stop(name)


def _default_strix_command() -> list[str]:
    """The ``strix`` entry point installed next to this interpreter, if any."""
    script = Path(sys.executable).with_name("strix")
    if script.is_file():
        return [str(script)]
    return [sys.executable, "-c", "from strix.interface.main import main; main()"]


def _complete_utf8(data: bytes) -> int:
    """Length of the longest prefix of ``data`` that does not end inside a character."""
    i, trailing = len(data) - 1, 0
    while i >= 0 and trailing < 3 and (data[i] & 0xC0) == 0x80:
        i, trailing = i - 1, trailing + 1
    if i < 0 or data[i] < 0x80:
        return len(data)
    lead = data[i]
    need = 2 if lead < 0xE0 else 3 if lead < 0xF0 else 4
    return len(data) if trailing + 1 >= need else i


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # A zombie child still answers kill(0); treat it as gone.
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:  # noqa: PTH123
            return handle.read().split(") ", 1)[1][:1] != "Z"
    except (OSError, IndexError):
        return True


__all__ = ["JobManager", "LaunchError", "LaunchRequest", "valid_run_name"]


def _start_failure(exc: OSError) -> str:
    """Why a scan process could not be started, in words."""
    if exc.errno == errno.ENOSPC:
        return "Could not start the scan: the server's disk is full."
    if isinstance(exc, FileNotFoundError) and exc.filename:
        return f"Could not start the scan: {exc.filename} was not found."
    return f"Could not start the scan: {exc.strerror or exc}."
