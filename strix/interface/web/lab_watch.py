"""Watch tracked projects for new commits and review them as they land.

On each due check the watcher fetches the project, takes the commits since the
last reviewed one and

- launches a diff-scoped review of the batch (unless the project is set to
  "security fixes only"), and
- launches a 1-day hunt for every commit that looks like a security fix,
  because a fix that ships before its advisory is a 1-day for everyone still on
  the previous release, and an incomplete fix is a 0-day.

Turning watching on marks the current head as reviewed: the watcher never
back-scans history. Guardrails: one running watch scan per project at a time,
a daily spend cap per project, and the lab's free-disk minimum.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_record_path
from strix.interface.web import lab_reaper
from strix.interface.web.lab_projects import LabError, disk_free, min_free_bytes, now_iso
from strix.interface.web.lab_reaper import Reaper
from strix.interface.web.spend import Ledger, Limit


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.interface.web.lab import Lab
    from strix.interface.web.lab_campaign import Campaigns


logger = logging.getLogger(__name__)

TICK_SECONDS = 300
#: How often idle deployments are swept. Often enough that the room comes
#: back the same day, rarely enough that it is not a background job.
SWEEP_MINUTES = 10.0
_SECURITY_WORDS = re.compile(
    r"\b(security|vuln\w*|cve-\d{4}-\d+|ghsa-[\w-]+|xss|csrf|ssrf|xxe|rce|sqli|sql injection|"
    r"inject\w*|traversal|path (?:check|validation)|sanitiz\w*|escap\w*|bypass\w*|unauthori[sz]ed|"
    r"auth(?:entication|orization|z)? (?:check|bypass|fix)|privilege|overflow|out[- ]of[- ]bounds|"
    r"use[- ]after[- ]free|redos|denial of service|dos\b|deserializ\w*|prototype pollution|"
    r"open redirect|symlink|toctou|race condition|leak\w*|disclos\w*|harden\w*|cwe-\d+|"
    r"timing attack|constant[- ]time|csp|zip ?slip|smuggl\w*)\b",
    re.IGNORECASE,
)
_NOT_CODE = re.compile(
    r"(^|/)(docs?|documentation|changelog|\.github|examples?)/|"
    r"\.(md|rst|txt|adoc|png|jpe?g|gif|svg|ico|lock)$|(^|/)(CHANGELOG|README|LICENSE|AUTHORS)",
    re.IGNORECASE,
)
_TEST_PATH = re.compile(r"(^|/)(tests?|spec|__tests__|testdata|fixtures)/|[._-](test|spec)\.", re.I)


def touches_code(files: list[str]) -> bool:
    return any(not _NOT_CODE.search(f) and not _TEST_PATH.search(f) for f in files)


def looks_like_security_fix(commit: dict[str, Any]) -> bool:
    """Commit message speaks of a security fix and the commit changes real code."""
    text = f"{commit.get('subject', '')}\n{commit.get('body', '')}"
    return bool(_SECURITY_WORDS.search(text)) and touches_code(commit.get("files") or [])


def policy(project: dict[str, Any], kind: str) -> dict[str, Any]:
    """How this project is to be tested for one kind of bug.

    Projects set up before there was a policy keep the behaviour they had:
    watching meant diff reviews and silent-fix hunts on every commit, so that
    is what an unset policy means. Saying "off" is how you turn it off.
    """
    given = (project.get("testing") or {}).get(kind)
    if isinstance(given, dict) and given.get("mode"):
        return given
    watch = project.get("watch") or {}
    if not watch.get("enabled"):
        return {"mode": "off"}
    if kind == "zero_day" and watch.get("security_only"):
        return {"mode": "off"}
    return {"mode": "commit"}


def timer_due(project: dict[str, Any], kind: str, now: datetime) -> bool:
    """Has this project's clock come round?"""
    settings = policy(project, kind)
    if settings.get("mode") != "timer":
        return False
    last = _parse_time(settings.get("last_run"))
    if last is None:
        return True
    return now - last >= timedelta(days=float(settings.get("every_days") or 7))


class Watcher:
    def __init__(
        self, lab: Lab, campaigns: Campaigns | None = None, limit: Limit | None = None
    ) -> None:
        self.lab = lab
        # A scheduled 0-day pass is a campaign, not a single scan: mapping the
        # attack surface and then working through it is what the clock is for.
        self.campaigns = campaigns
        # Nothing the clock starts may run past the month's limit. Without one
        # the watcher stays idle: see ``spend.Limit.check``.
        self.limit = limit
        self.ledger = Ledger(lab.jobs)
        #: Set by the web server: why one more lab run may not start now
        #: (the cap on runs at once, see :mod:`automation`), or empty.
        self.capacity: Callable[[], str] | None = None
        # Nothing starts an app by itself, but an app nobody is using is taken
        # down by itself: see :mod:`strix.interface.web.lab_reaper`.
        self.reaper = Reaper(lab)
        self.last_sweep: dict[str, Any] | None = None
        #: What the reaper took down, kept on disk for the Overview.
        data_dir = getattr(lab.projects, "data_dir", None)
        self.sweep_log: Path | None = (
            Path(data_dir) / ".web" / "lab" / "sweeps.json" if data_dir else None
        )
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="lab-watch", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(TICK_SECONDS):
            try:
                self.tick()
            except Exception:
                logger.exception("lab watch tick failed")

    def tick(self, now: datetime | None = None) -> None:
        now = now or datetime.now(UTC)
        self._sweep(now)
        for project in self.lab.projects.all():
            if project.get("state") != "ready":
                continue
            # A hunt on a clock does not care whether anything was committed:
            # that is the point of it. Run it before the commit check so a
            # quiet week still gets its pass.
            if timer_due(project, "zero_day", now):
                self._run_timer(project["id"])
            watch = project.get("watch") or {}
            if not watch.get("enabled"):
                continue
            last = _parse_time(watch.get("last_checked"))
            interval = timedelta(hours=float(watch.get("interval_hours") or 6))
            if last is not None and now - last < interval:
                continue
            try:
                self.check(project["id"])
            except LabError as exc:
                logger.info("lab watch of %s: %s", project["id"], exc)

    def _sweep(self, now: datetime) -> None:
        """Take down deployments nobody is using. Never fatal to the tick."""
        last = _parse_time((self.last_sweep or {}).get("at"))
        if last is not None and now - last < timedelta(minutes=SWEEP_MINUTES):
            return
        try:
            self.last_sweep = self.reaper.sweep(now=now).as_dict()
        except (LabError, OSError):
            logger.exception("lab sweep failed")
            return
        if self.sweep_log is None:
            return
        try:
            lab_reaper.remember(self.sweep_log, self.last_sweep)
        except OSError:
            logger.info("could not log the sweep", exc_info=True)

    def _run_timer(self, project_id: str) -> dict[str, Any]:
        """Start the scheduled 0-day pass, and remember that we did.

        The clock is marked before the campaign starts. A campaign that
        refuses to start is a thing to look at in the log; a clock that is
        never marked would retry it every five minutes for a week.
        """
        self._mark_timer(project_id, "zero_day")
        blocked = self._limit_blocked()
        if blocked:
            return self._log(project_id, "skipped", blocked)
        busy = [n for n in self._watch_runs(project_id) if self.lab.jobs.is_active(n)]
        if busy:
            return self._log(project_id, "skipped", f"a scan is still running ({busy[0]})")
        if disk_free(self.lab.data_dir) < min_free_bytes():
            return self._log(project_id, "skipped", "not enough free disk")
        if self.campaigns is None:  # pragma: no cover - wired at startup
            return self._log(project_id, "skipped", "campaigns are not available here")
        settings = policy(self.lab.projects.require(project_id), "zero_day")
        body: dict[str, Any] = {}
        if settings.get("budget"):
            body["max_budget_usd"] = float(settings["budget"])
        try:
            campaign = self.campaigns.start(project_id, body)
        except LabError as exc:
            return self._log(project_id, "failed", f"scheduled 0-day: {exc}")
        every = float(settings.get("every_days") or 7)
        return self._log(
            project_id,
            "launched",
            f"scheduled 0-day campaign (every {every:g} day(s))",
            campaign=campaign["id"],
            runs=[r["name"] for r in campaign.get("runs") or []],
        )

    def _mark_timer(self, project_id: str, kind: str) -> None:
        def mutate(project: dict[str, Any]) -> None:
            testing = project.setdefault("testing", {})
            testing.setdefault(kind, {})["last_run"] = now_iso()

        self.lab.projects.update(project_id, mutate)

    def enable(self, project_id: str, enabled: bool) -> dict[str, Any]:
        """Turn watching on (marking the current head as reviewed) or off."""
        if not enabled:
            return self.lab.projects.set_config(project_id, {"watch": {"enabled": False}})
        project = self.lab.projects.require(project_id)
        branch = (project.get("watch") or {}).get("branch") or project.get("default_branch")
        if not branch:
            raise LabError("Pick the branch to watch.")
        self.lab.projects.fetch(project_id)
        head = self.lab.projects.resolve(project_id, branch)

        def mutate(p: dict[str, Any]) -> None:
            watch = p.setdefault("watch", {})
            watch.update(enabled=True, branch=branch, last_checked=now_iso())
            if not watch.get("last_reviewed"):
                watch["last_reviewed"] = head

        return self.lab.projects.update(project_id, mutate)

    def check(self, project_id: str) -> dict[str, Any]:
        """Look for new commits now and launch what they call for."""
        with self._lock:
            project = self.lab.projects.require(project_id)
            watch = project.get("watch") or {}
            branch = watch.get("branch") or project.get("default_branch")
            if not branch:
                raise LabError("Pick the branch to watch.")
            self.lab.projects.update(
                project_id, lambda p: p.setdefault("watch", {}).update(last_checked=now_iso())
            )
            stop = self._cannot_start(project_id, float(watch.get("daily_budget") or 0))
            if stop:
                return self._log(project_id, "skipped", stop)

            self.lab.projects.fetch(project_id)
            head = self.lab.projects.resolve(project_id, branch)
            base = watch.get("last_reviewed") or head
            if base == head:
                return self._log(project_id, "idle", "no new commits", base=base, head=head)
            commits = self.lab.projects.commits_since(project_id, base, head)
            code_commits = [c for c in commits if touches_code(c.get("files") or [])]
            suspects = [c for c in code_commits if looks_like_security_fix(c)]
            body = {"max_budget_usd": watch.get("per_scan_budget") or 5.0}
            runs: list[str] = []
            notes: list[str] = []
            # Budget for this check: what is left today, spent one scan at a time.
            remaining = float(watch.get("daily_budget") or 0) - self.spent_today(project_id)
            plan: list[tuple[str, Any]] = []
            # Each kind answers to its own policy: a project can watch commits
            # for silent fixes without paying for a diff review of every
            # merge, or the other way round.
            if code_commits and policy(project, "zero_day").get("mode") == "commit":
                plan.append(("diff", None))
            if policy(project, "one_day").get("mode") == "commit":
                plan.extend(("silent_fix", c) for c in suspects[:3])
            for kind, commit in plan:
                if remaining < float(body["max_budget_usd"]):
                    notes.append("daily budget reached; the rest waits for tomorrow")
                    break
                try:
                    if kind == "diff":
                        runs.append(
                            self.lab.launch_watch_diff(project_id, base, head, commits, body)
                        )
                    else:
                        runs.append(self.lab.launch_silent_fix(project_id, commit, body))
                    remaining -= float(body["max_budget_usd"])
                except LabError as exc:
                    notes.append(f"{kind}: {exc}")
            if len(suspects) > 3 and policy(project, "one_day").get("mode") == "commit":
                notes.append(f"{len(suspects) - 3} more possible security fixes not launched")
            summary = (
                f"{len(commits)} new commit(s), {len(code_commits)} touching code, "
                f"{len(suspects)} possible security fix(es)"
            )
            if notes:
                summary += "; " + "; ".join(notes)
            entry = {
                "at": now_iso(),
                "status": "launched" if runs else "reviewed",
                "message": summary,
                "base": base,
                "head": head,
                "runs": runs,
                "suspects": [{"sha": c["sha"], "subject": c["subject"][:160]} for c in suspects],
            }
            # Without a launch (no code, or every launch refused) the range is
            # still marked reviewed unless the budget stopped it.
            budget_blocked = any("budget" in n for n in notes) and not runs
            changes: dict[str, Any] = {} if budget_blocked else {"last_reviewed": head}
            self.lab.projects.record_watch(project_id, entry, **changes)
            return entry

    def _log(self, project_id: str, status: str, message: str, **extra: Any) -> dict[str, Any]:
        entry = {"at": now_iso(), "status": status, "message": message, "runs": [], **extra}
        self.lab.projects.record_watch(project_id, entry)
        return entry

    def _cannot_start(self, project_id: str, daily_budget: float) -> str:
        """Why this project's watch may not start a scan now, or empty."""
        blocked = self._limit_blocked()
        if blocked:
            return blocked
        busy = [n for n in self._watch_runs(project_id) if self.lab.jobs.is_active(n)]
        if busy:
            return f"a watch scan is still running ({busy[0]})"
        if disk_free(self.lab.data_dir) < min_free_bytes():
            return "not enough free disk"
        spent = self.spent_today(project_id)
        if spent >= daily_budget:
            return f"daily budget used (${spent:.2f})"
        return ""

    def _limit_blocked(self) -> str:
        """Why nothing may start right now, or empty when it may."""
        reason = self.limit.check(self.ledger) if self.limit is not None else ""
        if not reason and self.capacity is not None:
            reason = self.capacity()
        return reason

    def _watch_runs(self, project_id: str) -> list[str]:
        """Every run this project's watch has started, campaigns included.

        A campaign logs its id when it starts and grows run by run after
        that, so the names are read back from the campaign record: without
        this the busy check would wave a running campaign through and start
        a second one on top of it.
        """
        runs: list[str] = []
        project = self.lab.projects.get(project_id) or {}
        for entry in (project.get("watch") or {}).get("history") or []:
            runs.extend(entry.get("runs") or [])
            runs.extend(self._campaign_runs(str(entry.get("campaign") or "")))
        return runs

    def _campaign_runs(self, campaign_id: str) -> list[str]:
        if not campaign_id or self.campaigns is None:
            return []
        try:
            campaign = self.campaigns.get(campaign_id)
        except (LabError, OSError, ValueError):  # a campaign record that went away
            logger.info("lab watch: campaign %s could not be read", campaign_id, exc_info=True)
            return []
        if not isinstance(campaign, dict):
            return []
        return [str(run.get("name") or "") for run in campaign.get("runs") or [] if run.get("name")]

    def spent_today(self, project_id: str) -> float:
        """What this project's watch scans cost since midnight UTC."""
        today = datetime.now(UTC).date().isoformat()
        total = 0.0
        project = self.lab.projects.get(project_id) or {}
        for entry in (project.get("watch") or {}).get("history") or []:
            if not str(entry.get("at", "")).startswith(today):
                continue
            names = list(entry.get("runs") or [])
            names.extend(self._campaign_runs(str(entry.get("campaign") or "")))
            for run in dict.fromkeys(names):
                total += _run_cost(self.lab.jobs.runs_dir / run)
        return total


def _run_cost(run_dir: Path) -> float:
    try:
        record = json.loads(run_record_path(run_dir).read_text(encoding="utf-8"))
        return float((record.get("llm_usage") or {}).get("cost") or 0.0)
    except (OSError, ValueError, TypeError, AttributeError):
        return 0.0


def _parse_time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


__all__ = ["Watcher", "looks_like_security_fix", "touches_code"]
