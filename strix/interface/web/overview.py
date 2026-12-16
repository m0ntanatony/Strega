"""What happened while nobody was watching.

The dashboard this replaces answered questions that suit a scanner somebody
sits in front of: a security score, a fix rate, how many scans have been run.
An instance that works on its own and is looked at once a day or once a week
needs different answers, and only four of them:

1. **What needs me?** Suggestions waiting for approval, a scan the coverage
   gate refuses to let finish, a deployment that keeps failing, a CVE mirror
   gone stale, the month's limit reached.
2. **What did the three modes do?** Active scans the operator started, the
   0-lab's hunts, the 1-lab's reproductions -- and its reopens, where a
   published fix turned out not to hold.
3. **What did it cost?** Against one limit, in dollars or in tokens.
4. **What is coming?** Schedules, and work approved but waiting for a slot.

The window is a plain stretch of time -- the last day, week or month -- and
not "since you were last here". More than one person reads an instance, and a
mark that moves when anybody opens the page hides from the second reader
exactly what the first one came to see. A rolling window says the same thing
to everyone, in any timezone, however often it is read.

Everything here is read from records that already exist. Nothing writes an
activity log: a second copy of the truth is a second thing to be wrong.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from strix.interface.web import issues, lab_reaper
from strix.interface.web.spend import TOKENS, USD, Ledger


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

#: Windows the page offers, in days. Rolling, so they need no timezone.
PERIODS = {"1d": 1, "7d": 7, "30d": 30}
DEFAULT_PERIOD = "7d"

#: A mirror older than this is no longer a basis for deciding what to hunt.
STALE_MIRROR_DAYS = 3
#: Deployments that failed this many times in a row have stopped being bad luck.
FAILING_DEPLOYS = 3

_MAX_ROWS = 40


def _parse(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


class Prefs:
    """How the page is shown: the window, and the unit money is counted in.

    Kept on the server rather than in a browser, because the same instance is
    read from a phone on the sofa and a desktop at a table, and a unit that
    differs between them is a unit nobody trusts.
    """

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / ".web" / "overview.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def read(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        unit = str(raw.get("unit") or USD)
        period = str(raw.get("period") or DEFAULT_PERIOD)
        return {
            "unit": unit if unit in {USD, TOKENS} else USD,
            "period": period if period in PERIODS else DEFAULT_PERIOD,
        }

    def update(self, **changes: Any) -> dict[str, Any]:
        with self._lock:
            current = self.read()
            if "unit" in changes:
                unit = str(changes["unit"] or "")
                if unit not in {USD, TOKENS}:
                    raise ValueError("The cost card is shown in usd or in tokens.")
                current["unit"] = unit
            if "period" in changes:
                period = str(changes["period"] or "")
                if period not in PERIODS:
                    raise ValueError("Pick a period of 1d, 7d or 30d.")
                current["period"] = period
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(current, indent=2), encoding="utf-8")
            tmp.replace(self.path)
            return current

class Overview:
    """Assembles the page from everything the server already knows."""

    def __init__(self, state: Any) -> None:
        self.state = state
        self.prefs = Prefs(state.data_dir)

    # -- the whole page ----------------------------------------------------

    def build(self, *, now: datetime | None = None) -> dict[str, Any]:
        moment = now or datetime.now(UTC)
        prefs = self.prefs.read()
        # One window for the whole page: the figures, the findings and the
        # cost all answer for the same stretch of time, or they contradict
        # each other and the reader has to work out which is which.
        since = moment - timedelta(days=PERIODS[str(prefs["period"])])
        ledger = Ledger(self.state.jobs)
        entries = ledger.entries()
        return {
            "now": moment.isoformat(timespec="seconds"),
            "since": since.isoformat(timespec="seconds"),
            "prefs": {"unit": prefs["unit"], "period": prefs["period"]},
            "spend": self._spend(ledger, entries, prefs, since, now=moment),
            "modes": self._modes(ledger, entries, since),
            "findings": self._findings(since, entries),
            "needs_you": self._needs_you(ledger, now=moment),
            "coming_up": self._coming_up(now=moment),
            "taken_down": self._taken_down(since),
        }

    def _taken_down(self, since: datetime) -> list[dict[str, Any]]:
        """Deployments the lab took down by itself, so it is not a mystery later."""
        watcher = getattr(self.state, "watcher", None)
        log = getattr(watcher, "sweep_log", None)
        if log is None:
            return []
        return lab_reaper.recent(log, since)[:_MAX_ROWS]

    # -- the cost card -----------------------------------------------------

    def _spend(
        self,
        ledger: Ledger,
        entries: list[Any],
        prefs: dict[str, Any],
        since: datetime,
        *,
        now: datetime,
    ) -> dict[str, Any]:
        period = ledger.tally(since=since, entries=entries)
        limit = self.state.limit
        status = limit.status(ledger, now=now)
        month = status["month"]
        unit = str(prefs.get("unit") or USD)
        return {
            "unit": unit,
            "period": prefs.get("period"),
            "period_total": period.total.amount(unit),
            "period_by_mode": {
                mode: tally.amount(unit) for mode, tally in period.by_mode.items()
            },
            "month": month,
            "month_total": status["spent"],
            "limit": status["limit"],
            "remaining": status["remaining"],
            "reached": status["reached"],
            "projection": _projection(status["spent"], now),
        }

    # -- the three modes ---------------------------------------------------

    def _modes(self, ledger: Ledger, entries: list[Any], since: datetime) -> dict[str, Any]:
        window = ledger.tally(since=since, entries=entries)
        running: dict[str, int] = {}
        for entry in entries:
            if entry.running:
                running[entry.mode] = running.get(entry.mode, 0) + 1
        out: dict[str, Any] = {}
        for mode, tally in window.by_mode.items():
            out[mode] = {
                "running": running.get(mode, 0),
                "runs": tally.runs,
                "cost": round(tally.cost, 4),
                "tokens": tally.tokens,
            }
        counts = self._finding_counts(since)
        counts["active"]["findings"] = self._active_findings(entries, since)
        for mode, count in counts.items():
            out.setdefault(mode, {"running": 0, "runs": 0, "cost": 0.0, "tokens": 0})
            out[mode].update(count)
        return out

    def _active_findings(self, entries: list[Any], since: datetime) -> int:
        """How many findings the operator's own scans turned up and still stand."""
        return len(self._active_rows(entries, since))

    def _active_rows(self, entries: list[Any], since: datetime) -> list[dict[str, Any]]:
        """What the operator's own scans turned up, as triaged.

        Active scans do not go in the exploit register -- that is the lab's
        library of reproducible work -- so their findings are read where they
        are written, in each run's own file, with the operator's triage laid
        over them. A finding dismissed as a false positive is gone from the
        Issues tab; it has no business inflating this page for ever after.
        """
        rows: list[dict[str, Any]] = []
        for entry in entries:
            if entry.mode != "active" or (entry.started is not None and entry.started < since):
                continue
            try:
                raw = json.loads(
                    (self.state.jobs.runs_dir / entry.name / "vulnerabilities.json").read_text(
                        encoding="utf-8"
                    )
                )
            except (OSError, ValueError):
                continue
            if not isinstance(raw, list):
                continue
            try:
                overlay = issues.read_overlay(self.state.data_dir, entry.name)
            except (OSError, ValueError):  # pragma: no cover - a broken overlay file
                overlay = {}
            started = entry.started.isoformat(timespec="seconds") if entry.started else ""
            for finding in issues.apply_overlay(raw, overlay):
                if not isinstance(finding, dict):
                    continue
                rows.append(
                    {
                        "id": str(finding.get("id") or ""),
                        "title": finding.get("title"),
                        "severity": str(finding.get("severity") or "").lower(),
                        "classes": [],
                        "target": finding.get("target") or finding.get("endpoint") or "",
                        "status": str(finding.get("status") or ""),
                        "mode": "active",
                        "bypass_of": "",
                        "path": "",
                        "run": entry.name,
                        "at": str(finding.get("timestamp") or started),
                    }
                )
        return rows

    def _finding_counts(self, since: datetime) -> dict[str, dict[str, int]]:
        counts = {
            "active": {"findings": 0},
            "zero_day": {"findings": 0},
            "one_day": {"findings": 0, "reproduced": 0, "reopened": 0},
        }
        for entry in self._register_entries(since):
            if entry.get("bypass_of"):
                counts["one_day"]["reopened"] += 1
                counts["zero_day"]["findings"] += 1
            elif entry.get("kind") == "one_day":
                counts["one_day"]["findings"] += 1
                if entry.get("status") == "reproduced":
                    counts["one_day"]["reproduced"] += 1
            else:
                counts["zero_day"]["findings"] += 1
        return counts

    # -- new findings ------------------------------------------------------

    def _register_entries(self, since: datetime) -> list[dict[str, Any]]:
        try:
            entries = self.state.register().all()
        except (OSError, ValueError):  # pragma: no cover - a register not written yet
            return []
        out = []
        for entry in entries:
            when = _parse(entry.get("recorded_at"))
            if when is None or when >= since:
                out.append(entry)
        return out

    def _findings(self, since: datetime, entries: list[Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = [
            {
                "id": entry.get("id"),
                "title": entry.get("title"),
                "severity": entry.get("severity"),
                "classes": entry.get("classes") or [],
                "target": entry.get("target"),
                "status": entry.get("status"),
                "mode": "one_day" if entry.get("kind") == "one_day" else "zero_day",
                "bypass_of": entry.get("bypass_of") or "",
                "path": entry.get("path"),
                "at": entry.get("recorded_at"),
                "reported": bool(entry.get("reported_at")),
                "possible_duplicate_of": entry.get("possible_duplicate_of") or [],
            }
            for entry in self._register_entries(since)
        ]
        rows += self._active_rows(entries, since)
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        rows.sort(
            key=lambda r: (
                rank.get(str(r.get("severity") or "").lower(), 4),
                # Newest first inside a severity: a reversed string sorts late.
                [-ord(c) for c in str(r.get("at") or "")],
            )
        )
        return rows[:_MAX_ROWS]

    # -- what needs the operator ------------------------------------------

    def _needs_you(self, ledger: Ledger, *, now: datetime) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        # What broke comes first: it is why the operator opened the page.
        attention = getattr(self.state, "attention", None)
        if attention is not None:
            items.extend(attention.items(now=now))
        items.extend(self._suggestion_items())
        items.extend(self._limit_items(ledger, now=now))
        items.extend(self._deploy_items())
        items.extend(self._mirror_items(now=now))
        return items

    def _suggestion_items(self) -> list[dict[str, Any]]:
        scout = getattr(self.state, "scout", None)
        if scout is None:  # pragma: no cover - wired at startup
            return []
        try:
            targets = scout.read()
        except (OSError, ValueError):  # pragma: no cover
            return []
        waiting = list(targets.get("one_day") or []) + list(targets.get("zero_day") or [])
        if not waiting:
            return []
        names = [str(c.get("cve") or c.get("name") or c.get("repo") or "") for c in waiting[:4]]
        return [
            {
                "kind": "suggestions",
                "tone": "info",
                "title": f"{len(waiting)} suggestion(s) waiting for you",
                "detail": ", ".join(n for n in names if n),
                "count": len(waiting),
                "action": "research",
            }
        ]

    def _limit_items(self, ledger: Ledger, *, now: datetime) -> list[dict[str, Any]]:
        reason = self.state.limit.check(ledger, now=now)
        if not reason:
            return []
        return [
            {
                "kind": "limit",
                "tone": "warn",
                "title": "This month's limit is reached",
                "detail": reason,
                "action": "settings",
            }
        ]

    def _deploy_items(self) -> list[dict[str, Any]]:
        items = []
        try:
            projects = self.state.lab.projects.all()
        except (OSError, ValueError):  # pragma: no cover
            return []
        for project in projects:
            failures = int((project.get("deploy") or {}).get("failures") or 0)
            if failures < FAILING_DEPLOYS:
                continue
            items.append(
                {
                    "kind": "deploy",
                    "tone": "bad",
                    "title": f"{project.get('name') or project.get('id')} won't deploy",
                    "detail": str((project.get("deploy") or {}).get("last_error") or "")[:300]
                    or f"Failed {failures} times in a row.",
                    "project": project.get("id"),
                    "action": "project",
                }
            )
        return items

    def _mirror_items(self, *, now: datetime) -> list[dict[str, Any]]:
        mirror = getattr(self.state, "cves", None)
        if mirror is None:  # pragma: no cover - wired at startup
            return []
        try:
            status = mirror.status()
        except (OSError, ValueError):  # pragma: no cover
            return []
        if status.get("state") == "off":
            return []
        synced = _parse(status.get("synced_at"))
        if synced is None:
            return _never_built(status)
        days = (now - synced).days
        if days < STALE_MIRROR_DAYS:
            return []
        return [
            {
                "kind": "mirror",
                "tone": "warn",
                "title": f"The CVE mirror is {days} days behind",
                "detail": (
                    f"Last synced {synced.date().isoformat()}. "
                    "1-day suggestions are going stale."
                ),
                "action": "cves",
            }
        ]

    # -- what is coming ----------------------------------------------------

    def _coming_up(self, *, now: datetime) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        try:
            projects = self.state.lab.projects.all()
        except (OSError, ValueError):  # pragma: no cover
            return out
        for project in projects:
            if project.get("state") != "ready":
                continue
            out.extend(_schedule_rows(project, now=now))
        out.sort(key=lambda row: str(row.get("at") or ""))
        return out[:_MAX_ROWS]


def _never_built(status: dict[str, Any]) -> list[dict[str, Any]]:
    if status.get("built"):
        return []
    return [
        {
            "kind": "mirror",
            "tone": "warn",
            "title": "The CVE mirror has never been built",
            "detail": "1-day suggestions come from it, so there are none yet.",
            "action": "cves",
        }
    ]


def _schedule_rows(project: dict[str, Any], *, now: datetime) -> list[dict[str, Any]]:
    rows = []
    name = str(project.get("name") or project.get("id") or "")
    watch = project.get("watch") or {}
    if watch.get("enabled"):
        last = _parse(watch.get("last_checked"))
        hours = float(watch.get("interval_hours") or 6)
        due = (last + timedelta(hours=hours)) if last else now
        rows.append(
            {
                "what": f"Check {name} commits",
                "every": f"every {hours:g} h",
                "at": max(due, now).isoformat(timespec="seconds"),
                "project": project.get("id"),
            }
        )
    testing = (project.get("testing") or {}).get("zero_day") or {}
    if testing.get("mode") == "timer":
        every = float(testing.get("every_days") or 7)
        last = _parse(testing.get("last_run"))
        due = (last + timedelta(days=every)) if last else now
        rows.append(
            {
                "what": f"Campaign on {name}",
                "every": f"every {every:g} day(s)",
                "at": max(due, now).isoformat(timespec="seconds"),
                "project": project.get("id"),
            }
        )
    return rows


def _projection(spent: float, now: datetime) -> float:
    """What the month ends at if the rest of it looks like the start."""
    day = max(1, now.day)
    days_in_month = (now.replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)
    return round(spent / day * days_in_month.day, 2)


__all__ = ["DEFAULT_PERIOD", "PERIODS", "Overview", "Prefs"]
