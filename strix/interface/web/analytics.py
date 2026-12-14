"""The dashboard's numbers, aggregated across every run on this instance.

Nothing new is stored. Each run already writes ``run.json`` and
``vulnerabilities.json``, and the operator's triage lives beside it in
``.web/issues/<run>.json``; a run's contribution to the dashboard is derived
from those three and cached on their mtimes, so a poll that changes nothing
re-reads nothing. The aggregate is then assembled from the cached per-run
digests, which is cheap enough to do on every request.

Severities follow the viewer's four buckets (anything unknown folds into
``low``), and a finding's state is the operator's triage status, not the
engine's -- the engine has no notion of a finding being fixed.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any


SEVERITIES = ("critical", "high", "medium", "low")

# Triage statuses that still count against you. ``open`` is the default for a
# finding the operator has not touched.
OPEN_STATUSES = frozenset({"open", "confirmed", "in_progress", "retesting"})
FIXED_STATUSES = frozenset({"fixed"})
# Neither open nor fixed: they never happened, or you chose to live with them.
DISCOUNTED_STATUSES = frozenset({"duplicate", "false_positive", "accepted"})

# What one open finding costs the security score. A single critical is worth
# fifteen lows: the score is meant to move when something serious is standing.
_WEIGHTS = {"critical": 15.0, "high": 7.0, "medium": 3.0, "low": 1.0}

RANGES = {"7d": 7, "30d": 30, "90d": 90, "all": 0}
DEFAULT_RANGE = "30d"
ACTIVITY_DAYS = 365
RECENT_RUNS = 6


def clean_range(raw: str | None) -> str:
    return raw if raw in RANGES else DEFAULT_RANGE


def _severity(value: Any) -> str:
    severity = str(value or "").lower().strip()
    return severity if severity in _WEIGHTS else "low"


def _status(finding: dict[str, Any]) -> str:
    status = str(finding.get("status") or "").lower().strip()
    return status if status else "open"


def _day(stamp: Any) -> str:
    """The date part of a finding timestamp (``%Y-%m-%d %H:%M:%S UTC``) or an ISO one."""
    text = str(stamp or "").strip()
    if len(text) >= 10 and text[4] == "-" and text[7] == "-":
        return text[:10]
    return ""


def _started(record: dict[str, Any]) -> str:
    return _day(record.get("start_time"))


def run_digest(record: dict[str, Any], findings: list[Any]) -> dict[str, Any]:
    """One run's contribution to the dashboard, cached on the files behind it."""
    counts = dict.fromkeys(SEVERITIES, 0)
    open_counts = dict.fromkeys(SEVERITIES, 0)
    fixed = 0
    discounted = 0
    by_day: dict[str, dict[str, int]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = _severity(finding.get("severity"))
        status = _status(finding)
        counts[severity] += 1
        if status in FIXED_STATUSES:
            fixed += 1
        elif status in DISCOUNTED_STATUSES:
            discounted += 1
        else:
            open_counts[severity] += 1
        # Findings are dated when they were filed; fall back to the run's start
        # so a finding with no usable timestamp still lands on the chart.
        day = _day(finding.get("timestamp")) or _started(record)
        if day:
            bucket = by_day.setdefault(day, dict.fromkeys(SEVERITIES, 0))
            bucket[severity] += 1
    return {
        "started": _started(record),
        "status": record.get("status"),
        "found": counts,
        "open": open_counts,
        "fixed": fixed,
        "discounted": discounted,
        "total": sum(counts.values()),
        "by_day": by_day,
    }


def security_score(open_counts: dict[str, int]) -> float:
    """100 down to 0, weighted by what is still standing.

    Deliberately simple and explained in the UI: there is no way to compute an
    honest absolute score, so this is a consistent ordering of your own runs
    rather than a claim about the target.
    """
    penalty = sum(_WEIGHTS[severity] * open_counts.get(severity, 0) for severity in SEVERITIES)
    return round(max(0.0, 100.0 - penalty), 1)


def _window(range_key: str, today: date) -> date | None:
    days = RANGES.get(range_key, RANGES[DEFAULT_RANGE])
    return None if not days else today - timedelta(days=days - 1)


def _in_window(day: str, since: date | None) -> bool:
    if since is None:
        return True
    return bool(day) and day >= since.isoformat()


def _series(digests: list[dict[str, Any]], since: date | None, today: date) -> list[dict[str, Any]]:
    """Findings per day in the window, so the chart has a row for every day."""
    totals: dict[str, dict[str, int]] = {}
    for digest in digests:
        for day, counts in digest["by_day"].items():
            if not _in_window(day, since):
                continue
            bucket = totals.setdefault(day, dict.fromkeys(SEVERITIES, 0))
            for severity in SEVERITIES:
                bucket[severity] += counts.get(severity, 0)
    if since is None:
        days = sorted(totals)
        if not days:
            return []
        start = date.fromisoformat(days[0])
    else:
        start = since
    out = []
    cursor = start
    while cursor <= today:
        key = cursor.isoformat()
        counts = totals.get(key) or dict.fromkeys(SEVERITIES, 0)
        out.append({"date": key, **counts})
        cursor += timedelta(days=1)
    return out


def _activity(digests: list[dict[str, Any]], today: date) -> dict[str, Any]:
    """Scans per day for the heatmap: a fixed year ending today."""
    start = today - timedelta(days=ACTIVITY_DAYS - 1)
    floor = start.isoformat()
    counts: dict[str, int] = {}
    for digest in digests:
        day = digest["started"]
        if day and day >= floor:
            counts[day] = counts.get(day, 0) + 1
    return {
        "from": floor,
        "to": today.isoformat(),
        "days": [{"date": day, "count": count} for day, count in sorted(counts.items())],
        "max": max(counts.values()) if counts else 0,
    }


def overview(
    digests: list[dict[str, Any]],
    *,
    range_key: str = DEFAULT_RANGE,
    today: date | None = None,
) -> dict[str, Any]:
    """The whole dashboard payload from the per-run digests.

    ``digests`` is every run on the instance: the window applies to the
    headline numbers and the chart, while the score and the open-by-severity
    breakdown always reflect everything still standing, since a critical from
    two months ago is no less open today.
    """
    today = today or datetime.now(UTC).date()
    range_key = clean_range(range_key)
    since = _window(range_key, today)

    in_window = [d for d in digests if _in_window(d["started"], since)]
    found = sum(d["total"] for d in in_window)
    fixed_in_window = sum(d["fixed"] for d in in_window)

    open_counts = dict.fromkeys(SEVERITIES, 0)
    for digest in digests:
        for severity in SEVERITIES:
            open_counts[severity] += digest["open"].get(severity, 0)
    open_total = sum(open_counts.values())
    closed = sum(d["fixed"] for d in digests)
    resolvable = closed + open_total

    return {
        "range": range_key,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "security_score": security_score(open_counts),
        "open_issues": open_total,
        "open_by_severity": open_counts,
        "issues_found": found,
        "issues_fixed": fixed_in_window,
        # None rather than 0 when nothing is resolvable: the UI shows a dash,
        # so an instance with no findings does not read as a 0% fix rate.
        "fix_rate": round(100.0 * closed / resolvable, 1) if resolvable else None,
        "scans": len(in_window),
        "scans_total": len(digests),
        "series": _series(digests, since, today),
        "activity": _activity(digests, today),
    }
