"""What the instance has spent, and the one limit that caps it.

Every run writes its own ``llm_usage`` into ``runs/<name>/run.json`` (cost and
token counts), and the web server keeps the launch request in
``.web/jobs/<name>.json``. Between them, each run can be attributed to one of
the three modes without any new bookkeeping:

- **active** -- a scan the operator started by hand.
- **zero_day** -- a 0-lab hunt or any phase of a campaign.
- **one_day** -- reproducing a published CVE, and the diff reviews the watcher
  starts when a silent fix lands.

This matters because the lab can start work while nobody is watching. Before
this module the per-project daily cap in ``lab_watch`` only saw the runs the
commit watcher logged itself: a scheduled campaign's map, review and verify
runs spent whatever they liked. Reading the run records directly counts every
run exactly once, whoever started it, so one monthly limit can cover the lot.

The limit may be set in dollars or in tokens. On a subscription the dollar cost
of a run reads near zero, and tokens are the only honest unit; on a metered API
key the opposite is true. Nothing in the lab starts while the limit is reached,
and nothing starts at all while no limit is set -- an instance that runs
unattended should not be able to spend without being told how much.
"""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_record_path


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

ACTIVE = "active"
ZERO_DAY = "zero_day"
ONE_DAY = "one_day"
MODES = (ACTIVE, ZERO_DAY, ONE_DAY)

USD = "usd"
TOKENS = "tokens"
UNITS = (USD, TOKENS)

#: Lab run kinds that belong to each mode. A kind nobody lists is counted as a
#: 0-day hunt, which is the expensive side: an unknown kind is never free.
_ONE_DAY_KINDS = frozenset({"one_day", "watch_diff", "advisory", "silent_fix"})
_ACTIVE_KINDS = frozenset({"active", "scan"})

_MAX_RUNS = 20_000


def mode_of(request: dict[str, Any] | None) -> str:
    """Which mode a run belongs to, from its stored launch request."""
    lab = (request or {}).get("lab")
    if not isinstance(lab, dict):
        return ACTIVE
    kind = str(lab.get("kind") or "").strip()
    if kind in _ACTIVE_KINDS:
        return ACTIVE
    if kind in _ONE_DAY_KINDS:
        return ONE_DAY
    return ZERO_DAY


def _as_float(value: Any) -> float:
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError):
        return 0.0


def _as_int(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _tokens(usage: dict[str, Any]) -> int:
    """Total tokens, however the engine's serializer spelled them."""
    total = _as_int(usage.get("total_tokens"))
    if total:
        return total
    return _as_int(usage.get("input_tokens")) + _as_int(usage.get("output_tokens"))


def _parse_time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


@dataclass
class Entry:
    """One run's share of the bill."""

    name: str
    mode: str
    project: str
    started: datetime | None
    cost: float
    tokens: int
    running: bool


@dataclass
class Total:
    cost: float = 0.0
    tokens: int = 0
    runs: int = 0

    def add(self, entry: Entry) -> None:
        self.cost += entry.cost
        self.tokens += entry.tokens
        self.runs += 1

    def amount(self, unit: str) -> float:
        return self.tokens if unit == TOKENS else self.cost

    def as_dict(self) -> dict[str, Any]:
        return {"cost": round(self.cost, 4), "tokens": self.tokens, "runs": self.runs}


@dataclass
class Tally:
    """What was spent in a window, in total and by mode."""

    total: Total = field(default_factory=Total)
    by_mode: dict[str, Total] = field(default_factory=lambda: {m: Total() for m in MODES})

    def add(self, entry: Entry) -> None:
        self.total.add(entry)
        self.by_mode.setdefault(entry.mode, Total()).add(entry)

    def as_dict(self) -> dict[str, Any]:
        return {
            **self.total.as_dict(),
            "by_mode": {mode: tally.as_dict() for mode, tally in self.by_mode.items()},
        }


class Ledger:
    """Reads what every run cost, straight from the run records."""

    def __init__(self, jobs: Any) -> None:
        self.jobs = jobs

    def entries(self) -> list[Entry]:
        out: list[Entry] = []
        try:
            paths = sorted(self.jobs.jobs_dir.glob("*.json"))
        except OSError:
            return out
        for path in paths[:_MAX_RUNS]:
            entry = self._entry(path.stem)
            if entry is not None:
                out.append(entry)
        return out

    def _entry(self, name: str) -> Entry | None:
        job = self.jobs.read_job(name)
        if not isinstance(job, dict):
            return None
        request = job.get("request") if isinstance(job.get("request"), dict) else None
        usage = self._usage(name)
        lab = (request or {}).get("lab")
        return Entry(
            name=name,
            mode=mode_of(request),
            project=str((lab or {}).get("project") or "") if isinstance(lab, dict) else "",
            started=_parse_time(job.get("started_at")),
            cost=_as_float(usage.get("cost")),
            tokens=_tokens(usage),
            running=bool(self.jobs.is_active(name)),
        )

    def _usage(self, name: str) -> dict[str, Any]:
        try:
            record = json.loads(
                run_record_path(self.jobs.runs_dir / name).read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            return {}
        usage = record.get("llm_usage")
        return usage if isinstance(usage, dict) else {}

    def tally(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        project: str = "",
        entries: list[Entry] | None = None,
    ) -> Tally:
        out = Tally()
        for entry in entries if entries is not None else self.entries():
            if project and entry.project != project:
                continue
            if since is not None and (entry.started is None or entry.started < since):
                continue
            if until is not None and entry.started is not None and entry.started >= until:
                continue
            out.add(entry)
        return out

    def month_to_date(self, *, now: datetime | None = None, **kwargs: Any) -> Tally:
        moment = now or datetime.now(UTC)
        start = moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        return self.tally(since=start, **kwargs)


class Limit:
    """The one ceiling on what the instance may spend in a calendar month."""

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / ".web" / "limit.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def get(self) -> dict[str, Any] | None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(raw, dict):
            return None
        amount = _as_float(raw.get("amount"))
        unit = str(raw.get("unit") or USD)
        if amount <= 0 or unit not in UNITS:
            return None
        return {"amount": amount, "unit": unit}

    def set(self, amount: float | None, unit: str = USD) -> dict[str, Any] | None:
        """Store the limit, or clear it when ``amount`` is None or zero."""
        if unit not in UNITS:
            raise ValueError("A limit is set in usd or in tokens.")
        with self._lock:
            if not amount or amount <= 0:
                self.path.unlink(missing_ok=True)
                return None
            value = {"amount": float(amount), "unit": unit}
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(value, indent=2), encoding="utf-8")
            tmp.replace(self.path)
            return value

    def status(self, ledger: Ledger, *, now: datetime | None = None) -> dict[str, Any]:
        """Where the month stands against the limit."""
        tally = ledger.month_to_date(now=now)
        limit = self.get()
        spent = tally.total.amount(limit["unit"]) if limit else tally.total.cost
        remaining = max(0.0, limit["amount"] - spent) if limit else None
        return {
            "limit": limit,
            "spent": spent,
            "remaining": remaining,
            "reached": bool(limit) and remaining is not None and remaining <= 0,
            "month": tally.as_dict(),
        }

    def check(self, ledger: Ledger, *, now: datetime | None = None) -> str:
        """Empty when lab work may start, otherwise why it may not.

        Active scans are the operator's own decision and are never refused
        here; everything the lab starts on its own goes through this.

        No limit written means no limit. An instance on local models spends
        nothing per token, and refusing to work until somebody types a dollar
        figure made it sit idle from the day it was deployed -- the operator
        had to discover, by its silence, a setting there was no field for.
        A limit is something you add when there is money to protect.
        """
        status = self.status(ledger, now=now)
        if status["limit"] is None:
            return ""
        if status["reached"]:
            unit = status["limit"]["unit"]
            shown = (
                f"${status['spent']:.2f} of ${status['limit']['amount']:.2f}"
                if unit == USD
                else f"{int(status['spent']):,} of {int(status['limit']['amount']):,} tokens"
            )
            return (
                f"This month's limit is reached ({shown}). "
                "Nothing new starts until it is raised."
            )
        return ""


__all__ = [
    "ACTIVE",
    "MODES",
    "ONE_DAY",
    "TOKENS",
    "USD",
    "ZERO_DAY",
    "Entry",
    "Ledger",
    "Limit",
    "Tally",
    "mode_of",
]
