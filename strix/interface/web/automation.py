"""What the lab may start by itself, and how much of it at once.

Two settings, kept on the server:

- **A cap on lab runs started by the lab itself.** The commit watch, the
  timers and auto-approved suggestions all start scans; on local models the
  money is free but the GPU is not, and four deep hunts at once make each of
  them slower than one. When the cap is reached they wait for the next pass.
  Runs the operator starts, and the verifier a hunt starts for its own
  findings, are never held back by it.

- **Auto-approval of suggestions, per kind, off by default.** The operator
  approves suggestions by hand unless they say otherwise; when they do, the
  scout's best candidates above a score are approved on their own, at most so
  many a day, and only while the monthly limit (if any) and the cap allow.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

KINDS = ("one_day", "zero_day")
DEFAULTS: dict[str, Any] = {
    # 0 means no cap.
    "max_auto_runs": 2,
    "auto_approve": {
        "one_day": {"enabled": False, "min_score": 80, "per_day": 1, "kev_only": True},
        "zero_day": {"enabled": False, "min_score": 60, "per_day": 1, "kev_only": False},
    },
}
TICK_SECONDS = 600
_HISTORY = 100


def _now() -> datetime:
    return datetime.now(UTC)


def _int(raw: Any, low: int, high: int, what: str) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{what} must be a whole number.") from None
    if not low <= value <= high:
        raise ValueError(f"{what} must be between {low} and {high}.")
    return value


class Automation:
    """The settings, the cap, and the loop that auto-approves."""

    def __init__(self, state: Any) -> None:
        self.state = state
        self.path: Path = state.data_dir / ".web" / "automation.json"
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- settings -------------------------------------------------------------------

    def _raw(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return raw if isinstance(raw, dict) else {}

    def read(self) -> dict[str, Any]:
        raw = self._raw()
        held = raw.get("auto_approve")
        approve: dict[str, Any] = held if isinstance(held, dict) else {}
        return {
            "max_auto_runs": int(raw.get("max_auto_runs", DEFAULTS["max_auto_runs"]) or 0),
            "auto_approve": {
                kind: {**DEFAULTS["auto_approve"][kind], **(approve.get(kind) or {})}
                for kind in KINDS
            },
        }

    def public(self) -> dict[str, Any]:
        settings = self.read()
        running = self.running()
        return {
            **settings,
            "running": len(running),
            "history": list(self._raw().get("history") or [])[-20:][::-1],
            "approved_today": {kind: self._today(kind) for kind in KINDS},
        }

    def update(self, changes: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            raw = self._raw()
            settings = self.read()
            if "max_auto_runs" in changes:
                settings["max_auto_runs"] = _int(
                    changes["max_auto_runs"], 0, 32, "The number of runs at once"
                )
            for kind, given in (changes.get("auto_approve") or {}).items():
                if kind not in KINDS or not isinstance(given, dict):
                    continue
                rule = settings["auto_approve"][kind]
                if "enabled" in given:
                    rule["enabled"] = given["enabled"] is True
                if "kev_only" in given:
                    rule["kev_only"] = given["kev_only"] is True
                if "min_score" in given:
                    rule["min_score"] = _int(given["min_score"], 0, 500, "The score")
                if "per_day" in given:
                    rule["per_day"] = _int(given["per_day"], 1, 50, "The number a day")
            raw.update(settings)
            self._write(raw)
        return self.public()

    def _write(self, raw: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(raw, indent=1), encoding="utf-8")
        tmp.replace(self.path)

    # -- the cap ----------------------------------------------------------------------

    def running(self) -> list[str]:
        """Lab runs that are alive now, whoever started them."""
        jobs = self.state.jobs
        names = []
        for name in jobs.active_jobs():
            request = (jobs.read_job(name) or {}).get("request") or {}
            if request.get("lab"):
                names.append(name)
        return names

    def capacity_blocked(self) -> str:
        """Why the lab may not start one more run by itself now, or empty."""
        cap = self.read()["max_auto_runs"]
        if cap <= 0:
            return ""
        running = self.running()
        if len(running) >= cap:
            return f"{len(running)} lab run(s) already going; the cap is {cap} at once"
        return ""

    # -- auto-approval ------------------------------------------------------------------

    def _today(self, kind: str) -> int:
        today = _now().date().isoformat()
        return sum(
            1
            for entry in self._raw().get("history") or []
            if entry.get("kind") == kind
            and str(entry.get("at") or "").startswith(today)
            and entry.get("ok")
        )

    def _remember(self, entry: dict[str, Any]) -> None:
        with self._lock:
            raw = self._raw()
            history = list(raw.get("history") or [])
            history.append(entry)
            raw["history"] = history[-_HISTORY:]
            self._write(raw)

    def _blocked(self) -> str:
        limit = getattr(self.state, "limit", None)
        ledger = getattr(self.state, "ledger", None)
        if limit is not None and ledger is not None:
            reason = str(limit.check(ledger) or "")
            if reason:
                return reason
        return self.capacity_blocked()

    def tick(self) -> list[dict[str, Any]]:
        """Approve what the rules allow. Returns what was started (or tried)."""
        settings = self.read()["auto_approve"]
        if not any(rule["enabled"] for rule in settings.values()):
            return []
        targets = self.state.scout.read()
        # Stays on the scout's list until its next refresh: approve it once.
        tried = {str(e.get("id")) for e in self._raw().get("history") or []}
        started: list[dict[str, Any]] = []
        for kind in KINDS:
            rule = settings[kind]
            if not rule["enabled"]:
                continue
            room = int(rule["per_day"]) - self._today(kind)
            for candidate in targets.get(kind) or []:
                if room <= 0:
                    break
                if str(candidate.get("id")) in tried:
                    continue
                if float(candidate.get("score") or 0) < float(rule["min_score"]):
                    continue
                if rule.get("kev_only") and kind == "one_day" and not candidate.get("kev"):
                    continue
                blocked = self._blocked()
                if blocked:
                    logger.info("automation: not approving now: %s", blocked)
                    return started
                entry = self._approve(kind, candidate)
                started.append(entry)
                if entry["ok"]:
                    room -= 1
        return started

    def _approve(self, kind: str, candidate: dict[str, Any]) -> dict[str, Any]:
        what = str(candidate.get("cve") or candidate.get("name") or candidate.get("repo") or "")
        entry: dict[str, Any] = {
            "at": _now().isoformat(timespec="seconds"),
            "kind": kind,
            "id": candidate.get("id"),
            "what": what,
            "score": candidate.get("score"),
        }
        try:
            result = self.state.approve_candidate(candidate)
        except Exception as exc:  # noqa: BLE001 - logged and shown, never fatal
            entry.update(ok=False, error=str(exc)[:300])
            # Not offered again by the scout: a failure is a "hunted" CVE for
            # a week (see WebState._hunted), and a failed 0-day is dismissed.
            if kind == "zero_day":
                self.state.scout.dismiss(str(candidate.get("id") or ""))
        else:
            entry.update(ok=True, **result)
            logger.info("automation: approved %s %s", kind, what)
        self._remember(entry)
        return entry

    # -- the loop -----------------------------------------------------------------------

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="automation", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(TICK_SECONDS):
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - the loop must outlive one bad pass
                logger.warning("automation: pass failed", exc_info=True)


__all__ = ["DEFAULTS", "KINDS", "Automation"]
