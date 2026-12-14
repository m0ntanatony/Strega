"""A 0-day hunt run as phases instead of one shot.

One agent told "find unknown vulnerabilities in this project" has to map the
code, pick where to look, look there, and prove what it finds, all inside one
budget and one context. On anything the size of a real application that is a
lottery: the map eats the budget, or the review goes deep in the first place
it looks and never sees the rest.

A campaign splits the same work the way a team would:

1. **map** -- one cheap run that inventories the attack surface and records a
   coverage entry per surface. It exploits nothing.
2. **review** -- several runs in parallel, each owning one area from that
   inventory, reviewing backwards from the sinks in it and proving what it
   finds on the instance.
3. **verify** -- one run that re-runs the exploits the review runs wrote and
   says which of them actually reproduce.

The campaign belongs to the server, not to the tab that started it: it is a
record on disk and a thread, it survives a restart (:meth:`Campaigns.resume`),
and it can be stopped (:meth:`Campaigns.stop`). That is the same shape as the
CVE hunts in :mod:`cve_lab`, for the same reason -- the work outlives the
page.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.interface.web.lab_memory import OPEN_OUTCOMES
from strix.interface.web.lab_projects import LabError


if TYPE_CHECKING:
    from pathlib import Path

    from strix.interface.web.jobs import JobManager
    from strix.interface.web.lab import Lab

logger = logging.getLogger(__name__)

PHASES = ("map", "review", "verify")
#: How many review runs may be in flight at once, by default.
DEFAULT_PARALLEL = 3
MAX_PARALLEL = 8
MAX_AREAS = 8
POLL_SECONDS = 5.0
#: A phase that never ends would hold a lab forever.
PHASE_HOURS = 12

#: When the map run records nothing usable, review these anyway. They are the
#: classes that carry most unknown bugs in web applications, and a run with a
#: named area beats one told to look everywhere.
FALLBACK_AREAS = (
    (
        "Unauthenticated surface",
        "Login, registration, password reset, OAuth/SSO callbacks, invitations, public share "
        "links, webhook receivers, health and debug endpoints, static file serving. Everything "
        "reachable with no session at all.",
    ),
    (
        "Authorization and tenancy",
        "Object lookups by id without an ownership check, role checks enforced in the UI only, "
        "cross-tenant and cross-org access, mass assignment of privileged fields, admin-only "
        "actions reachable by a normal user, state machines driven out of order.",
    ),
    (
        "Injection sinks",
        "Shell and exec, raw SQL and ORM raw fragments, template rendering, eval-like dynamic "
        "code, LDAP and XPath, NoSQL operators, and anything that builds a command or query "
        "from request data.",
    ),
    (
        "File handling",
        "Uploads, archive extraction (zip-slip), path joins on user input, import/export, "
        "temporary files, image and document processing, anything that writes to or reads from "
        "a path the request influences.",
    ),
    (
        "Outbound requests and parsers",
        "URL fetchers (SSRF), webhooks, link previews, PDF and screenshot generators, XML "
        "parsers (XXE), deserializers (pickle, YAML, Java/PHP/.NET), redirect handling.",
    ),
)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _parallel() -> int:
    raw = os.environ.get("STRIX_WEB_LAB_PARALLEL", "").strip()
    try:
        value = int(raw) if raw else DEFAULT_PARALLEL
    except ValueError:
        value = DEFAULT_PARALLEL
    return max(1, min(MAX_PARALLEL, value))


class StoppedError(Exception):
    """The operator stopped this campaign."""


class Campaigns:
    """Phased 0-day hunts, owned by the server."""

    def __init__(self, data_dir: Path, lab: Lab, jobs: JobManager) -> None:
        self.dir = data_dir / ".web" / "lab" / "campaigns"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lab = lab
        self.jobs = jobs
        self._io = threading.Lock()
        self._stops: dict[str, threading.Event] = {}
        self._threads: dict[str, threading.Thread] = {}

    # -- records -----------------------------------------------------------------

    def _path(self, campaign_id: str) -> Path:
        return self.dir / f"{campaign_id}.json"

    def get(self, campaign_id: str) -> dict[str, Any] | None:
        try:
            data = json.loads(self._path(campaign_id).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def all(self) -> list[dict[str, Any]]:
        found = [c for path in sorted(self.dir.glob("*.json")) if (c := self.get(path.stem))]
        return sorted(found, key=lambda c: str(c.get("created_at") or ""), reverse=True)

    def active(self) -> list[dict[str, Any]]:
        return [c for c in self.all() if c.get("state") == "working"]

    def _save(self, campaign: dict[str, Any], **changes: Any) -> dict[str, Any]:
        if changes.get("phase") and changes["phase"] != campaign.get("phase"):
            changes["phase_at"] = _now()
        campaign.update(changes)
        campaign["updated_at"] = _now()
        path = self._path(campaign["id"])
        with self._io:
            tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
            tmp.write_text(json.dumps(campaign, indent=1), encoding="utf-8")
            tmp.replace(path)
        return campaign

    # -- running -----------------------------------------------------------------

    def start(self, project_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Record a campaign and start working on it."""
        project = self.lab.projects.require(project_id)
        ref = str(body.get("ref") or "").strip() or self.lab.default_target(project_id, project)
        sha = self.lab.projects.resolve(project_id, ref)
        budget = body.get("max_budget_usd")
        campaign = {
            "id": f"c{uuid.uuid4().hex[:10]}",
            "project": project_id,
            "project_name": project["name"],
            "ref": ref,
            "sha": sha,
            "focus": str(body.get("focus") or "")[:4000],
            "parallel": max(1, min(MAX_PARALLEL, int(body.get("parallel") or _parallel()))),
            "budget": budget,
            "state": "working",
            "phase": "map",
            "note": "",
            "runs": [],
            "areas": [],
            "created_at": _now(),
        }
        self._save(campaign)
        self._spawn(campaign["id"])
        return campaign

    def resume(self) -> list[str]:
        """Pick up campaigns that were working when the server stopped."""
        resumed = []
        for campaign in self.active():
            if campaign["id"] in self._threads:
                continue
            resumed.append(campaign["id"])
            self._spawn(campaign["id"])
        return resumed

    def _spawn(self, campaign_id: str) -> None:
        self._stops[campaign_id] = threading.Event()
        thread = threading.Thread(
            target=self._work, args=(campaign_id,), name=f"campaign-{campaign_id}", daemon=True
        )
        self._threads[campaign_id] = thread
        thread.start()

    def stop(self, campaign_id: str) -> dict[str, Any]:
        """Stop a campaign and every run it has in flight."""
        campaign = self.get(campaign_id)
        if campaign is None:
            raise LabError("No such campaign.")
        event = self._stops.get(campaign_id)
        if event is not None:
            event.set()
        for run in campaign.get("runs") or []:
            if self.jobs.is_active(run["name"]):
                try:
                    self.jobs.stop(run["name"])
                except Exception:  # noqa: BLE001 - a run that will not stop is not fatal here
                    logger.info("could not stop %s", run["name"], exc_info=True)
        live = self._threads.get(campaign_id)
        if live is None or not live.is_alive():
            return self._save(campaign, state="stopped", note="Stopped.")
        return campaign

    def _check(self, campaign_id: str) -> None:
        event = self._stops.get(campaign_id)
        if event is not None and event.is_set():
            raise StoppedError

    # -- the phases ----------------------------------------------------------------

    def _work(self, campaign_id: str) -> None:
        campaign = self.get(campaign_id)
        if campaign is None:
            return
        try:
            if campaign.get("phase") == "map":
                self._map(campaign)
            if campaign.get("phase") == "review":
                self._review(campaign)
            if campaign.get("phase") == "verify":
                self._verify(campaign)
            self._save(campaign, state="done", phase="done")
        except StoppedError:
            self._save(campaign, state="stopped", note="Stopped.")
        except (LabError, OSError) as exc:
            self._save(campaign, state="failed", note=str(exc))
        except Exception as exc:
            logger.exception("campaign %s failed", campaign_id)
            self._save(campaign, state="failed", note=f"unexpected error: {exc}")
        finally:
            self._threads.pop(campaign_id, None)

    def _map(self, campaign: dict[str, Any]) -> None:
        self._check(campaign["id"])
        existing = [r for r in campaign["runs"] if r["phase"] == "map"]
        run = (
            existing[0]["name"]
            if existing
            else self._launch(campaign, "map", "", campaign["focus"])
        )
        self._wait(campaign, [run])
        areas = self._areas(campaign, run)
        self._save(campaign, areas=areas, phase="review")

    def _review(self, campaign: dict[str, Any]) -> None:
        done = {r["area"] for r in campaign["runs"] if r["phase"] == "review"}
        waiting = [r["name"] for r in campaign["runs"] if r["phase"] == "review"]
        for area in campaign["areas"]:
            self._check(campaign["id"])
            if area["name"] in done:
                continue
            while len([n for n in waiting if self.jobs.is_active(n)]) >= campaign["parallel"]:
                self._check(campaign["id"])
                threading.Event().wait(POLL_SECONDS)
            focus = f"{area['name']}\n\n{area['detail']}"
            if campaign["focus"]:
                focus += f"\n\nThe operator also asked for: {campaign['focus']}"
            waiting.append(self._launch(campaign, "review", area["name"], focus))
        self._wait(campaign, waiting)
        self._save(campaign, phase="verify")

    def _verify(self, campaign: dict[str, Any]) -> None:
        """Nothing to do here when the review runs found nothing worth checking.

        A review run that reports a finding is verified by the lab itself when
        it exits (:meth:`Lab._verify_after`), while its app is still up, so a
        campaign does not start a second verifier of its own. This phase waits
        for those checks to finish, so that the campaign is not called done
        while its findings are still unverified.
        """
        self._check(campaign["id"])
        verifiers = [
            name
            for name in self.lab.project_users(campaign["project"])
            if self._is_verifier_of(campaign, name)
        ]
        for name in verifiers:
            campaign["runs"].append({"name": name, "phase": "verify", "area": ""})
        self._save(campaign, runs=campaign["runs"])
        self._wait(campaign, verifiers)

    def _is_verifier_of(self, campaign: dict[str, Any], name: str) -> bool:
        lab = ((self.jobs.read_job(name) or {}).get("request") or {}).get("lab") or {}
        ours = {r["name"] for r in campaign["runs"]}
        return lab.get("phase") == "verify" and str(lab.get("verify_of") or "") in ours

    # -- the parts that touch runs ----------------------------------------------------

    def _launch(self, campaign: dict[str, Any], phase: str, area: str, focus: str) -> str:
        body: dict[str, Any] = {
            "ref": campaign["sha"],
            "phase": phase,
            "focus": focus,
            "max_budget_usd": campaign["budget"],
            "title": f"{phase} · {campaign['project_name']} · {area or campaign['ref']}",
        }
        name = self.lab.launch_zero_day(campaign["project"], body)
        campaign["runs"].append({"name": name, "phase": phase, "area": area, "at": _now()})
        self._save(campaign, runs=campaign["runs"])
        return name

    def _wait(self, campaign: dict[str, Any], runs: list[str]) -> None:
        """Block until these runs are finished, the operator stops us, or it is hopeless."""
        deadline = threading.Event()
        waited = 0.0
        while any(self.jobs.is_active(name) for name in runs):
            self._check(campaign["id"])
            deadline.wait(POLL_SECONDS)
            waited += POLL_SECONDS
            if waited > PHASE_HOURS * 3600:
                raise LabError(f"the {campaign['phase']} phase ran for over {PHASE_HOURS} hours")

    def _areas(self, campaign: dict[str, Any], run: str) -> list[dict[str, str]]:
        """Turn what the map run inventoried into areas for the review runs.

        Grouped by the risk the surface was recorded under, because that is
        what a reviewer needs in one context: every place archives are
        extracted, not one route from each of six subsystems.
        """
        from strix.interface.web.lab_memory import _coverage_of  # noqa: PLC0415 - avoids a cycle

        grouped: dict[str, list[str]] = {}
        for entry in _coverage_of(self.jobs.runs_dir / run):
            if entry["outcome"] and entry["outcome"] not in OPEN_OUTCOMES:
                continue  # already closed by the map run
            key = entry["risk_area"] or "Unsorted"
            grouped.setdefault(key, []).append(
                f"{entry['surface']}" + (f" -- {entry['evidence']}" if entry["evidence"] else "")
            )
        areas = [
            {
                "name": risk,
                "detail": "Surfaces the mapping run recorded under this risk:\n"
                + "\n".join(f"- {s}" for s in surfaces[:40]),
            }
            for risk, surfaces in sorted(grouped.items(), key=lambda kv: -len(kv[1]))
        ][:MAX_AREAS]
        if areas:
            return areas
        logger.info(
            "campaign %s: the map run recorded nothing; using the standard areas", campaign["id"]
        )
        return [{"name": name, "detail": detail} for name, detail in FALLBACK_AREAS]


__all__ = ["FALLBACK_AREAS", "PHASES", "Campaigns"]
