"""Turning a CVE into a 1-day hunt in the research lab, with one click.

The lab already knows how to clone a repository, deploy it, check out a
commit and its parent, and set agents on the diff. OSV supplies the missing
link -- for open-source vulnerabilities it publishes the commit that fixed the
thing -- and this module runs the whole chain from there without asking:

1. find or create the lab project for the fix's repository, and wait for it
   to clone;
2. if the project has no working deployment, have the setup agent build one
   for the vulnerable commit (and carry on source-only if it cannot);
3. launch the 1-day: agents reproduce the bug on the vulnerable build, write
   the proof-of-concept, then try it against the patched one.

Each hunt's progress is written to ``<data>/.web/cves/hunts/<CVE>.json``, so
the page can follow it and a second click finds the one already running.

Nothing here invents a target. A CVE with no known fixing commit has nothing
for the lab to diff, and the answer is that there is no 1-day to build.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.interface.web.cves import NotFoundError, clean_cve
from strix.interface.web.lab_projects import LabError, same_repo


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from strix.interface.web.cves import CveTracker
    from strix.interface.web.lab import Lab


logger = logging.getLogger(__name__)

CLONE_TIMEOUT = 30 * 60
SETUP_TIMEOUT = 45 * 60
POLL = 2.0

STAGES = ("queued", "cloning", "deploying", "launching", "running")

AUTO_INSTRUCTION = (
    "This hunt was started from the CVE tracker and runs unattended: nobody will answer "
    "questions. What it is for is a production-grade exploit -- one somebody can take to an "
    "engagement and run against their own vulnerable installation -- not a transcript of what "
    "you did here. Reproduce the vulnerability against the VULNERABLE build, then write it up "
    "as a tool: the target as an argument, nothing of this lab in it, timeouts and a real "
    "command line, and an answer it works out for itself. Record the exact request and response "
    "that prove impact, run the same exploit against the PATCHED build and report whether the "
    "fix holds, and finish with the affected versions it works on and the conditions the target "
    "has to meet. If the application could not be deployed, build the proof from the source "
    "instead: a harness or unit test that triggers the bug at the vulnerable commit and not at "
    "the fix, runnable against any checkout of those versions."
)


def plan(tracker: CveTracker, cve: str) -> dict[str, Any]:
    """What a 1-day on this CVE would be, without starting anything."""
    detail = tracker.detail(cve, with_osv=True)
    one_day = detail.get("one_day")
    if not one_day:
        msg = (
            f"{detail.get('cve') or cve} has no public fixing commit, so there is no diff to "
            "hunt. That is usual for closed-source products."
        )
        raise NotFoundError(msg)
    osv = detail.get("osv") or {}
    return {
        "cve": detail.get("cve") or cve,
        "repo": one_day["repo"],
        "fix": one_day["fix"],
        "advisory": one_day["advisory"],
        "aliases": [a for a in osv.get("aliases") or [] if a != one_day["advisory"]],
        "cwes": list(detail.get("weaknesses") or []),
        "summary": str(detail.get("description") or "")[:600],
        "details": str(osv.get("details") or "")[:3000],
        "severity": str(detail.get("severity") or "unknown"),
        "alternatives": one_day["alternatives"],
    }


def project_for(lab: Lab, repo_url: str) -> dict[str, Any] | None:
    """An existing lab project for this repository, if there already is one."""
    for project in lab.projects.all():
        if same_repo(str(project.get("repo_url") or ""), repo_url):
            return project
    return None


def ensure_project(lab: Lab, repo: str) -> tuple[dict[str, Any], bool]:
    project = project_for(lab, repo)
    if project is not None:
        return project, False
    name = repo.rstrip("/").rsplit("/", 1)[-1]
    return lab.projects.create({"repo_url": repo, "name": name}), True


def needs_deploy(project: dict[str, Any]) -> bool:
    """Whether the setup agent should build a deployment first.

    A hand-written compose file or image is the operator's choice and is used
    as it is; an AI recipe counts only once it has been seen to work.
    """
    deploy = project.get("deploy") or {}
    mode = deploy.get("mode") or "none"
    if mode in {"compose", "image"}:
        return False
    if mode == "auto":
        return not (deploy.get("recipe") or {}).get("verified")
    return True


def advisory_of(wanted: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": wanted["advisory"],
        "aliases": [wanted["cve"], *wanted.get("aliases", [])],
        "cwes": wanted.get("cwes", []),
        "summary": wanted["summary"],
        "details": wanted.get("details", ""),
    }


class Hunts:
    """Fully automatic 1-day hunts, one background thread per CVE."""

    def __init__(
        self,
        data_dir: Path,
        lab: Lab,
        tracker: CveTracker,
        *,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.dir = data_dir / ".web" / "cves" / "hunts"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lab = lab
        self.tracker = tracker
        self._sleep = sleep
        self._lock = threading.Lock()
        self._threads: dict[str, threading.Thread] = {}

    # -- state on disk ---------------------------------------------------------

    def _path(self, cve: str) -> Path:
        return self.dir / f"{cve}.json"

    def get(self, raw: Any) -> dict[str, Any] | None:
        cve = clean_cve(raw)
        try:
            hunt: dict[str, Any] = json.loads(self._path(cve).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if hunt.get("state") == "working" and cve not in self._threads:
            # The server restarted under it.
            hunt["state"] = "failed"
            hunt["error"] = "The server restarted while this hunt was being set up. Start it again."
        return hunt

    def _save(self, hunt: dict[str, Any], **changes: Any) -> dict[str, Any]:
        hunt.update(changes)
        hunt["updated_at"] = datetime.now(UTC).isoformat(timespec="seconds")
        path = self._path(hunt["cve"])
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(hunt, indent=1), encoding="utf-8")
        tmp.replace(path)
        return hunt

    def _note(self, hunt: dict[str, Any], text: str) -> None:
        notes = list(hunt.get("notes") or [])
        notes.append({"at": datetime.now(UTC).isoformat(timespec="seconds"), "text": text})
        self._save(hunt, notes=notes[-30:])

    # -- starting --------------------------------------------------------------

    def start(self, raw: Any) -> dict[str, Any]:
        """Start the hunt, or return the one already under way."""
        cve = clean_cve(raw)
        with self._lock:
            existing = self.get(cve)
            if existing and existing.get("state") == "working":
                return existing
            wanted = plan(self.tracker, cve)  # raises NotFoundError: no fix commit
            hunt = self._save(
                {
                    "cve": cve,
                    "state": "working",
                    "stage": "queued",
                    "repo": wanted["repo"],
                    "fix": wanted["fix"],
                    "advisory": wanted["advisory"],
                    "started_at": datetime.now(UTC).isoformat(timespec="seconds"),
                    "run": None,
                    "project_id": None,
                    "deployed": None,
                    "error": None,
                    "notes": [],
                }
            )
            thread = threading.Thread(
                target=self._run, args=(hunt, wanted), name=f"hunt-{cve}", daemon=True
            )
            self._threads[cve] = thread
            thread.start()
            return hunt

    def wait(self, raw: Any, timeout: float | None = None) -> None:
        thread = self._threads.get(clean_cve(raw))
        if thread is not None:
            thread.join(timeout)

    # -- the pipeline ----------------------------------------------------------

    def _run(self, hunt: dict[str, Any], wanted: dict[str, Any]) -> None:
        try:
            self._pipeline(hunt, wanted)
        except (LabError, NotFoundError, ValueError, OSError) as exc:
            self._save(hunt, state="failed", error=str(exc)[:600])
        except Exception as exc:
            logger.exception("1-day hunt for %s failed", hunt["cve"])
            self._save(hunt, state="failed", error=f"Unexpected error: {exc}"[:600])
        finally:
            self._threads.pop(hunt["cve"], None)

    def _pipeline(self, hunt: dict[str, Any], wanted: dict[str, Any]) -> None:
        project, created = ensure_project(self.lab, wanted["repo"])
        pid = project["id"]
        self._save(hunt, stage="cloning", project_id=pid, project_name=project.get("name"))
        verb = "Cloning" if created else "Using the lab project for"
        self._note(hunt, f"{verb} {wanted['repo']}")
        if project.get("state") == "error":
            # An earlier clone failed; one more try before giving up.
            self.lab.projects.reclone(pid)
        project = self._until_cloned(pid)

        try:
            fix = self.lab.projects.resolve(pid, wanted["fix"])
        except LabError:
            # A clone made before the fix landed: bring it up to date.
            self._note(hunt, "Fetching the repository: the fix is newer than the clone.")
            self.lab.projects.fetch(pid)
            fix = self.lab.projects.resolve(pid, wanted["fix"])
        # The version to deploy is the one the fix has not reached, which is
        # not always the named commit's parent: see Projects.one_day_refs.
        refs = self.lab.projects.one_day_refs(
            pid, fix, advisory_ids=[wanted["cve"], wanted["advisory"], *wanted.get("aliases", [])]
        )
        fix, vulnerable = refs["fix"], refs["vulnerable"]
        if refs["note"]:
            self._note(hunt, refs["note"])

        self._save(hunt, stage="deploying", fix=fix, vulnerable=vulnerable)
        deployed = self._deploy(hunt, project, vulnerable)
        self._save(hunt, deployed=deployed)

        self._save(hunt, stage="launching")
        run = self.lab.launch_one_day(
            pid,
            {
                "fix": fix,
                "advisory": advisory_of(wanted),
                "reproduce": True,
                "instruction": AUTO_INSTRUCTION,
            },
        )
        self._note(hunt, f"Agents started: {run}")
        self._save(hunt, stage="running", state="running", run=run)

    def _until_cloned(self, pid: str) -> dict[str, Any]:
        deadline = time.monotonic() + CLONE_TIMEOUT
        while True:
            project = self.lab.projects.require(pid)
            state = str(project.get("state") or "")
            if state == "ready":
                return project
            if state not in {"cloning", "pending", "fetching", ""}:
                raise LabError(str(project.get("error") or f"The clone stopped ({state})."))
            if time.monotonic() > deadline:
                raise LabError("The repository took more than 30 minutes to clone.")
            self._sleep(POLL)

    def _deploy(self, hunt: dict[str, Any], project: dict[str, Any], vulnerable: str) -> bool:
        """A working deployment for the hunt, or ``False`` to hunt from source."""
        pid = project["id"]
        if not needs_deploy(project):
            self._note(hunt, "Using the project's existing deployment.")
            return True
        self._note(hunt, "The setup agent is working out how to run the vulnerable build.")
        try:
            self.lab.setup.start(pid, {"ref": vulnerable})
        except LabError as exc:
            if "already working" not in str(exc):
                return self._source_only(hunt, pid, str(exc))
        deadline = time.monotonic() + SETUP_TIMEOUT
        while True:
            status = self.lab.setup.status(pid)
            if status.get("state") == "done":
                self._note(hunt, "Deployed. The agents get a live vulnerable and patched build.")
                return True
            if status.get("state") == "failed":
                return self._source_only(hunt, pid, str(status.get("error") or "it failed"))
            if time.monotonic() > deadline:
                self.lab.setup.stop(pid)
                return self._source_only(hunt, pid, "it ran for more than 45 minutes")
            self._sleep(POLL)

    def _source_only(self, hunt: dict[str, Any], pid: str, why: str) -> bool:
        # A half-made recipe would make launch_one_day refuse; clear it so the
        # hunt goes on against the source alone.
        self.lab.projects.set_config(pid, {"deploy": {"mode": "none"}})
        self._note(hunt, f"Could not deploy ({why[:300]}). Hunting from the source instead.")
        return False


__all__ = ["Hunts", "advisory_of", "ensure_project", "needs_deploy", "plan", "project_for"]
