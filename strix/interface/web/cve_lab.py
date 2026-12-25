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
for the lab to diff; if it is a vendor product published as an image, the
1-day runs the vulnerable and fixed tags side by side instead (black-box),
and with neither the answer is that there is no 1-day to build.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import threading
import time
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.interface.web import dist_uploads, lab_docs, vendor_downloads
from strix.interface.web.cves import NotFoundError, clean_cve
from strix.interface.web.lab_projects import PRODUCT, LabError, normalize_image, same_repo
from strix.interface.web.research import Store
from strix.interface.web.research_cve import CveKnowledge


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from strix.interface.web.cves import CveTracker
    from strix.interface.web.lab import Lab


logger = logging.getLogger(__name__)


def _deploy_slots() -> int:
    """How many hunts may have the setup agent building at the same time."""
    raw = os.environ.get("STRIX_WEB_HUNT_DEPLOYS", "").strip()
    try:
        return max(1, min(16, int(raw))) if raw else 2
    except ValueError:
        return 2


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


def vendor_plan(tracker: CveTracker, cve: str) -> dict[str, Any]:
    """A 1-day on a closed-source product: the vendor's image in two versions.

    Only when there is something to run -- an image on Docker Hub from the
    vendor (or an official one) and a published tag inside the affected
    range. The fixed tag is optional: some vendors stop publishing images,
    and reproducing on the vulnerable version is still worth having.
    """
    info = tracker.vendor(cve)
    image = str((info.get("image") or {}).get("name") or "")
    vulnerable = str(info.get("vulnerable") or "")
    downloads = info.get("downloads") or {}
    fixed = str(info.get("fixed") or "")
    if not (image and vulnerable) and (downloads.get("vulnerable") or {}).get("url"):
        # No image to pull, but the vendor's own archives: downloaded, then
        # installed by the setup agent.
        image = ""
        vulnerable = str(downloads["vulnerable"]["version"])
        fixed = str((downloads.get("fixed") or {}).get("version") or "")
    elif not image or not vulnerable:
        why = (
            "no image of it on Docker Hub"
            if not image
            else "no tag of its image falls in the affected range"
        )
        msg = (
            f"{info.get('cve') or cve} has no public fixing commit, {why}, and no download of "
            "it the lab knows how to find. Create the lab project from the vendor panel and add "
            "its versions by hand: an image tag, the vendor's download, its installer script "
            "with the key it needs, or a name and your instructions for it."
        )
        raise NotFoundError(msg)
    else:
        downloads = {}
    detail = tracker.detail(cve)
    return {
        "kind": "vendor",
        "cve": info.get("cve") or cve,
        "image": image,
        "repo": image or str(downloads.get("page") or info.get("product") or ""),
        "downloads": downloads or None,
        "product": str(info.get("product") or ""),
        "vendor": str(info.get("vendor") or ""),
        "vulnerable": vulnerable,
        "fix": fixed,
        "advisory": info.get("cve") or cve,
        "aliases": [],
        "cwes": list(detail.get("weaknesses") or []),
        "summary": str(detail.get("description") or "")[:600],
        "details": "",
        "severity": str(detail.get("severity") or "unknown"),
        "alternatives": [],
    }


def any_plan(tracker: CveTracker, cve: str) -> dict[str, Any]:
    """The source 1-day when there is a fixing commit, else the vendor one."""
    try:
        return plan(tracker, cve)
    except NotFoundError:
        return vendor_plan(tracker, cve)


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


def vendor_project(lab: Lab, tracker: CveTracker, raw: Any) -> dict[str, Any]:
    """A vendor-build lab project for a closed-source CVE, set up from the lookup.

    The image the lookup found (or the one the model named and Docker Hub
    confirmed), and the CVE's two versions and links written into the
    project's install notes, where the setup agent and the operator read them.
    An existing project for the same image is reused, not duplicated.
    """
    info = tracker.vendor(raw)
    if not info.get("product"):
        raise NotFoundError("NVD names no affected product for this CVE.")
    ai = info.get("ai") or {}
    image = str((info.get("image") or {}).get("name") or ai.get("docker_image") or "")
    if not (image and info.get("vulnerable")) and (info.get("downloads") or {}).get("vulnerable"):
        image = ""  # the vendor's downloads, not an image
    wanted = normalize_image(image) if image else ""
    # A product run from the vendor's archives is known by what it is, as
    # there is no image to know it by.
    origin = "" if image else f"{info.get('vendor')}/{info['product']}"
    project = next(
        (
            p
            for p in lab.projects.all()
            if p.get("kind") == PRODUCT
            and (
                (wanted and (p.get("deploy") or {}).get("image") == wanted)
                or (origin and p.get("vendor_product") == origin)
            )
        ),
        None,
    )
    created = project is None
    if project is None:
        name = str(info["product"]).replace("_", " ").title()
        body = {"kind": PRODUCT, "name": name[:80], **({"image": image} if image else {})}
        project = lab.projects.create(body)
        if origin:
            lab.projects.update(project["id"], lambda p: p.update(vendor_product=origin))
    notes = str(project.get("install_notes") or "")
    if info["cve"] not in notes:
        lab.projects.set_notes(project["id"], (notes.rstrip() + "\n\n" + _notes(info)).strip())
    return {"project": project["id"], "created": created}


def _notes(info: dict[str, Any]) -> str:
    ai = info.get("ai") or {}
    lines = [f"## {info['cve']}"]
    if info.get("vulnerable"):
        lines.append(f"- Vulnerable version: {info['vulnerable']}")
    if info.get("fixed"):
        lines.append(f"- First fixed version: {info['fixed']}")
    if info.get("bounds"):
        lines.append(f"- NVD's affected ranges: {'; '.join(info['bounds'])}")
    lines += [f"- {ref['tag']}: {ref['url']}" for ref in info.get("references") or []]
    if (info.get("vulhub") or {}).get("url"):
        lines.append(f"- Vulhub environment: {info['vulhub']['url']}")
    downloads = info.get("downloads") or {}
    for which in ("vulnerable", "fixed"):
        item = downloads.get(which) or {}
        if item.get("url"):
            lines.append(f"- Vendor download, {which} {item['version']}: {item['url']}")
    if downloads.get("notes"):
        lines.append(f"- Installing: {downloads['notes']}")
    for field, label in (("download_page", "Download page"), ("vendor_site", "Vendor site")):
        if ai.get(field):
            lines.append(f"- {label}: {ai[field]}")
    for field, label in (("install", "Installing"), ("licence", "Licence"), ("notes", "Notes")):
        if ai.get(field):
            lines.append(f"- {label} (suggested by the model, check it): {ai[field]}")
    return "\n".join(lines)


class StoppedError(Exception):
    """Raised inside a hunt's thread when the operator stops it."""


class Hunts:
    """Fully automatic 1-day hunts, one background thread per CVE."""

    def __init__(
        self,
        data_dir: Path,
        lab: Lab,
        tracker: CveTracker,
        *,
        sleep: Callable[[float], None] = time.sleep,
        slots: int | None = None,
        knowledge: CveKnowledge | None = None,
    ) -> None:
        self.dir = data_dir / ".web" / "cves" / "hunts"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lab = lab
        self.tracker = tracker
        # What is already published about the CVE: read before the hunt starts.
        self.knowledge = knowledge or CveKnowledge(Store(data_dir))
        self._sleep = sleep
        self._lock = threading.Lock()
        self._threads: dict[str, threading.Thread] = {}
        # Asked to stop, and asked to give up on deploying, per CVE.
        # One writer at a time per hunt file: the pipeline thread saves
        # progress while a request may be stopping the same hunt.
        self._io = threading.Lock()
        self._stops: dict[str, threading.Event] = {}
        self._skips: dict[str, threading.Event] = {}
        # Hunts run side by side, but a deployment builds images and starts
        # containers: too many at once and the machine running the lab, not the
        # hunt, is what gives out.
        self._deploys = threading.BoundedSemaphore(slots or _deploy_slots())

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
            # The server stopped under it and resume() did not pick it up.
            hunt["state"] = "failed"
            hunt["error"] = "The server restarted while this hunt was being set up. Start it again."
        return self._with_progress(hunt)

    def _with_progress(self, hunt: dict[str, Any]) -> dict[str, Any]:
        """The hunt, plus what the setup agent is doing right now.

        A deployment can take half an hour. Without this the card shows a
        spinner on "Deploy vulnerable build" and nothing else, which looks
        exactly like a hunt that has died.
        """
        pid = hunt.get("project_id")
        if hunt.get("stage") != "deploying" or not pid or hunt.get("kind") == "vendor":
            return hunt
        try:
            status = self.lab.setup.status(str(pid))
        except (LabError, OSError, KeyError):
            return hunt
        log = str(status.get("log") or "")
        hunt["setup"] = {
            "state": status.get("state"),
            "attempts": status.get("attempts"),
            "started_at": status.get("started_at"),
            "log": log[-4000:],
        }
        return hunt

    def all(self) -> list[dict[str, Any]]:
        """Every hunt on disk, newest first."""
        found = []
        for path in self.dir.glob("*.json"):
            hunt = self.get(path.stem)
            if hunt:
                found.append(hunt)
        found.sort(key=lambda h: str(h.get("started_at") or ""), reverse=True)
        return found

    def active(self) -> list[dict[str, Any]]:
        """The hunts still going, for a page that was not open when they started."""
        return [h for h in self.all() if h.get("state") in {"working", "running"}]

    def _save(self, hunt: dict[str, Any], **changes: Any) -> dict[str, Any]:
        if "stage" in changes and changes["stage"] != hunt.get("stage"):
            changes["stage_at"] = datetime.now(UTC).isoformat(timespec="seconds")
        hunt.update(changes)
        hunt["updated_at"] = datetime.now(UTC).isoformat(timespec="seconds")
        path = self._path(hunt["cve"])
        with self._io:
            tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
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
            # NotFoundError: no fixing commit, and no vendor image to run either.
            wanted = any_plan(self.tracker, cve)
            hunt = self._save(
                {
                    "cve": cve,
                    "kind": wanted.get("kind") or "source",
                    # A vendor build from the vendor's own archives, not an image.
                    "downloads": bool(wanted.get("downloads")),
                    "state": "working",
                    "stage": "queued",
                    "repo": wanted["repo"],
                    "fix": wanted["fix"],
                    "vulnerable": wanted.get("vulnerable"),
                    "advisory": wanted["advisory"],
                    "started_at": datetime.now(UTC).isoformat(timespec="seconds"),
                    "run": None,
                    "project_id": None,
                    "deployed": None,
                    "error": None,
                    "notes": [],
                }
            )
            self._spawn(hunt, wanted)
            return hunt

    def resume(self) -> list[str]:
        """Pick up the hunts a previous run of the server left in the middle.

        A hunt is work the operator asked for, not a page they had open. The
        browser can be closed, the laptop shut; when the server comes back the
        hunt carries on from the stage it reached.
        """
        resumed = []
        for hunt in sorted(self._on_disk(), key=lambda h: str(h.get("started_at") or "")):
            cve = str(hunt.get("cve") or "")
            if hunt.get("state") != "working" or hunt.get("run") or not cve:
                continue
            with self._lock:
                if cve in self._threads:
                    continue
                self._note(hunt, "The server restarted: picking this hunt up again.")
                self._spawn(hunt, self._wanted(hunt))
            resumed.append(cve)
        if resumed:
            logger.info("resumed %d 1-day hunt(s): %s", len(resumed), ", ".join(resumed))
        return resumed

    def _on_disk(self) -> list[dict[str, Any]]:
        found = []
        for path in self.dir.glob("*.json"):
            try:
                found.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
        return found

    def _wanted(self, hunt: dict[str, Any]) -> dict[str, Any]:
        """What the hunt was started with, asked for again or read back off disk."""
        cve = str(hunt.get("cve") or "")
        vendor = hunt.get("kind") == "vendor"
        try:
            return vendor_plan(self.tracker, cve) if vendor else plan(self.tracker, cve)
        except (NotFoundError, LabError, OSError):
            return {
                "kind": "vendor" if vendor else "source",
                "image": "" if str(hunt.get("repo") or "").startswith("http") else str(
                    hunt.get("repo") or ""
                ),
                "vulnerable": str(hunt.get("vulnerable") or ""),
                "cve": cve,
                "repo": str(hunt.get("repo") or ""),
                "fix": str(hunt.get("fix") or ""),
                "advisory": str(hunt.get("advisory") or cve),
                "aliases": [],
                "cwes": [],
                "summary": "",
                "details": "",
                "severity": "unknown",
                "alternatives": [],
            }

    def _spawn(self, hunt: dict[str, Any], wanted: dict[str, Any]) -> threading.Thread:
        """Start the pipeline thread. The caller holds the lock."""
        cve = str(hunt["cve"])
        self._stops[cve] = threading.Event()
        self._skips[cve] = threading.Event()
        thread = threading.Thread(
            target=self._run, args=(hunt, wanted), name=f"hunt-{cve}", daemon=True
        )
        self._threads[str(hunt["cve"])] = thread
        thread.start()
        return thread

    def stop(self, raw: Any) -> dict[str, Any]:
        """Stop a hunt. What it has built stays; nothing new is started."""
        cve = clean_cve(raw)
        hunt = self.get(cve)
        if hunt is None:
            raise NotFoundError(f"No hunt has been started for {cve}.")
        if hunt.get("state") not in {"working", "queued"}:
            return hunt
        event = self._stops.get(cve)
        if event is not None:
            event.set()
        pid = hunt.get("project_id")
        if pid:
            # The setup agent is the part that takes the time; let it go now
            # rather than at the end of whatever it is in the middle of.
            with contextlib.suppress(LabError, OSError, KeyError):
                self.lab.setup.stop(str(pid))
        if cve not in self._threads:
            # Nothing is running it: record the stop here, since no one else will.
            return self._save(hunt, state="stopped", error=None)
        # Otherwise the hunt's own thread writes the outcome, so the file has
        # one writer and the stop cannot overwrite later progress.
        return self.get(cve) or hunt

    def skip_deploy(self, raw: Any) -> dict[str, Any]:
        """Give up on deploying and let the agents work from the source."""
        cve = clean_cve(raw)
        hunt = self.get(cve)
        if hunt is None:
            raise NotFoundError(f"No hunt has been started for {cve}.")
        if hunt.get("state") != "working":
            return hunt
        event = self._skips.get(cve)
        if event is None:
            raise NotFoundError("That hunt is not running here any more.")
        # Only the flag: the deploy loop owns the setup agent and lets it go
        # when it sees this, so it is never told twice.
        event.set()
        return self.get(cve) or hunt

    def _check_stop(self, hunt: dict[str, Any]) -> None:
        event = self._stops.get(str(hunt["cve"]))
        if event is not None and event.is_set():
            raise StoppedError

    def wait(self, raw: Any, timeout: float | None = None) -> None:
        thread = self._threads.get(clean_cve(raw))
        if thread is not None:
            thread.join(timeout)

    # -- the pipeline ----------------------------------------------------------

    def _run(self, hunt: dict[str, Any], wanted: dict[str, Any]) -> None:
        try:
            self._pipeline(hunt, wanted)
        except StoppedError:
            self._note(hunt, "Stopped.")
            self._save(hunt, state="stopped", error=None)
        except (LabError, NotFoundError, ValueError, OSError) as exc:
            self._save(hunt, state="failed", error=str(exc)[:600])
        except Exception as exc:
            logger.exception("1-day hunt for %s failed", hunt["cve"])
            self._save(hunt, state="failed", error=f"Unexpected error: {exc}"[:600])
        finally:
            cve = str(hunt["cve"])
            self._threads.pop(cve, None)
            self._stops.pop(cve, None)
            self._skips.pop(cve, None)

    def _pipeline(self, hunt: dict[str, Any], wanted: dict[str, Any]) -> None:
        self._check_stop(hunt)
        if wanted.get("kind") == "vendor":
            self._vendor_pipeline(hunt, wanted)
            return
        project, created = ensure_project(self.lab, wanted["repo"])
        pid = project["id"]
        self._save(hunt, stage="cloning", project_id=pid, project_name=project.get("name"))
        verb = "Cloning" if created else "Using the lab project for"
        self._note(hunt, f"{verb} {wanted['repo']}")
        if project.get("state") == "error":
            # An earlier clone failed; one more try before giving up.
            self.lab.projects.reclone(pid)
        project = self._until_cloned(hunt, pid)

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

        self._check_stop(hunt)
        self._save(hunt, stage="deploying", fix=fix, vulnerable=vulnerable)
        deployed = self._deploy(hunt, project, vulnerable)
        self._save(hunt, deployed=deployed)

        self._check_stop(hunt)
        self._save(hunt, stage="launching")
        run = self.lab.launch_one_day(
            pid,
            {
                "fix": fix,
                "advisory": advisory_of(wanted),
                "reproduce": True,
                "instruction": self._what_is_known(hunt, wanted),
            },
        )
        self._note(hunt, f"Agents started: {run}")
        self._save(hunt, stage="running", state="running", run=run)

    def _vendor_pipeline(self, hunt: dict[str, Any], wanted: dict[str, Any]) -> None:
        """A vendor build: no clone and no setup agent, the image is known.

        The run itself pulls both tags and waits until each answers before
        the agents start (see Lab.prepare), so all this has to do is make the
        project and hand it the two versions.
        """
        made = vendor_project(self.lab, self.tracker, wanted["cve"])
        pid = str(made["project"])
        project = self.lab.projects.require(pid)
        if wanted.get("downloads"):
            self._download_pipeline(hunt, wanted, pid, created=bool(made["created"]))
            return
        self._save(hunt, stage="deploying", project_id=pid, project_name=project.get("name"))
        verb = "Created" if made["created"] else "Using"
        fixed = f", fixed {wanted['fix']}" if wanted["fix"] else ", and no fixed image published"
        self._note(
            hunt,
            f"{verb} the lab project for {wanted['image']}: vulnerable {wanted['vulnerable']}"
            f"{fixed}.",
        )
        self._check_stop(hunt)
        self._save(hunt, stage="launching", deployed=True)
        run = self.lab.launch_one_day(
            pid,
            {
                "vulnerable": wanted["vulnerable"],
                "fix": wanted["fix"],
                "advisory": advisory_of(wanted),
                "reproduce": True,
                "instruction": self._what_is_known(hunt, wanted),
            },
        )
        self._note(hunt, f"Agents started: {run}. The run pulls both versions first.")
        self._save(hunt, stage="running", state="running", run=run)

    def _download_pipeline(
        self, hunt: dict[str, Any], wanted: dict[str, Any], pid: str, *, created: bool
    ) -> None:
        """A vendor build from the vendor's own archives: fetch, install, hunt.

        Both versions are downloaded onto the server (checked against the
        checksum the vendor publishes beside them, when it does), the setup
        agent works out how to run the vulnerable one -- the same agent that
        installs an archive uploaded by hand -- and the 1-day runs on both.
        """
        project = self.lab.projects.require(pid)
        self._save(hunt, stage="downloading", project_id=pid, project_name=project.get("name"))
        verb = "Created" if created else "Using"
        self._note(hunt, f"{verb} the lab project for {project.get('name')}.")
        names: dict[str, str] = {}
        for which in ("vulnerable", "fixed"):
            item = (wanted["downloads"] or {}).get(which)
            if item and item.get("url"):
                self._check_stop(hunt)
                names[which] = self._fetch_version(hunt, pid, which, item)
        if "fixed" not in names:
            self._note(hunt, "The vendor publishes no fixed version yet: reproducing only.")

        self._check_stop(hunt)
        self._save(hunt, stage="deploying")
        project = self.lab.projects.require(pid)
        vulnerable = self.lab.projects.resolve(pid, names["vulnerable"])
        if not self._deploy(hunt, project, vulnerable):
            raise LabError(
                "The setup agent could not get the vulnerable version running, and a vendor "
                "build has no source to hunt in. Its attempts are in the project's Setup; "
                "add installation notes there and start the hunt again."
            )
        self._check_stop(hunt)
        self._save(hunt, stage="launching", deployed=True)
        run = self.lab.launch_one_day(
            pid,
            {
                "vulnerable": names["vulnerable"],
                "fix": names.get("fixed", ""),
                "advisory": advisory_of(wanted),
                "reproduce": True,
                "instruction": self._what_is_known(hunt, wanted),
            },
        )
        self._note(hunt, f"Agents started: {run}.")
        self._save(hunt, stage="running", state="running", run=run)

    def _fetch_version(
        self, hunt: dict[str, Any], pid: str, which: str, item: dict[str, Any]
    ) -> str:
        """One version's archive, as a distribution of the project; its name."""
        url, version = str(item["url"]), str(item["version"])
        if not vendor_downloads.trusted(url, self.tracker.detail(str(hunt["cve"]))):
            raise LabError(f"Not downloading {url}: it is not on the vendor's own site.")
        base = urllib.parse.unquote(urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1])
        # jenkins.war is jenkins.war in every version: the name must tell them apart.
        name = base if version in base else f"{version}-{base}"
        held = (self.lab.projects.require(pid).get("dists") or {}).values()
        if any(d.get("name") == name for d in held):
            self._note(hunt, f"The {which} version {version} is already downloaded.")
            return name
        size = int(item.get("size") or 0)
        self.lab.projects.check_dist(pid, name, size or None)
        host = urllib.parse.urlsplit(url).hostname
        shown = f" ({size / 1024**2:,.0f} MB)" if size else ""
        self._note(hunt, f"Downloading the {which} version {version} from {host}{shown} ...")
        incoming = self.lab.projects.dists_dir(pid) / f".incoming-{uuid.uuid4().hex[:12]}"
        try:
            lab_docs.download(url, incoming, max_bytes=dist_uploads.max_bytes())
        except (lab_docs.DocError, OSError) as exc:
            incoming.unlink(missing_ok=True)
            raise LabError(f"Could not download the {which} version from {host}: {exc}") from exc
        expected = vendor_downloads.expected_digest(url, _small_get)
        if expected is not None:
            algorithm, value = expected
            if _file_digest(incoming, algorithm) != value:
                incoming.unlink(missing_ok=True)
                msg = f"The {which} download does not match the vendor's {algorithm} checksum."
                raise LabError(msg)
            self._note(hunt, f"Checked against the vendor's {algorithm} checksum.")
        record = self.lab.projects.adopt_dist(pid, name, incoming)
        return str(record["name"])

    def _what_is_known(self, hunt: dict[str, Any], wanted: dict[str, Any]) -> str:
        """The instruction, with whatever the world already published about this CVE.

        Best effort by design: a hunt with no write-ups is the hunt we had
        before, and an unreachable blog is not a reason to stop.
        """
        cve = str(wanted.get("cve") or "")
        try:
            self._note(hunt, "Reading what is already published about this CVE ...")
            index = self.knowledge.gather(cve, self.tracker.detail(cve))
            digest = self.knowledge.digest(cve)
            found = len(index.get("writeups") or [])
            pocs = len(index.get("public_pocs") or [])
            if found or pocs:
                self._note(hunt, f"Found {found} write-up(s) and {pocs} public PoC(s).")
        except Exception:  # noqa: BLE001 - knowledge is a bonus, never a blocker
            logger.info("could not gather what is known about %s", cve, exc_info=True)
            digest = ""
        return f"{AUTO_INSTRUCTION}\n\n{digest}" if digest else AUTO_INSTRUCTION

    def _until_cloned(self, hunt: dict[str, Any], pid: str) -> dict[str, Any]:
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
            self._check_stop(hunt)
            self._sleep(POLL)

    def _deploy(self, hunt: dict[str, Any], project: dict[str, Any], vulnerable: str) -> bool:
        """A working deployment for the hunt, or ``False`` to hunt from source."""
        pid = project["id"]
        if not needs_deploy(project):
            self._note(hunt, "Using the project's existing deployment.")
            return True
        if not self._deploys.acquire(blocking=False):
            self._note(hunt, "Waiting: another hunt is building its deployment.")
            self._deploys.acquire()
        try:
            return self._deploy_now(hunt, pid, vulnerable)
        finally:
            self._deploys.release()

    def _deploy_now(self, hunt: dict[str, Any], pid: str, vulnerable: str) -> bool:
        self._note(hunt, "The setup agent is working out how to run the vulnerable build.")
        try:
            self.lab.setup.start(pid, {"ref": vulnerable})
        except LabError as exc:
            if "already working" not in str(exc):
                return self._source_only(hunt, pid, str(exc))
        skip = self._skips.get(str(hunt["cve"]))
        deadline = time.monotonic() + SETUP_TIMEOUT
        while True:
            self._check_stop(hunt)
            if skip is not None and skip.is_set():
                self.lab.setup.stop(pid)
                return self._source_only(hunt, pid, "you asked it to carry on without one")
            status = self.lab.setup.status(pid)
            if status.get("state") == "done":
                self._note(hunt, "Deployed. The agents get a live vulnerable and patched build.")
                return True
            if status.get("state") in {"failed", "stopped"}:
                why = str(status.get("error") or "")
                if status.get("state") == "stopped":
                    why = "the setup agent was stopped"
                return self._source_only(hunt, pid, why or "it failed")
            if time.monotonic() > deadline:
                self.lab.setup.stop(pid)
                return self._source_only(hunt, pid, "it ran for more than 45 minutes")
            attempts = status.get("attempts")
            if attempts and attempts != hunt.get("attempts"):
                # Something moved: worth recording, so a long deploy does not
                # look like a dead one.
                self._save(hunt, attempts=attempts)
            self._sleep(POLL)

    def _source_only(self, hunt: dict[str, Any], pid: str, why: str) -> bool:
        # A half-made recipe would make launch_one_day refuse; clear it so the
        # hunt goes on against the source alone.
        self.lab.projects.set_config(pid, {"deploy": {"mode": "none"}})
        if self.lab.projects.require(pid).get("kind") == PRODUCT:
            # A vendor build has no source to fall back on; the caller says so.
            self._note(hunt, f"Could not deploy ({why[:300]}).")
        else:
            self._note(hunt, f"Could not deploy ({why[:300]}). Hunting from the source instead.")
        return False


def _small_get(url: str) -> bytes:
    """A checksum file next to a download: a few hundred bytes, https only."""
    if not url.startswith("https://"):
        raise ValueError("https only")
    request = urllib.request.Request(url, headers={"User-Agent": "strix-lab"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        body: bytes = response.read(64 * 1024)
    return body


def _file_digest(path: Path, algorithm: str) -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


__all__ = [
    "Hunts",
    "advisory_of",
    "any_plan",
    "ensure_project",
    "needs_deploy",
    "plan",
    "project_for",
    "vendor_plan",
    "vendor_project",
]
