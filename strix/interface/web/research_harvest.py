"""Turning a finished run into files that outlive it.

A scan ends with its findings in ``vulnerabilities.json`` and its exploits
inside them as text. That is fine for the UI and useless on an engagement
six weeks later. This module watches runs end and writes each finding into
the research repository as a folder you can hand to somebody: the exploit as
a file, its dependencies pinned, a README that says how to run it and what it
proved, and the evidence beside it.

It also closes the loop the lab opened: when a verification run (the one
that re-runs each exploit before teardown) finishes, its verdict is written
onto the findings it checked, so the folder says whether anyone other than
its author has ever seen the exploit work.
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

from strix.interface.web import lab_memory, research_pocs
from strix.interface.web.lab_projects import LabError
from strix.interface.web.research import Store
from strix.interface.web.research_cve import CveKnowledge
from strix.interface.web.research_pocs import Pocs, classify
from strix.interface.web.research_sources import CVE_ID
from strix.tools.reporting.evidence import EVIDENCE_DIR


if TYPE_CHECKING:
    from pathlib import Path

    from strix.interface.web.jobs import JobManager
    from strix.interface.web.lab import Lab

logger = logging.getLogger(__name__)

#: Said of a finding that survives the published fix. The 1-day instructions
#: (``lab.py``) require every finding to answer this, and the report tool
#: carries the answer as a field; the wording is the fallback for runs that
#: predate the field.
_REOPEN_FIELDS = ("works_on_patched", "survives_fix", "bypasses_fix")
_REOPEN_PHRASES = (
    "works on patched",
    "works against patched",
    "still works on patched",
    "survives the fix",
    "bypasses the fix",
    "fix bypass",
    "patch bypass",
)
_ONLY_VULNERABLE = (
    "only on vulnerable",
    "does not work on patched",
    "fails on patched",
    "fixed in patched",
)


def reopens_the_fix(finding: dict[str, Any]) -> bool:
    """Whether this finding still works once the published fix is in.

    A 1-day run deploys the vulnerable and the patched version side by side.
    Something that works on both is not the CVE being reproduced: it is a new
    vulnerability -- a bypass or a variant -- and filing it under the CVE
    would hide the most valuable thing the lab can produce.
    """
    for field in _REOPEN_FIELDS:
        value = finding.get(field)
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip():
            return value.strip().lower() not in {"false", "no", "0", "unknown"}
    text = " ".join(
        str(finding.get(key) or "")
        for key in ("title", "description", "impact", "technical_analysis", "notes")
    ).lower()
    if any(phrase in text for phrase in _ONLY_VULNERABLE):
        return False
    return any(phrase in text for phrase in _REOPEN_PHRASES)


#: Verdicts a verification run can reach, in the words it is asked to use.
REPRODUCED = "reproduced"
NOT_REPRODUCED = "not reproduced"
KNOWN = "known issue"
#: Order matters: "did not reproduce" contains "reproduce", so the negatives
#: are read first. Getting this backwards would file a failed check as a pass,
#: which is worse than having no check at all.
_VERDICTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        NOT_REPRODUCED,
        (
            "not reproduce",
            "did not reproduce",
            "could not reproduce",
            "does not reproduce",
            "failed to reproduce",
            "no longer reproduces",
            "cannot reproduce",
        ),
    ),
    (KNOWN, ("known issue", "already published", "already fixed upstream", "duplicate")),
    (
        REPRODUCED,
        ("does reproduce", "reproduces", "reproduced", "confirmed", "works as documented"),
    ),
)


class Harvester:
    """Writes what a run found into the research repository when it ends."""

    def __init__(self, store: Store, jobs: JobManager, lab: Lab) -> None:
        self.store = store
        self.jobs = jobs
        self.lab = lab

    def on_scan_exit(self, name: str) -> None:
        """Called for every run that ends. Never raises: this is bookkeeping."""
        try:
            self._harvest(name)
        except Exception:  # noqa: BLE001 - a scan must not fail over its own filing
            logger.warning("research: could not file what %s found", name, exc_info=True)

    def _harvest(self, name: str) -> None:
        job = self.jobs.read_job(name) or {}
        request = job.get("request") or {}
        raw_lab = request.get("lab")
        lab: dict[str, Any] = raw_lab if isinstance(raw_lab, dict) else {}
        run_dir = self.jobs.runs_dir / name
        findings = _findings(run_dir)
        if lab and lab.get("phase") == "verify":
            self._record_check(name, lab, findings, run_dir)
            return
        if not findings:
            return
        context = {
            "project_name": lab.get("project_name") or request.get("title") or "scans",
            "repo_url": lab.get("repo_url") or "",
            "ref": lab.get("ref") or "",
            "sha": next(iter((lab.get("slots") or {}).values()), ""),
            "advisory": lab.get("advisory_id") or request.get("advisory_id") or "",
        }
        project = str(context["project_name"] or "scans")
        advisory = str(context["advisory"] or "").strip().upper()
        pocs = Pocs(self.store)
        folders = []
        known = bool(CVE_ID.match(advisory))
        published = [] if known else self._published(lab)
        for finding in findings:
            # A bug with a CVE already has a name everybody uses. One without
            # needs ours, allocated now and carried by everything that cites it.
            # A bug that still works once the fix is in is not that CVE: it is
            # a new vulnerability, and it gets a name of its own.
            reopens = known and reopens_the_fix(finding)
            ours = reopens or not known
            identifier = pocs.allocate() if ours else advisory
            folder = self.store.save_finding(
                project=project,
                finding=finding,
                run=name,
                context=context,
                identifier=identifier if ours else "",
                evidence_dir=run_dir / EVIDENCE_DIR,
            )
            folders.append(folder)
            self._register(
                pocs,
                identifier,
                folder,
                finding,
                context,
                run=name,
                bypass_of=advisory if reopens else "",
                possible_duplicate_of=known_advisory_hits(_text_of(finding), published),
            )
        logger.info("research: filed %d finding(s) from %s", len(folders), name)
        self._remember_folders(name, folders)
        self._file_our_poc(advisory, findings, run=name)

    def _published(self, lab: dict[str, Any]) -> list[dict[str, str]]:
        """What the project has already disclosed, to catch a 0-day that is not one.

        A hunt is shown the published advisories before it starts, and an
        agent that recognises one usually names it. Naming it in the report of
        a "new" bug means the bug may not be new.
        """
        project_id = str(lab.get("project") or "")
        if not project_id:
            return []
        try:
            record = self.lab.projects.require(project_id)
            return list(self.lab.known_advisories(record))
        except Exception:  # noqa: BLE001 - a lookup failing must not lose a finding
            logger.info("research: no advisories for %s", project_id, exc_info=True)
            return []

    def _register(
        self,
        pocs: Pocs,
        identifier: str,
        folder: str,
        finding: dict[str, Any],
        context: dict[str, Any],
        *,
        run: str,
        bypass_of: str = "",
        possible_duplicate_of: list[str] | None = None,
    ) -> None:
        """Put the exploit in the register, so it can be found by class later."""
        advisory = str(context.get("advisory") or "").strip().upper()
        known = bool(CVE_ID.match(advisory)) and not bypass_of
        try:
            pocs.record(
                identifier=identifier,
                kind="one_day" if known else "zero_day",
                path=folder,
                title=str(finding.get("title") or ""),
                target=str(context.get("project_name") or ""),
                severity=str(finding.get("severity") or ""),
                cvss=finding.get("cvss_score") or finding.get("cvss"),
                classes=classify(
                    str(finding.get("title") or ""),
                    str(finding.get("description") or ""),
                    str(finding.get("impact") or ""),
                    str(finding.get("technical_analysis") or ""),
                ),
                run=run,
                advisory=advisory,
                bypass_of=bypass_of,
                possible_duplicate_of=possible_duplicate_of,
            )
        except (LabError, OSError):
            logger.info("research: could not register %s", identifier, exc_info=True)

    def _file_our_poc(self, advisory: str, findings: list[dict[str, Any]], *, run: str) -> None:
        """A 1-day's exploit belongs beside the public ones it was measured against."""
        cve = advisory.strip().upper()
        if not CVE_ID.match(cve):
            return
        best = max(findings, key=lambda f: len(str(f.get("poc_script_code") or "")))
        script = str(best.get("poc_script_code") or "")
        if not script.strip():
            return
        notes = "\n\n".join(
            str(best.get(field) or "").strip()
            for field in ("poc_description", "assumptions")
            if str(best.get(field) or "").strip()
        )
        try:
            CveKnowledge(self.store).save_our_poc(cve, script=script, notes=notes, run=run)
        except (LabError, OSError):
            logger.info("research: could not file our exploit for %s", cve, exc_info=True)

    # -- the verification verdict ----------------------------------------------------

    def _record_check(
        self, name: str, lab: dict[str, Any], findings: list[dict[str, Any]], run_dir: Path
    ) -> None:
        """Write a verification run's answer onto the folders it was checking."""
        checked = str(lab.get("verify_of") or "")
        folders = self._folders_of(checked)
        if not folders:
            return
        text = _report_text(run_dir, findings)
        verdict = _verdict(text)
        pocs = Pocs(self.store)
        # Keyed off the constants, not off the wording: a verdict string that
        # drifts from the map would file a failed check as "never checked".
        status = {
            REPRODUCED: research_pocs.REPRODUCED,
            NOT_REPRODUCED: research_pocs.FAILED,
        }.get(verdict, research_pocs.UNVERIFIED)
        for folder in folders:
            self.store.mark_verified(folder, verdict=verdict, detail=text, run=name)
            # An exploit nobody but its author has seen run is worth less than
            # one that has been reproduced, and the register should say which.
            pocs.status_for_path(folder, status, detail=text[:400])
        logger.info("research: %s checked %d folder(s): %s", name, len(folders), verdict)

    def _remember_folders(self, run: str, folders: list[str]) -> None:
        """Note where a run's findings were filed, so its verifier can find them."""
        index = self.store.path("projects/.index.json")
        index.parent.mkdir(parents=True, exist_ok=True)
        try:
            data = json.loads(index.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data[run] = folders
        index.write_text(json.dumps(dict(list(data.items())[-500:]), indent=1), encoding="utf-8")

    def _folders_of(self, run: str) -> list[str]:
        try:
            data = json.loads(self.store.path("projects/.index.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        found = data.get(run) if isinstance(data, dict) else None
        return [str(f) for f in found] if isinstance(found, list) else []


def _findings(run_dir: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads((run_dir / "vulnerabilities.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = data if isinstance(data, list) else data.get("vulnerabilities")
    return [item for item in (items or []) if isinstance(item, dict)]


def _report_text(run_dir: Path, findings: list[dict[str, Any]]) -> str:
    """What the verification run concluded, from its report or its findings."""
    for candidate in ("report.md", "REPORT.md", "summary.md"):
        try:
            text = (run_dir / candidate).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if text.strip():
            return text.strip()[:8000]
    parts = []
    for finding in findings:
        title = str(finding.get("title") or "")
        body = str(finding.get("description") or finding.get("evidence") or "")
        parts.append(f"- **{title}**: {body}".strip())
    return "\n".join(parts)[:8000] or "The checking run left no report."


def _verdict(text: str) -> str:
    """Read the run's own words rather than guessing from whether it found anything."""
    lowered = (text or "").lower()
    for verdict, needles in _VERDICTS:
        if any(needle in lowered for needle in needles):
            return verdict
    return "unclear"


def _text_of(finding: dict[str, Any]) -> str:
    return "\n".join(
        str(finding.get(key) or "")
        for key in ("title", "description", "impact", "technical_analysis", "references")
    )


def known_advisory_hits(text: str, advisories: list[dict[str, str]]) -> list[str]:
    """Advisory ids named in a check's report -- a re-report, not a finding."""
    return lab_memory.matches_known(text, advisories)


__all__ = ["KNOWN", "NOT_REPRODUCED", "REPRODUCED", "Harvester", "Store"]
