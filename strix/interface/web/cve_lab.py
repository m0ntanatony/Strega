"""Turning a CVE into a 1-day hunt in the research lab.

The lab already knows how to clone a repository, check out a commit and its
parent, and set an agent on the diff. What it has never had is a way to say
"this CVE" and get there. OSV supplies the missing link -- for open-source
vulnerabilities it publishes the commit that fixed the thing -- so all this
module does is turn a CVE id into a project and a SHA and hand both over.

Nothing here invents a target. A CVE with no known fixing commit has nothing
for the lab to diff, and the answer is that there is no 1-day to build, not a
guess at one.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from strix.interface.web.cves import NotFoundError
from strix.interface.web.lab_projects import LabError, same_repo


if TYPE_CHECKING:
    from strix.interface.web.cves import CveTracker
    from strix.interface.web.lab import Lab


def plan(tracker: CveTracker, cve: str) -> dict[str, Any]:
    """What a 1-day on this CVE would be, without starting anything."""
    detail = tracker.detail(cve)
    one_day = detail.get("one_day")
    if not one_day:
        msg = (
            f"{detail.get('cve') or cve} has no public fixing commit, so there is no diff to "
            "hunt. That is usual for closed-source products."
        )
        raise NotFoundError(msg)
    return {
        "cve": detail.get("cve") or cve,
        "repo": one_day["repo"],
        "fix": one_day["fix"],
        "advisory": one_day["advisory"],
        "summary": str(detail.get("description") or "")[:400],
        "severity": str(detail.get("severity") or "unknown"),
        "alternatives": one_day["alternatives"],
    }


def project_for(lab: Lab, repo_url: str) -> dict[str, Any] | None:
    """An existing lab project for this repository, if there already is one."""
    for project in lab.projects.all():
        if same_repo(str(project.get("repo_url") or ""), repo_url):
            return project
    return None


def prepare(lab: Lab, tracker: CveTracker, cve: str) -> dict[str, Any]:
    """Make sure a project exists for the CVE's repository.

    Cloning happens in the background, so this reports where things stand
    rather than blocking: the caller polls until ``ready`` and then launches.
    """
    wanted = plan(tracker, cve)
    project = project_for(lab, wanted["repo"])
    created = False
    if project is None:
        project = lab.projects.create(
            {"repo_url": wanted["repo"], "name": wanted["repo"].rstrip("/").rsplit("/", 1)[-1]}
        )
        created = True
    state = str(project.get("state") or "")
    return {
        **wanted,
        "project_id": project["id"],
        "project_name": project.get("name"),
        "state": state,
        "created": created,
        "ready": state == "ready",
        "error": project.get("error"),
    }


def launch(lab: Lab, tracker: CveTracker, cve: str, body: dict[str, Any] | None = None) -> str:
    """Start the 1-day. The project must already be cloned."""
    prepared = prepare(lab, tracker, cve)
    if not prepared["ready"]:
        if prepared.get("error"):
            raise LabError(str(prepared["error"]))
        msg = f"The repository for {prepared['cve']} is still cloning."
        raise LabError(msg)
    request = {
        **(body or {}),
        "fix": prepared["fix"],
        "advisory": {"id": prepared["advisory"], "summary": prepared["summary"]},
    }
    return lab.launch_one_day(prepared["project_id"], request)
