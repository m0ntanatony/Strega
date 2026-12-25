"""HTTP routes of the research lab (``/api/lab/...``).

The web server authenticates and checks the origin first, then hands lab
paths here. Each handler returns ``(status, payload)``.
"""

from __future__ import annotations

import secrets
import threading
from http import HTTPStatus
from typing import TYPE_CHECKING, Any

from strix.interface.web import lab_docs
from strix.interface.web.jobs import LaunchError
from strix.interface.web.lab_deploy import DeployRefusedError
from strix.interface.web.lab_projects import (
    SOURCE,
    LabError,
    detect_compose,
    disk_free,
    min_free_bytes,
    valid_slot,
)


#: Matches the upload route's limit: the same file either way.
MAX_DIST_BYTES = 8 * 1024 * 1024 * 1024


if TYPE_CHECKING:
    from strix.interface.web.lab import Lab
    from strix.interface.web.lab_campaign import Campaigns
    from strix.interface.web.lab_watch import Watcher

Response = tuple[HTTPStatus, Any]


def _project_summary(lab: Lab, project: dict[str, Any]) -> dict[str, Any]:
    runs = _project_runs(lab, project["id"])
    watch = project.get("watch") or {}
    return {
        "id": project["id"],
        "name": project["name"],
        "repo_url": project["repo_url"],
        # A vendor build has no repository; what identifies it is its image.
        "kind": project.get("kind") or SOURCE,
        "image": (project.get("deploy") or {}).get("image"),
        "state": project.get("state"),
        "error": project.get("error"),
        "default_branch": project.get("default_branch"),
        "deploy_mode": (project.get("deploy") or {}).get("mode"),
        "setup_state": (project.get("setup") or {}).get("state"),
        "host": (project.get("deploy") or {}).get("host"),
        "deployments": {
            slot: {k: d.get(k) for k in ("state", "sha", "url", "error")}
            for slot, d in (project.get("deployments") or {}).items()
        },
        **lab_docs.summary(project),
        "dists": sorted(
            (project.get("dists") or {}).values(),
            key=lambda d: str(d.get("added") or ""),
            reverse=True,
        ),
        "watch": {
            "enabled": bool(watch.get("enabled")),
            "branch": watch.get("branch"),
            "last_reviewed": watch.get("last_reviewed"),
            "last_checked": watch.get("last_checked"),
        },
        "runs": len(runs),
        "active_runs": sum(1 for r in runs if r["active"]),
        "created": project.get("created"),
    }


def _install(
    lab: Lab, path: str, project_id: str, body: dict[str, Any]
) -> tuple[HTTPStatus, dict[str, Any]]:
    """Notes, vendor documents and key material: how this software installs."""
    try:
        if path == "/api/lab/install/notes":
            lab.projects.set_notes(project_id, str(body.get("notes") or ""))
            return HTTPStatus.OK, {"ok": True}
        if path == "/api/lab/install/doc-url":
            url = str(body.get("url") or "")
            title, text = lab_docs.fetch_doc(url)
            record = lab.projects.add_doc(
                project_id, title=str(body.get("title") or title), text=text, origin=url
            )
            return HTTPStatus.OK, {"ok": True, "doc": record}
        if path == "/api/lab/install/doc-delete":
            lab.projects.remove_doc(project_id, str(body.get("doc") or ""))
            return HTTPStatus.OK, {"ok": True}
        if path == "/api/lab/install/key":
            record = lab.projects.add_key_file(
                project_id, str(body.get("path") or ""), str(body.get("content") or "")
            )
            return HTTPStatus.OK, {"ok": True, "key": record}
        if path == "/api/lab/install/key-delete":
            lab.projects.remove_key_file(project_id, str(body.get("path") or ""))
            return HTTPStatus.OK, {"ok": True}
        if path == "/api/lab/install/fetch-dist":
            return _fetch_dist(lab, project_id, body)
    except lab_docs.DocError as exc:
        return HTTPStatus.CONFLICT, {"error": str(exc)}
    return HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"}


def _fetch_dist(
    lab: Lab, project_id: str, body: dict[str, Any]
) -> tuple[HTTPStatus, dict[str, Any]]:
    """Download what the vendor publishes for a version, onto the server."""
    url = str(body.get("url") or "")
    folder = lab.projects.dists_dir(project_id)
    incoming = folder / f".incoming-{secrets.token_hex(8)}"
    try:
        what = lab.projects.described(
            str(body.get("version") or ""), str(body.get("note") or "")
        )
        name = lab_docs.download(url, incoming, max_bytes=MAX_DIST_BYTES)
    except (lab_docs.DocError, OSError, ValueError, LabError) as exc:
        incoming.unlink(missing_ok=True)
        return HTTPStatus.CONFLICT, {"error": f"Could not download it: {exc}"}
    record = lab.projects.adopt_dist(project_id, str(body.get("name") or name), incoming, **what)
    return HTTPStatus.OK, {"ok": True, "dist": record}


def _project_runs(lab: Lab, project_id: str) -> list[dict[str, Any]]:
    out = []
    for path in sorted(
        lab.jobs.jobs_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True
    ):
        job = lab.jobs.read_job(path.stem) or {}
        meta = (job.get("request") or {}).get("lab") or {}
        if meta.get("project") != project_id:
            continue
        out.append(
            {
                "run": path.stem,
                "title": lab.jobs.title_of(path.stem, job),
                "kind": meta.get("kind"),
                "state": job.get("state"),
                "active": lab.jobs.is_active(path.stem),
                "error": job.get("error"),
                "started_at": job.get("started_at"),
                "slots": meta.get("slots"),
                "advisory_id": meta.get("advisory_id"),
            }
        )
    return out


def _disk(lab: Lab) -> dict[str, Any]:
    return {"free": disk_free(lab.data_dir), "minimum": min_free_bytes()}


def _host_users(lab: Lab) -> dict[str, list[str]]:
    """Project names that deploy to, or still run on, each host."""
    users: dict[str, list[str]] = {}
    for project in lab.projects.all():
        names = {(project.get("deploy") or {}).get("host")}
        names |= {d.get("host") for d in (project.get("deployments") or {}).values()}
        for name in names - {None, ""}:
            users.setdefault(str(name), []).append(str(project.get("name") or project["id"]))
    return users


def _host_post(lab: Lab, path: str, body: dict[str, Any]) -> Response:
    if path == "/api/lab/hosts/add":
        return HTTPStatus.OK, {"ok": True, "host": lab.hosts.add(body)}
    name = str(body.get("name") or "")
    lab.hosts.require(name)
    if path == "/api/lab/hosts/trust":
        return HTTPStatus.OK, {"ok": True, "host": lab.hosts.trust(name)}
    if path == "/api/lab/hosts/set-up":
        return HTTPStatus.OK, {"ok": True, "host": lab.hosts.set_up(name, body)}
    if path == "/api/lab/hosts/check":
        return HTTPStatus.OK, {"ok": True, "host": lab.hosts.check(name)}
    if path == "/api/lab/hosts/remove":
        users = _host_users(lab).get(name)
        if users:
            return HTTPStatus.CONFLICT, {
                "error": f"{', '.join(users)} still use{'s' if len(users) == 1 else ''} this "
                "host. Pick another host in their Setup and tear down what runs there first."
            }
        lab.hosts.remove(name)
        return HTTPStatus.OK, {"ok": True}
    return HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"}


def _research_get(
    lab: Lab, campaigns: Campaigns, project: dict[str, Any], path: str
) -> Response | None:
    """What a hunt knows: the lab's memory, its listener, its campaigns."""
    project_id = project["id"]
    if path == "/api/lab/memory":
        return HTTPStatus.OK, {
            "summary": lab.memory.summary(project_id),
            "memory": lab.memory.get(project_id),
            "advisories": lab.known_advisories(project),
        }
    if path == "/api/lab/oob":
        return HTTPStatus.OK, {
            "host": lab.oob.host(project_id),
            "running": lab.oob.running(project_id),
            "hits": lab.oob.hits(project_id),
        }
    if path == "/api/lab/campaigns":
        return HTTPStatus.OK, {
            "campaigns": [c for c in campaigns.all() if c["project"] == project_id]
        }
    return None


def handle_get(
    lab: Lab, campaigns: Campaigns, path: str, query: dict[str, list[str]]
) -> Response:
    def arg(name: str) -> str:
        return (query.get(name) or [""])[0]

    try:
        if path == "/api/lab":
            projects = [_project_summary(lab, p) for p in lab.projects.all()]
            return HTTPStatus.OK, {"projects": projects, "disk": _disk(lab)}
        if path == "/api/lab/hosts":
            return HTTPStatus.OK, {
                "hosts": lab.hosts.all(),
                "public_key": lab.hosts.public_key(),
                "relay_public_key": lab.hosts.relay_public_key(),
                "users": _host_users(lab),
            }
        project_id = arg("id")
        project = lab.projects.require(project_id)
        if path == "/api/lab/project":
            for slot, deployment in (project.get("deployments") or {}).items():
                if deployment.get("state") == "up":
                    deployment["containers"] = lab.deployer.status(project_id, slot)
            return HTTPStatus.OK, {
                "project": project,
                "summary": _project_summary(lab, project),
                "runs": _project_runs(lab, project_id),
                "disk": _disk(lab),
            }
        if path == "/api/lab/setup":
            return HTTPStatus.OK, lab.setup.status(project_id)
        if path == "/api/lab/refs":
            return HTTPStatus.OK, lab.projects.list_refs(project_id)
        if path == "/api/lab/compose":
            ref = arg("ref") or project.get("default_branch") or "HEAD"
            sha = lab.projects.resolve(project_id, ref)
            return HTTPStatus.OK, {
                "sha": sha,
                "candidates": detect_compose(lab.projects, project_id, sha),
            }
        research = _research_get(lab, campaigns, project, path)
        if research is not None:
            return research
        if path == "/api/lab/deploy-log":
            slot = arg("slot")
            if not valid_slot(slot):
                return HTTPStatus.BAD_REQUEST, {"error": "invalid slot"}
            return HTTPStatus.OK, {
                "log": lab.deployer.read_log(project_id, slot),
                "app_log": lab.deployer.app_logs(project_id, slot) if arg("app") == "1" else None,
            }
    except LabError as exc:
        return HTTPStatus.BAD_REQUEST, {"error": str(exc)}
    return HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"}


def _research_post(
    lab: Lab, campaigns: Campaigns, project_id: str, path: str, body: dict[str, Any]
) -> Response | None:
    """Start or stop a phased hunt; clear what the lab remembers or caught."""
    if path == "/api/lab/campaign/start":
        return HTTPStatus.OK, {"ok": True, "campaign": campaigns.start(project_id, body)}
    if path == "/api/lab/campaign/stop":
        return HTTPStatus.OK, {
            "ok": True,
            "campaign": campaigns.stop(str(body.get("campaign") or "")),
        }
    if path == "/api/lab/oob/clear":
        lab.oob.clear(project_id)
        return HTTPStatus.OK, {"ok": True}
    if path == "/api/lab/memory/forget":
        lab.memory.forget(project_id)
        return HTTPStatus.OK, {"ok": True}
    return None


def _deployment(lab: Lab, path: str, project_id: str, body: dict[str, Any]) -> Response:
    """Bring a deployment up, hold it up, or take it down."""
    slot = str(body.get("slot") or ("target" if path.endswith("deploy") else ""))
    if not valid_slot(slot):
        return HTTPStatus.BAD_REQUEST, {"error": "invalid slot"}
    if path == "/api/lab/deploy":
        sha = lab.projects.resolve(project_id, str(body.get("ref") or "HEAD"))
        lab.deployer.deploy(project_id, slot, sha)
    elif path == "/api/lab/pin":
        lab.deployer.pin(project_id, slot, keep=bool(body.get("keep")))
    else:
        if lab.slot_users(project_id, slot):
            return HTTPStatus.CONFLICT, {"error": "A running scan still uses this deployment."}
        lab.deployer.teardown(project_id, slot)
    return HTTPStatus.OK, {"ok": True}


def handle_post(
    lab: Lab, watcher: Watcher, campaigns: Campaigns, path: str, body: dict[str, Any]
) -> Response:
    try:
        if path == "/api/lab/projects/create":
            return HTTPStatus.OK, {"ok": True, "project": lab.projects.create(body)}
        if path == "/api/lab/advisory":
            return HTTPStatus.OK, lab.resolve_advisory(str(body.get("query") or ""))
        if path.startswith("/api/lab/hosts/"):
            return _host_post(lab, path, body)
        project_id = str(body.get("id") or "")
        lab.projects.require(project_id)
        if path == "/api/lab/projects/update":
            deploy_body = body.get("deploy")
            host = deploy_body.get("host") if isinstance(deploy_body, dict) else None
            if host:
                lab.hosts.require_trusted(str(host))
            project = lab.projects.set_config(project_id, body)
            deploy = project.get("deploy") or {}
            if deploy.get("mode") == "image" and not deploy.get("port"):
                # Read the image's own port now, so launching later needs no pull.
                threading.Thread(
                    target=lab.deployer.detect_port, args=(project_id,), daemon=True
                ).start()
            return HTTPStatus.OK, {"ok": True, "project": project}
        if path == "/api/lab/setup/start":
            return HTTPStatus.OK, {"ok": True, "setup": lab.setup.start(project_id, body)}
        if path == "/api/lab/setup/stop":
            lab.setup.stop(project_id)
            return HTTPStatus.OK, {"ok": True}
        if path == "/api/lab/projects/delete":
            if lab.setup.running(project_id):
                return HTTPStatus.CONFLICT, {"error": "Stop the setup agent first."}
            lab.projects.delete(project_id)
            return HTTPStatus.OK, {"ok": True}
        if path == "/api/lab/projects/reclone":
            return HTTPStatus.OK, {"ok": True, "project": lab.projects.reclone(project_id)}
        if path == "/api/lab/projects/fetch":
            lab.projects.fetch(project_id)
            return HTTPStatus.OK, {"ok": True}
        if path in {"/api/lab/deploy", "/api/lab/pin", "/api/lab/teardown"}:
            return _deployment(lab, path, project_id, body)
        if path == "/api/lab/dist/delete":
            lab.projects.remove_dist(project_id, str(body.get("dist") or ""))
            return HTTPStatus.OK, {"ok": True}
        if path == "/api/lab/dist/add":
            # A version that is a name and the operator's instructions.
            record = lab.projects.add_version(
                project_id, str(body.get("version") or ""), str(body.get("note") or "")
            )
            return HTTPStatus.OK, {"ok": True, "dist": record}
        if path == "/api/lab/dist/describe":
            record = lab.projects.describe_dist(
                project_id, str(body.get("dist") or ""), str(body.get("note") or "")
            )
            return HTTPStatus.OK, {"ok": True, "dist": record}
        if path.startswith("/api/lab/install/"):
            return _install(lab, path, project_id, body)
        if path == "/api/lab/launch":
            kind = str(body.get("kind") or "")
            if kind == "one_day":
                run = lab.launch_one_day(project_id, body)
            elif kind == "zero_day":
                run = lab.launch_zero_day(project_id, body)
            else:
                return HTTPStatus.BAD_REQUEST, {"error": "kind must be one_day or zero_day"}
            return HTTPStatus.OK, {"ok": True, "run": run}
        research = _research_post(lab, campaigns, project_id, path, body)
        if research is not None:
            return research
        if path == "/api/lab/watch":
            project = watcher.enable(project_id, bool(body.get("enabled")))
            return HTTPStatus.OK, {"ok": True, "project": project}
        if path == "/api/lab/watch/check":
            return HTTPStatus.OK, {"ok": True, "entry": watcher.check(project_id)}
    except DeployRefusedError as exc:
        return HTTPStatus.BAD_REQUEST, {"error": str(exc), "reasons": exc.reasons}
    except (LabError, LaunchError) as exc:
        return HTTPStatus.BAD_REQUEST, {"error": str(exc)}
    return HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"}


__all__ = ["handle_get", "handle_post"]
