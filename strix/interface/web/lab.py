"""The open-source research lab: 0-day and 1-day hunts on privately deployed versions.

``Lab`` ties the pieces together:

- :mod:`lab_projects` keeps the repositories and their worktrees,
- :mod:`lab_deploy` runs a version on the project's private network,
- :mod:`lab_advisory` turns a CVE/GHSA/commit into fix commits,
- this module composes the scans and makes sure the app they test is up
  before ``strix`` starts (and again before a lab run is resumed).

A lab scan is an ordinary web scan with two extras recorded in its request: the
Docker network its sandbox joins and a ``lab`` block naming the project and the
version in each slot. Its targets are the source checkout(s) plus the private
URL(s), and its instruction says which is which and that nothing else is in
scope.
"""

from __future__ import annotations

import logging
import secrets
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.interface.web import lab_advisory
from strix.interface.web.jobs import LaunchError, LaunchRequest
from strix.interface.web.lab_autodeploy import SetupAgent
from strix.interface.web.lab_deploy import Deployer, network_name, run_command
from strix.interface.web.lab_hosts import LabHosts
from strix.interface.web.lab_projects import LabError, Projects, same_repo


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.interface.web.jobs import JobManager


logger = logging.getLogger(__name__)

_MAX_INSTRUCTION = 19_000
ONE_DAY_SKILLS = ["research/one_day"]
ZERO_DAY_SKILLS = ["research/zero_day", "custom/source_aware_sast"]
WATCH_SKILLS = ["research/zero_day"]

_RULES = (
    "Rules of the lab: the only targets are the source checkouts and the private lab URLs "
    "listed above, which the lab deployed for you on an isolated network. Do not contact the "
    "project's real deployments, its users, package registries (beyond downloading), issue "
    "trackers or any other third party, and do not publish anything. Report only what you "
    "demonstrated: a finding needs a working proof of concept against a lab URL (or, where no "
    "instance runs, a reproducible harness against the checked-out code). If a lab URL stops "
    "answering, give it about five minutes (the app may be restarting); if it is still down, "
    "write that down and finish the scan with what you have. Never keep polling a dead target."
)
_DELIVERABLE = (
    "What a finding looks like when you report it: every vulnerability you report ships with a "
    "working exploit, not a description of one. One script per finding, production grade -- "
    "written to be run in the field, on an engagement, by someone who was not here and cannot "
    "ask you anything.\n"
    "It works anywhere the software does. The target is an argument -- URL, or host and port, "
    "plus whatever credentials the attack needs -- and nothing of this lab is left in it: no lab "
    "hostname, no port, no path that only exists here. Say which versions it covers and what has "
    "to be true of the target (configuration, privileges, platform, reachable endpoints), and "
    "handle the variation you cannot see: a different base path, a reverse proxy in front, "
    "another port, a self-signed certificate, a session that has to be carried.\n"
    "It is built like a tool, not a snippet. A real command line with --help and sensible "
    "defaults; the standard library where it can be, and any dependency pinned and named in the "
    "header; connect and read timeouts on every request, with a bounded retry and a clear "
    "message instead of a traceback when something is unreachable, unexpected or rate-limited; "
    "quiet by default, verbose on a flag, and a machine-readable mode so it can be driven over a "
    "list of hosts; a proxy option, so it can be put through an intercepting proxy; distinct, "
    "documented exit codes for vulnerable, not vulnerable, and could not tell. The header says "
    "what it is: the advisory id, the affected versions, what it proves, and one example command "
    "line that runs it.\n"
    "It proves impact and stops there. A marker payload rather than damage, no destroyed data, "
    "no target left broken, nothing written that it does not remove or name so it can be found, "
    "and no third party touched. Running it twice from a clean state gives the same answer, and "
    "it says for itself whether it worked -- a plain yes or no, with the evidence under it.\n"
    "Report it as what it is. An exploit that only works against this lab instance, or only "
    "under conditions you could not generalise, is not finished: say so plainly, and say what is "
    "missing, instead of passing it off as a working one."
)
# A reused deployment was checked when it came up; this re-check is short.
_PREPARE_PROBE_SECONDS = 60


def _ids(advisory: dict[str, Any] | None) -> list[str]:
    """The advisory's own id and its aliases, for finding the fix by message."""
    advisory = advisory or {}
    found = [advisory.get("id"), *(advisory.get("aliases") or [])]
    return [str(x) for x in found if x]


def _clip(text: str, limit: int) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[:limit] + " ..."


class Lab:
    def __init__(
        self,
        data_dir: Path,
        jobs: JobManager,
        *,
        runner: Any = None,
        allow_local_repos: bool | None = None,
        advisory_fetch: Any = None,
        setup_ask: Any = None,
    ) -> None:
        self.data_dir = data_dir
        self.jobs = jobs
        self.projects = Projects(data_dir, allow_local_repos=allow_local_repos)
        self.hosts = LabHosts(data_dir, runner or run_command)
        self.deployer = Deployer(self.projects, runner, self.hosts)
        self.setup = SetupAgent(self.projects, self.deployer, ask=setup_ask)
        self.advisory_fetch = advisory_fetch
        jobs.preparer = self.prepare
        jobs.exit_hooks.append(self.on_scan_exit)

    # -- advisories ----------------------------------------------------------------

    def resolve_advisory(self, query: str) -> dict[str, Any]:
        advisory = lab_advisory.resolve(query, fetch=self.advisory_fetch)
        repos = {fix["repo_url"] for fix in advisory["fixes"]}
        matches = [
            {"id": p["id"], "name": p["name"]}
            for p in self.projects.all()
            if any(same_repo(p["repo_url"], repo) for repo in repos)
        ]
        advisory["projects"] = matches
        return advisory

    # -- launching -------------------------------------------------------------------

    def launch_one_day(self, project_id: str, body: dict[str, Any]) -> str:
        project = self._ready(project_id)
        advisory = body.get("advisory") if isinstance(body.get("advisory"), dict) else None
        # Not simply the named commit and its parent: advisories often name a
        # release, whose parent already carries the fix.
        refs = self.projects.one_day_refs(
            project_id,
            str(body.get("fix") or ""),
            advisory_ids=_ids(advisory),
        )
        fix, vulnerable, caveat = refs["fix"], refs["vulnerable"], refs["note"]
        commit = self.projects.commit_info(project_id, fix)
        patched_ref = str(body.get("patched_ref") or "").strip()
        patched = self.projects.resolve(project_id, patched_ref) if patched_ref else fix
        reproduce = body.get("reproduce", True) is not False

        slots = {"patched": patched}
        if reproduce:
            slots["vulnerable"] = vulnerable
        deployed = self._deploys(project)
        lab = self._lab_meta(project, "one_day", slots, deployed)
        lab["fix"] = fix
        lab["advisory_id"] = (advisory or {}).get("id")
        lab["vulnerable_note"] = caveat
        # For a release there is no single patch to read: show what the release changed.
        patch = (
            self.projects.range_text(project_id, vulnerable, fix)
            if refs["kind"] == "release"
            else self.projects.patch_text(project_id, fix)
        )
        instruction = self.one_day_instruction(
            project, commit, lab, advisory, patch, str(body.get("instruction") or ""),
            caveat=caveat,
        )  # fmt: skip
        title = f"1-day · {project['name']} · {lab['advisory_id'] or fix[:10]}"
        return self._launch(project, lab, instruction, body, ONE_DAY_SKILLS, title, "standard")

    def launch_zero_day(self, project_id: str, body: dict[str, Any]) -> str:
        project = self._ready(project_id)
        ref = str(body.get("ref") or project.get("default_branch") or "HEAD")
        sha = self.projects.resolve(project_id, ref)
        lab = self._lab_meta(project, "zero_day", {"target": sha}, self._deploys(project))
        lab["ref"] = ref
        instruction = self.zero_day_instruction(project, ref, lab, str(body.get("focus") or ""))
        title = f"0-day · {project['name']} · {ref if len(ref) < 30 else sha[:10]}"
        return self._launch(project, lab, instruction, body, ZERO_DAY_SKILLS, title, "deep")

    def launch_watch_diff(
        self,
        project_id: str,
        base: str,
        head: str,
        commits: list[dict[str, Any]],
        body: dict[str, Any],
    ) -> str:
        project = self._ready(project_id)
        deployed = bool((project.get("watch") or {}).get("deploy")) and self._deploys(project)
        lab = self._lab_meta(project, "watch_diff", {"watch": head}, deployed)
        lab.update(base=base, head=head)
        lines = [
            f"LAB COMMIT REVIEW: {project['name']} ({project['repo_url']})",
            f"New commits since {base[:12]} up to {head[:12]}:",
            *(f"- {c['sha'][:10]} {c['subject'][:120]}" for c in commits[:40]),
            "",
            self._where(project, lab),
            "Review these changes for vulnerabilities they introduce, re-introduce or newly make "
            "reachable, and for security controls they weaken or remove. Follow a change into "
            "the code it touches where that decides exploitability.",
            "",
            _RULES,
            "",
            _DELIVERABLE,
        ]
        title = f"watch · {project['name']} · {base[:7]}..{head[:7]}"
        body = {**body, "scope_mode": "diff", "diff_base": base}
        return self._launch(project, lab, "\n".join(lines), body, WATCH_SKILLS, title, "standard")

    def launch_silent_fix(
        self, project_id: str, commit: dict[str, Any], body: dict[str, Any]
    ) -> str:
        """A 1-day hunt on a commit that looks like an unannounced security fix."""
        project = self._ready(project_id)
        fix = commit["sha"]
        info = self.projects.commit_info(project_id, fix)
        if not info["parents"]:
            raise LabError("The commit has no parent.")
        deployed = bool((project.get("watch") or {}).get("deploy")) and self._deploys(project)
        slots = {"watch-fixed": fix, "watch-vuln": info["parents"][0]}
        lab = self._lab_meta(project, "silent_fix", slots, deployed)
        lab["fix"] = fix
        preface = (
            "This commit was flagged by the lab's commit watcher because it looks like a security "
            "fix that may not have an advisory yet. First decide from the code whether it really "
            "closes a vulnerability. If it does not, say so in one line and finish. If it does, "
            "treat it as a 1-day: reproduce, test the fix, hunt bypasses and variants."
        )
        instruction = self.one_day_instruction(
            project, info, lab, None, self.projects.patch_text(project_id, fix), preface,
            vulnerable_slot="watch-vuln", patched_slot="watch-fixed",
        )  # fmt: skip
        title = f"silent fix? · {project['name']} · {fix[:10]}"
        return self._launch(project, lab, instruction, body, ONE_DAY_SKILLS, title, "standard")

    def _launch(
        self,
        project: dict[str, Any],
        lab: dict[str, Any],
        instruction: str,
        body: dict[str, Any],
        skills: list[str],
        title: str,
        default_mode: str,
    ) -> str:
        self._check_slots(project["id"], lab)
        targets: list[str] = []
        for slot, sha in lab["slots"].items():
            targets.append(str(self.projects.tree_path(project["id"], slot, sha)))
            if lab["urls"].get(slot):
                targets.append(lab["urls"][slot])
        extra_skills = [s for s in body.get("skills") or [] if isinstance(s, str)]
        payload = {
            "targets": targets,
            "scan_mode": body.get("scan_mode") or default_mode,
            "instruction": _clip(instruction, _MAX_INSTRUCTION),
            "max_budget_usd": body.get("max_budget_usd"),
            "max_turns": body.get("max_turns"),
            "scope_mode": body.get("scope_mode") or "full",
            "diff_base": body.get("diff_base"),
            "skills": list(dict.fromkeys([*skills, *extra_skills])),
            "mcp_servers": body.get("mcp_servers") or [],
            "title": body.get("title") or title,
        }
        kind = {"one_day": "1day", "zero_day": "0day"}.get(
            lab["kind"], lab["kind"].replace("_", "-")
        )
        payload["run_name"] = f"{kind}-{project['id']}-{secrets.token_hex(2)}"
        request = LaunchRequest.from_payload(payload)
        request.lab = lab
        request.sandbox_network = network_name(project["id"]) if lab["deployed"] else None
        return self.jobs.launch(request)

    # -- preparing a run ------------------------------------------------------------------

    def prepare(self, name: str, lab: dict[str, Any], start: Callable[[], None]) -> None:
        """Bring a run's versions up in the background, then start it."""
        threading.Thread(
            target=self._prepare, args=(name, lab, start), name=f"lab-prepare-{name}", daemon=True
        ).start()

    def _prepare(self, name: str, lab: dict[str, Any], start: Callable[[], None]) -> None:
        project_id = str(lab.get("project") or "")
        try:
            for slot, sha in (lab.get("slots") or {}).items():
                if not self.jobs.still_preparing(name):
                    return
                if lab.get("deployed"):
                    self.jobs.note(name, f"Lab: bringing up {slot} ({sha[:12]}) ...")
                    self.deployer.deploy(project_id, slot, sha, wait=True)
                    state = self.deployer.wait_until_settled(project_id, slot)
                    deployment = (self.projects.require(project_id).get("deployments") or {}).get(
                        slot
                    ) or {}
                    if state != "up":
                        raise LabError(
                            f"the {slot} deployment did not come up: "
                            f"{deployment.get('error') or state}"
                        )
                    self._check_answers(project_id, slot, lab, deployment)
                    self.jobs.note(name, f"Lab: {slot} is up at {deployment.get('url')}")
                else:
                    self.projects.checkout(project_id, slot, sha)
                    self.jobs.note(name, f"Lab: checked out {slot} ({sha[:12]})")
        except LabError as exc:
            self.jobs.fail(name, str(exc))
            return
        except Exception as exc:
            logger.exception("lab preparation of %s failed", name)
            self.jobs.fail(name, f"unexpected error: {exc}")
            return
        if self.jobs.still_preparing(name):
            try:
                start()
            except LaunchError as exc:
                self.jobs.fail(name, str(exc))

    def _check_answers(
        self, project_id: str, slot: str, lab: dict[str, Any], deployment: dict[str, Any]
    ) -> None:
        """The scan only starts once the URL its agents were given answers."""
        url = (lab.get("urls") or {}).get(slot) or deployment.get("url")
        if deployment.get("url") and url != deployment.get("url"):
            raise LabError(
                f"this scan was given {url}, but the {slot} app now runs at "
                f"{deployment.get('url')} (its port changed). Launch a new scan."
            )
        problem = self.deployer.probe(
            project_id, url, _PREPARE_PROBE_SECONDS, host=deployment.get("host") or None
        )
        if problem:
            project = self.projects.require(project_id)
            hint = self.deployer.port_hint(project) if problem.startswith("Nothing") else ""
            raise LabError(f"the {slot} app does not answer. {problem} {hint}".strip())

    def on_scan_exit(self, name: str) -> None:
        """Free what a finished run used, unless another run still needs it.

        Deployments are torn down and checkouts removed to give the disk back;
        resuming the run later brings them back (see :meth:`prepare`).
        """
        job = self.jobs.read_job(name) or {}
        lab = (job.get("request") or {}).get("lab")
        if not isinstance(lab, dict):
            return
        project_id = str(lab.get("project") or "")
        project = self.projects.get(project_id)
        if project is None or not (project.get("deploy") or {}).get("auto_teardown", True):
            return
        for slot, sha in (lab.get("slots") or {}).items():
            if self.slot_users(project_id, slot, exclude=name):
                continue
            deployment = (project.get("deployments") or {}).get(slot) or {}
            try:
                if deployment.get("sha") == sha:
                    if lab.get("deployed"):
                        self.deployer.teardown(project_id, slot)
                        self.jobs.note(name, f"Lab: tore down {slot} after the scan ended.")
                    continue
                self.projects.remove_tree(
                    project_id, self.projects.tree_path(project_id, slot, sha)
                )
            except LabError as exc:
                logger.warning("lab cleanup after %s failed: %s", name, exc)

    # -- helpers ------------------------------------------------------------------------

    def _ready(self, project_id: str) -> dict[str, Any]:
        project = self.projects.require(project_id)
        if project.get("state") != "ready":
            raise LabError("The repository is not cloned yet.")
        return project

    @staticmethod
    def _deploys(project: dict[str, Any]) -> bool:
        deploy = project.get("deploy") or {}
        mode = deploy.get("mode") or "none"
        if mode == "compose" and not (deploy.get("compose_file") and deploy.get("entry_service")):
            raise LabError("Finish the deployment settings: compose file and entry service.")
        if mode == "image" and not deploy.get("image"):
            raise LabError("Finish the deployment settings: the image to run.")
        if mode == "auto" and not ((deploy.get("recipe") or {}).get("compose")):
            raise LabError("Generate the deployment first (Setup -> Set up with AI).")
        return mode != "none"

    def _lab_meta(
        self, project: dict[str, Any], kind: str, slots: dict[str, str], deployed: bool
    ) -> dict[str, Any]:
        if deployed and self.deployer.detect_port(project["id"]) is not None:
            project = self.projects.require(project["id"])
        urls = {slot: self.deployer.url_for(project, slot) if deployed else None for slot in slots}
        return {
            "project": project["id"],
            "project_name": project["name"],
            "repo_url": project["repo_url"],
            "kind": kind,
            "slots": slots,
            "urls": urls,
            "deployed": deployed,
        }

    def slot_users(self, project_id: str, slot: str, *, exclude: str | None = None) -> list[str]:
        """Active or preparing runs of ``project_id`` that use ``slot``."""
        users = []
        for path in self.jobs.jobs_dir.glob("*.json"):
            name = path.stem
            if name == exclude:
                continue
            job = self.jobs.read_job(name) or {}
            lab = (job.get("request") or {}).get("lab") or {}
            uses = lab.get("project") == project_id and slot in (lab.get("slots") or {})
            if uses and self.jobs.is_active(name):
                users.append(name)
        return users

    def _check_slots(self, project_id: str, lab: dict[str, Any]) -> None:
        """A slot in use by a running scan cannot switch to another version."""
        for slot, sha in lab["slots"].items():
            for user in self.slot_users(project_id, slot):
                job = self.jobs.read_job(user) or {}
                theirs = (((job.get("request") or {}).get("lab") or {}).get("slots") or {}).get(
                    slot
                )
                if theirs != sha:
                    raise LabError(
                        f"The {slot} slot is in use by the running scan '{user}' at another "
                        "version. Stop it or wait for it to finish."
                    )

    def _where(
        self, project: dict[str, Any], lab: dict[str, Any], labels: dict[str, str] | None = None
    ) -> str:
        lines = ["Versions in this lab:"]
        for slot, sha in lab["slots"].items():
            label = (labels or {}).get(slot, slot.upper())
            tree = self.projects.tree_path(project["id"], slot, sha).name
            url = lab["urls"].get(slot)
            running = f"running at {url}" if url else "not deployed (source only)"
            lines.append(f"- {label} at commit {sha[:12]}: source checkout '{tree}', {running}")
        recipe = (project.get("deploy") or {}).get("recipe") or {}
        if lab["deployed"] and (project.get("deploy") or {}).get("mode") == "auto":
            if recipe.get("credentials"):
                lines.append(f"Login set up by the lab: {_clip(str(recipe['credentials']), 500)}")
            if recipe.get("notes"):
                lines.append(f"How the lab set it up: {_clip(str(recipe['notes']), 1500)}")
        if not lab["deployed"]:
            lines.append(
                "No instance is deployed. Where a finding needs a running app, build and run the "
                "relevant part inside your sandbox, or prove it with a harness against the code."
            )
        return "\n".join(lines)

    def one_day_instruction(
        self,
        project: dict[str, Any],
        commit: dict[str, Any],
        lab: dict[str, Any],
        advisory: dict[str, Any] | None,
        patch: str,
        extra: str,
        *,
        vulnerable_slot: str = "vulnerable",
        patched_slot: str = "patched",
        caveat: str = "",
    ) -> str:
        labels = {vulnerable_slot: "VULNERABLE (before the fix)", patched_slot: "PATCHED"}
        lines = [f"LAB 1-DAY RESEARCH: {project['name']} ({project['repo_url']})"]
        if advisory:
            ident = " / ".join(
                x for x in [advisory.get("id"), *advisory.get("aliases", [])[:3]] if x
            )
            lines.append(f"Advisory: {ident}")
            if advisory.get("cwes"):
                lines.append(f"CWE: {', '.join(advisory['cwes'])}")
            if advisory.get("summary"):
                lines.append(f"Summary: {_clip(advisory['summary'], 400)}")
            if advisory.get("details"):
                lines.append(f"Details: {_clip(advisory['details'], 2500)}")
        lines.append(f'Fix commit: {commit["sha"]} "{commit["subject"][:160]}"')
        if caveat:
            lines.append(f"Note on the vulnerable version: {caveat}")
        lines.append(
            "Before trusting the pair, check that VULNERABLE really is: the fix must be absent "
            "from its source. If it is already there, say so and stop rather than reporting a "
            "proof-of-concept that proves nothing."
        )
        lines += ["", self._where(project, lab, labels), ""]
        if vulnerable_slot not in lab["slots"]:
            lines.append(
                "Only the patched version is deployed: reason about the original bug from the "
                "patch, then go straight to bypasses and variants."
            )
        lines += [
            "Work in this order (the research/one_day skill has the details):",
            "1. From the patch, state the root cause and the exact invariant the fix restores.",
            "2. Reproduce the original bug on VULNERABLE and keep the working PoC.",
            "3. Replay that PoC against PATCHED.",
            "4. Attack the fix: other encodings and parsers, sibling entry points and methods, "
            "paths that skip the new check, edge cases the check gets wrong.",
            "5. Variant analysis: find the same root-cause pattern elsewhere in the code base and "
            "test every candidate on PATCHED.",
            "For every finding say whether it works on PATCHED (a new vulnerability: a bypass or "
            "a variant) or only on VULNERABLE (the known bug, reproduced).",
        ]
        if extra.strip():
            lines += ["", "Operator notes:", _clip(extra, 3000)]
        lines += ["", _RULES, "", _DELIVERABLE, "", "The fix:", "```diff", patch, "```"]
        return "\n".join(lines)

    def zero_day_instruction(
        self, project: dict[str, Any], ref: str, lab: dict[str, Any], focus: str
    ) -> str:
        lines = [
            f"LAB 0-DAY RESEARCH: {project['name']} ({project['repo_url']}) at {ref}",
            "",
            self._where(project, lab),
            "",
            "Find vulnerabilities that are not yet known in this version (the research/zero_day "
            "skill has the method): map the attack surface from the source, run the static "
            "triage, review backwards from dangerous sinks, then prove each candidate on the "
            "running instance. Check the project's published advisories, SECURITY.md and "
            "changelog, and do not re-report a known issue as new.",
        ]
        if focus.strip():
            lines += ["", "Focus areas from the operator:", _clip(focus, 4000)]
        lines += ["", _RULES, "", _DELIVERABLE]
        return "\n".join(lines)


__all__ = ["Lab"]
