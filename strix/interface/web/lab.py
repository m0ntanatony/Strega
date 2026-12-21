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

import contextlib
import logging
import os
import secrets
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.interface.web import (
    lab_advisory,
    lab_memory,
    lab_sast,
    research_sources,
    software_kind,
)
from strix.interface.web.jobs import LaunchError, LaunchRequest
from strix.interface.web.lab_autodeploy import SetupAgent
from strix.interface.web.lab_deploy import Deployer, network_name, run_command
from strix.interface.web.lab_hosts import LabHosts
from strix.interface.web.lab_oob import Oob
from strix.interface.web.lab_projects import (
    PRODUCT,
    LabError,
    Projects,
    bench_min_free_bytes,
    disk_free,
    same_repo,
)


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.interface.web.jobs import JobManager


logger = logging.getLogger(__name__)

_MAX_INSTRUCTION = 19_000
ONE_DAY_SKILLS = ["research/one_day"]
#: Added to whichever list a launch was given, when the target is not a
#: service. Appended per launch: the lists above are shared by every run.
BENCH_SKILL = "bench"
ZERO_DAY_SKILLS = ["research/zero_day", "custom/source_aware_sast"]
#: Rounds a lab run's goals may take it back to work before it settles. The
#: goals loop also stops by itself after three rounds that filed nothing new.
LAB_GOAL_ROUNDS = 8
#: How the instruction names a target that is not a service.
_SOFTWARE_NOUN = {
    software_kind.LIBRARY: "a library that other programs link or import",
    software_kind.LOCAL: "a binary that runs on a host",
}
_HIGH_CRIT = (
    "server-side high or critical (path traversal to RCE, SSRF and SSRF to RCE, RCE, LFI "
    "and LFI to RCE, SQL injection)"
)


def lab_goals(lab: dict[str, Any], focus: str = "") -> list[str]:
    """What a lab run must reach before it may stop.

    A goal is met only by citing a finding or a coverage row that exists, so
    each one is something the run can actually close: a verdict per surface,
    not "find a bug". That is the point -- without goals a run stops the first
    time its agent decides it is done, which is usually the first dead end.

    Mapping and verifying runs get none: a map is a quick inventory by design,
    and a verifier pushed to try again is a verifier pushed to say yes.
    """
    kind, phase = str(lab.get("kind") or ""), str(lab.get("phase") or "")
    if kind == "one_day":
        name = str(lab.get("advisory_id") or "") or f"the fix in {str(lab.get('fix') or '')[:10]}"
        goals = [
            f"Reproduce the vulnerability behind {name} on the vulnerable build with a working "
            "exploit, and file it as a finding with the request and response as evidence.",
            "Run the same exploit, and its obvious variants, against the patched build and "
            "record in coverage whether the fix holds; a variant that still works is filed as "
            "a finding.",
        ]
        if "vulnerable" not in (lab.get("slots") or {}):
            goals = goals[1:]
        elif "patched" not in (lab.get("slots") or {}):
            # A vendor that publishes no fixed build: there is nothing to replay against.
            goals = goals[:1]
        return goals
    if kind == "zero_day" and phase not in {"map", "verify"}:
        where = f"the area named in the task ({focus.strip()[:200]})" if focus.strip() else (
            "the application"
        )
        return [
            f"Every entry point in {where} that reaches a dangerous sink (file access, command "
            "execution, outbound request, SQL, deserialization, template rendering) has a "
            "coverage row saying how it was tested and what stopped it -- or a finding.",
            f"Every candidate {_HIGH_CRIT} that came up is either proven end to end on the "
            "running instance and filed, or recorded in coverage with the exact reason it is "
            "not exploitable.",
        ]
    if kind == "watch_diff":
        return [
            "Every security-relevant change in the diff is either filed as a finding or "
            "recorded in coverage with why it is safe.",
        ]
    if kind == "silent_fix":
        return [
            "Record in coverage whether this commit fixes a vulnerability, citing the code "
            "that shows it.",
            "If it does, the vulnerability is reproduced on the parent commit and filed as a "
            "finding, and the fixed build is tested for a bypass.",
        ]
    return []


#: A phased hunt (see :mod:`lab_campaign`) runs the same lab three ways. One
#: agent given "find 0-days in this monorepo" is a lottery; these are not.
PHASES = {
    "map": (
        "THIS RUN MAPS, IT DOES NOT EXPLOIT. Build the inventory the later runs work from: "
        "every entry point (route, handler, job, CLI, plugin hook) with its auth requirement, "
        "the trust boundaries, and every dangerous sink with the file it lives in. Record one "
        "coverage entry per surface you inventory, outcome needs_follow_up, with the file and "
        "why it is worth review -- that ledger is this run's deliverable and the next runs are "
        "built from it. Spend nothing on exploitation here: if you find something obvious, "
        "record it as a lead and move on. Finish inside your budget by going wide, not deep."
    ),
    "review": (
        "THIS RUN REVIEWS ONE AREA AND PROVES WHAT IT FINDS. The area is named below; stay in "
        "it. Review backwards from the sinks in your area to an entry point, check every path "
        "(a missing check on one of several paths is the classic bug), and prove each candidate "
        "end to end on the running instance. Record a coverage entry per surface, closed or not."
    ),
    "verify": (
        "THIS RUN VERIFIES SOMEBODY ELSE'S WORK AND NOTHING ELSE. The findings and the exploit "
        "scripts from the hunt that just finished are in the run directory given as one of your "
        "targets. For each finding: read the exploit, run it against the lab URL exactly as "
        "documented, from a clean state, and record whether it reproduces. Then check it is not "
        "one of the published advisories listed above, and that its claimed impact matches what "
        "you observed. Report, for every finding: reproduced / not reproduced / known issue, "
        "with the command you ran and its output. Fix an exploit that is merely fragile and say "
        "so; do not rewrite what the finding claims. A finding whose exploit does not reproduce "
        "is not a finding -- say that plainly in your report, because it is the whole point of "
        "this run. Do not hunt for anything new."
    ),
}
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
#: A single 0-day run does the phases of a campaign itself, with sub-agents:
#: one run, one scan-list entry, the work still split the way a team would.
_TEAM = (
    "HOW TO WORK: this is one run, and you lead a team in it. Do the work with sub-agents "
    "(create_agent), not alone:\n"
    "1. Map first, yourself or with one mapping sub-agent: every entry point (route, handler, "
    "job, CLI, plugin hook) with its auth requirement, the trust boundaries, and every dangerous "
    "sink with the file it lives in. Record one coverage entry per surface, outcome "
    "needs_follow_up. Exploit nothing yet.\n"
    "2. Split the map into areas -- at most 8, by feature or trust boundary, riskiest first -- "
    "and give each to its own sub-agent created with inherit_context=false. Its task names the "
    "area, the files and sinks in it, the lab URLs, and what is already covered; it reviews "
    "backwards from the sinks to an entry point, checks every path, proves each candidate end "
    "to end on the running instance, and records a coverage entry per surface. Run a few at "
    "once. A sub-agent whose area is large may split it the same way.\n"
    "3. Wait for them, read what they filed (list_reports), and send a fresh sub-agent to any "
    "area that came back thin.\n"
    "Do not finish while an area from the map has no coverage."
)
#: Every finding is re-run by an agent that did not write it, inside the run.
_CHECK = (
    "BEFORE YOU FINISH: have every finding checked by a sub-agent that did not write it. "
    "Create it with inherit_context=false; its task lists each finding with the path to its "
    "exploit script and the lab URLs, and nothing about how they were found. It runs each "
    "exploit exactly as documented, from a clean state, and answers per finding: reproduced or "
    "not, with the command it ran and the output. It may fix a merely fragile script and say "
    "so; it does not change what a finding claims. A finding whose exploit does not reproduce "
    "is not a finding: say so plainly in your final report. The agent that wrote an exploit is "
    "the worst judge of whether it runs."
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


def _project_slug(project: dict[str, Any]) -> str:
    from strix.interface.web.research import slug  # noqa: PLC0415 - cycle

    return slug(str(project.get("name") or project.get("id") or "project"), 40)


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
        # What earlier hunts covered, and what the project has already published.
        self.memory = lab_memory.Memory(data_dir)
        # opengrep and gitleaks, run once per commit by the server, not by the hunt.
        self.sast = lab_sast.Baseline(data_dir, runner=runner)
        # Somewhere for a blind bug to call back to, since the lab reaches nothing outside.
        self.oob = Oob(data_dir, runner=runner)
        self.deployer.resolver = self._resolver
        # Set by the web state: the research repository, when there is one.
        self.research: Any = None
        self._advisories: dict[str, tuple[float, list[dict[str, str]]]] = {}
        jobs.preparer = self.prepare
        jobs.exit_hooks.append(self.on_scan_exit)
        #: Set by the web server: whether a run that just exited is about to
        #: be resumed by its goals (see ``GoalKeeper.will_continue``).
        self.goals_pending: Callable[[str], bool] | None = None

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
        if project.get("kind") == PRODUCT:
            return self._launch_vendor_one_day(project, body, advisory)
        # Not simply the named commit and its parent: advisories often name a
        # release, whose parent already carries the fix.
        refs = self.projects.one_day_refs(
            project_id,
            str(body.get("fix") or ""),
            advisory_ids=_ids(advisory),
            advisory_fixes=[
                str(f.get("sha") or "")
                for f in (advisory or {}).get("fixes") or []
                if isinstance(f, dict)
                and same_repo(str(f.get("repo_url") or ""), project["repo_url"])
            ],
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
        # For a release, a pull request or a range there is no single commit to
        # read: show everything between the two builds.
        patch = (
            self.projects.range_text(project_id, vulnerable, fix)
            if refs["kind"] in {"release", "pr", "range"}
            else self.projects.patch_text(project_id, fix)
        )
        instruction = self.one_day_instruction(
            project, commit, lab, advisory, patch, str(body.get("instruction") or ""),
            caveat=caveat,
        )  # fmt: skip
        title = f"1-day · {project['name']} · {lab['advisory_id'] or fix[:10]}"
        return self._launch(project, lab, instruction, body, ONE_DAY_SKILLS, title, "standard")

    def _launch_vendor_one_day(
        self, project: dict[str, Any], body: dict[str, Any], advisory: dict[str, Any] | None
    ) -> str:
        """A 1-day on a vendor build: two versions by tag, and no diff between them.

        ``vulnerable`` and ``fix`` name the vendor's versions (image tags or
        uploaded distributions). Either may be missing -- a vendor that ships
        no fixed image still leaves a vulnerable one to reproduce on -- but
        not both.
        """
        pid = str(project["id"])
        vulnerable_ref = str(body.get("vulnerable") or "").strip()
        fixed_ref = str(body.get("fix") or "").strip()
        patched_ref = str(body.get("patched_ref") or "").strip() or fixed_ref
        reproduce = body.get("reproduce", True) is not False
        slots: dict[str, str] = {}
        if vulnerable_ref and (reproduce or not patched_ref):
            slots["vulnerable"] = self.projects.resolve(pid, vulnerable_ref)
        if patched_ref:
            slots["patched"] = self.projects.resolve(pid, patched_ref)
        if not slots:
            raise LabError("Name the vulnerable version, the fixed one, or both.")
        project = self.projects.require(pid)
        deployed = self._deploys(project)
        if not deployed:
            raise LabError(
                "A vendor build has no source to read, so a 1-day needs it running: "
                "set how it is deployed in Setup first."
            )
        lab = self._lab_meta(project, "one_day", slots, deployed)
        lab["fix"] = slots.get("patched", "")
        lab["advisory_id"] = (advisory or {}).get("id")
        lab["vulnerable_note"] = ""
        instruction = self.vendor_one_day_instruction(
            project, lab, advisory, str(body.get("instruction") or "")
        )
        tags = project.get("tags") or {}
        shown = " → ".join(str(tags.get(sha) or sha[:10]) for sha in slots.values())
        title = f"1-day · {project['name']} · {lab['advisory_id'] or shown}"
        return self._launch(project, lab, instruction, body, ONE_DAY_SKILLS, title, "standard")

    def launch_zero_day(self, project_id: str, body: dict[str, Any]) -> str:
        project = self._ready(project_id)
        ref = str(body.get("ref") or "").strip() or self.default_target(project_id, project)
        sha = self.projects.resolve(project_id, ref)
        lab = self._lab_meta(project, "zero_day", {"target": sha}, self._deploys(project))
        lab["ref"] = ref
        phase = str(body.get("phase") or "")
        lab["phase"] = phase
        if body.get("verify_of"):
            lab["verify_of"] = str(body["verify_of"])
        instruction = self.zero_day_instruction(
            project, ref, lab, str(body.get("focus") or ""), sha=sha, phase=phase
        )
        label = {"map": "map", "review": "review", "verify": "verify"}.get(phase, "0-day")
        title = f"{label} · {project['name']} · {ref if len(ref) < 30 else sha[:10]}"
        mode = "quick" if phase == "map" else "deep"
        return self._launch(project, lab, instruction, body, ZERO_DAY_SKILLS, title, mode)

    def launch_verify(
        self, project: dict[str, Any], original: dict[str, Any], of: str, body: dict[str, Any]
    ) -> str:
        """Check the findings of a finished run, on the versions it used.

        The same slots at the same commits, so the apps that are already up
        are the ones the exploits are re-run against -- a verifier with a
        deployment of its own would pay for the build twice and leave the
        first one running.
        """
        lab = self._lab_meta(
            project, original["kind"], dict(original["slots"]), original["deployed"]
        )
        lab["phase"] = "verify"
        lab["verify_of"] = of
        lab["ref"] = original.get("ref") or ""
        labels = {"vulnerable": "VULNERABLE (before the fix)", "patched": "PATCHED"}
        lines = [
            f"LAB VERIFICATION: {project['name']} ({project['repo_url']})",
            "",
            self._where(project, lab, labels),
            "",
            PHASES["verify"],
        ]
        bench = self.bench_verify_block(lab)
        if bench:
            lines += ["", bench]
        known = lab_memory.advisory_text(self.known_advisories(project))
        if known:
            lines += ["", _clip(known, 4000)]
        if lab.get("oob"):
            lines += ["", self.oob.text(str(lab["oob"]))]
        lines += ["", str(body.get("focus") or ""), "", _RULES]
        title = f"verify · {project['name']} · {of}"
        return self._launch(project, lab, "\n".join(lines), body, ZERO_DAY_SKILLS, title, "quick")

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
            *self._check_lines(project, lab),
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
        self._require_bench_room(lab)
        self._check_slots(project["id"], lab)
        targets: list[str] = []
        for slot, sha in lab["slots"].items():
            targets.append(str(self.projects.tree_path(project["id"], slot, sha)))
            if lab["urls"].get(slot):
                targets.append(lab["urls"][slot])
        for extra in body.get("extra_targets") or []:
            if isinstance(extra, str) and extra:
                targets.append(extra)
        extra_skills = [s for s in body.get("skills") or [] if isinstance(s, str)]
        if software_kind.clean(lab.get("software")) != software_kind.SERVICE:
            skills = [*skills, BENCH_SKILL]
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
        # Lab runs keep going until their goals are met, like an operator's
        # scan with goals; ``"goals": []`` in the body turns that off.
        goals = body.get("goals")
        if goals is None and os.environ.get("STRIX_LAB_GOALS", "1") != "0":
            goals = lab_goals(lab, str(body.get("focus") or ""))
        if goals:
            payload["goals"] = goals
            payload["goal_rounds"] = body.get("goal_rounds") or LAB_GOAL_ROUNDS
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
                    self._oob_first(name, project_id, lab)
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
                    self._start_oob(name, project_id, lab, deployment)
                else:
                    self.projects.checkout(project_id, slot, sha)
                    self.jobs.note(name, f"Lab: checked out {slot} ({sha[:12]})")
                self._static_pass(name, project_id, slot, sha, lab)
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

    def _oob_first(self, name: str, project_id: str, lab: dict[str, Any]) -> None:
        """Start the listener before the app, when the app resolves through it."""
        project = self.projects.get(project_id) or {}
        if not (project.get("deploy") or {}).get("oob_dns") or not lab.get("oob"):
            return
        with contextlib.suppress(LabError, OSError):
            self.deployer.ensure_network(project_id)
            if self.oob.start(project_id):
                self.jobs.note(name, "Lab: the app will resolve names through the lab listener.")

    def _resolver(self, project_id: str) -> str:
        """The listener's address, for an app whose resolver should point at it."""
        project = self.projects.get(project_id) or {}
        if not (project.get("deploy") or {}).get("oob_dns"):
            return ""
        with contextlib.suppress(LabError, OSError):
            return self.oob.address(project_id)
        return ""

    def _start_oob(
        self, name: str, project_id: str, lab: dict[str, Any], deployment: dict[str, Any]
    ) -> None:
        """Bring the out-of-band listener up beside the app.

        One per project, shared by the slots on that network, and
        best-effort: without it a hunt loses blind bugs, not the whole run.
        An app on a remote host cannot reach a container here, so it is
        skipped there rather than advertised and silent.
        """
        if not lab.get("oob"):
            return
        if deployment.get("host"):
            lab["oob"] = ""
            self.jobs.note(name, "Lab: no out-of-band listener (the app runs on another host).")
            return
        try:
            host = self.oob.start(project_id)
        except Exception:  # noqa: BLE001 - never worth failing a hunt over
            logger.info("the lab's listener did not start", exc_info=True)
            host = ""
        if host:
            self.jobs.note(name, f"Lab: out-of-band listener at http://{host}/")
        else:
            self.jobs.note(
                name, "Lab: the out-of-band listener did not start; blind callbacks will not "
                "be recorded."
            )

    def _static_pass(
        self, name: str, project_id: str, slot: str, sha: str, lab: dict[str, Any]
    ) -> None:
        """Run the static baseline for this commit, or reuse the cached one.

        Deterministic work the hunt should not spend model budget on. A
        failure here is worth a note and nothing more: the hunt can still run.
        """
        if lab.get("kind") not in {"zero_day", "watch_diff"}:
            return
        try:
            tree = self.projects.tree_path(project_id, slot, sha)
            cached = self.sast.get(project_id, sha) is not None
            if not cached:
                self.jobs.note(name, f"Lab: static pass over {slot} ({sha[:12]}) ...")
            result = self.sast.ensure(project_id, sha, tree)
            if not result.get("ran"):
                self.jobs.note(name, f"Lab: the static pass did not run ({result.get('error')}).")
            elif not cached:
                self.jobs.note(
                    name, f"Lab: static pass found {len(result.get('leads') or [])} lead(s)."
                )
        except Exception as exc:  # noqa: BLE001 - a lead-finder, not the hunt
            logger.info("the static pass failed", exc_info=True)
            self.jobs.note(name, f"Lab: the static pass did not run ({exc}).")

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
        if self.goals_pending is not None and self.goals_pending(name):
            # Its goals are open and it is about to be resumed: tearing the
            # app down only to bring it back, or verifying half the work,
            # helps nobody. This runs again once the goals settle.
            self.jobs.note(name, "Lab: keeping the app up while the goals are judged.")
            return
        project_id = str(lab.get("project") or "")
        # Before anything is torn down: keep what this run learned.
        self._remember(name, project_id, lab)
        project = self.projects.get(project_id)
        if project is None:
            return
        if self._verify_after(name, lab, project):
            # The verifier holds the slots; it tears them down when it is done.
            return
        if not (project.get("deploy") or {}).get("auto_teardown", True):
            # The app stays up on purpose, but its idle clock starts here: the
            # reaper will take it down if nothing wants it again (lab_reaper).
            for slot in (lab.get("slots") or {}):
                self.deployer.touch(project_id, str(slot))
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
                        if lab.get("oob") and not self.project_users(project_id, exclude=name):
                            with contextlib.suppress(LabError, OSError):
                                self.oob.stop(project_id)
                    continue
                self.projects.remove_tree(
                    project_id, self.projects.tree_path(project_id, slot, sha)
                )
            except LabError as exc:
                logger.warning("lab cleanup after %s failed: %s", name, exc)

    def _verify_after(self, name: str, lab: dict[str, Any], project: dict[str, Any]) -> bool:
        """Check a campaign review run's findings in a run of their own.

        Only a phased campaign, which asked for separate runs, gets this: a
        single hunt checks its own findings with a sub-agent that did not
        write them (``_CHECK`` in its brief). The verifier re-runs each
        exploit against the instance while it is still up, which is why this
        happens here, before teardown.
        """
        if (
            # One run checks its own findings with a sub-agent (_CHECK). Only a
            # campaign, which asked for separate runs, gets a verifier run.
            lab.get("phase") != "review"
            or lab.get("kind") not in {"zero_day", "one_day", "watch_diff"}
            or not lab.get("deployed")
            or not (project.get("deploy") or {}).get("verify_findings", True)
        ):
            return False
        run_dir = self.jobs.runs_dir / name
        findings = lab_memory.findings_of(run_dir)
        if not findings:
            return False
        listed = "\n".join(
            f"- {f['title']}" + (f" ({f['file']})" if f["file"] else "") for f in findings[:40]
        )
        body = {
            "focus": (
                f"The hunt '{name}' reported these {len(findings)} finding(s). Its run "
                f"directory, including any exploit scripts it wrote, is one of your targets "
                f"(the directory named {name}):\n{listed}"
            ),
            "extra_targets": [str(run_dir)],
            "max_budget_usd": (self.jobs.read_job(name) or {}).get("request", {}).get(
                "max_budget_usd"
            ),
        }
        try:
            verifier = self.launch_verify(project, lab, name, body)
        except (LabError, LaunchError) as exc:
            logger.info("could not start a verifier for %s: %s", name, exc)
            self.jobs.note(name, f"Lab: the findings were not independently checked ({exc}).")
            return False
        self.jobs.note(
            name,
            f"Lab: checking those {len(findings)} finding(s) independently in '{verifier}' "
            "before the app is torn down.",
        )
        return True

    def _remember(self, name: str, project_id: str, lab: dict[str, Any]) -> None:
        """Fold a finished run's coverage and findings into the project's memory."""
        if not project_id:
            return
        slots = lab.get("slots") or {}
        sha = str(slots.get("target") or slots.get("vulnerable") or next(iter(slots.values()), ""))
        try:
            self.memory.absorb(
                project_id,
                name,
                self.jobs.runs_dir / name,
                sha=sha,
                kind=str(lab.get("kind") or ""),
            )
        except (OSError, ValueError):
            logger.warning("could not record what %s covered", name, exc_info=True)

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
            "oob": self.oob.host(project["id"]) if deployed else "",
            # Carried on the run so every instruction, and the verifier that
            # reads the run back, know what is being attacked. Projects saved
            # before this field existed have no key at all, so it is cleaned
            # rather than read.
            "software": software_kind.clean(project.get("software")),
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

    def project_users(self, project_id: str, *, exclude: str | None = None) -> list[str]:
        """Active runs of this project, whichever slot they hold."""
        users = []
        for path in self.jobs.jobs_dir.glob("*.json"):
            name = path.stem
            if name == exclude:
                continue
            job = self.jobs.read_job(name) or {}
            lab = (job.get("request") or {}).get("lab") or {}
            if lab.get("project") == project_id and self.jobs.is_active(name):
                users.append(name)
        return users

    def default_target(self, project_id: str, project: dict[str, Any] | None = None) -> str:
        """What to hunt when the operator names no version: the latest release."""
        with contextlib.suppress(LabError):
            release = self.projects.latest_release(project_id)
            if release:
                return release
        project = project or self.projects.require(project_id)
        return str(project.get("default_branch") or "HEAD")

    def known_advisories(self, project: dict[str, Any]) -> list[dict[str, str]]:
        """The project's published advisories, cached for a few hours."""
        repo = str(project.get("repo_url") or "")
        cached = self._advisories.get(repo)
        if cached and time.monotonic() - cached[0] < lab_memory.ADVISORY_TTL:
            return cached[1]
        found = lab_memory.advisories(repo, fetch=self.advisory_fetch)
        self._advisories[repo] = (time.monotonic(), found)
        return found

    def _require_bench_room(self, lab: dict[str, Any]) -> None:
        """Refuse a bench hunt that has nowhere to build, before it fetches anything.

        Checked at launch rather than in the sandbox: by the time ``build.sh``
        runs out of room it has already pulled a toolchain and two source
        trees, and the workspace volume holding them outlives the run.
        """
        if software_kind.clean(lab.get("software")) == software_kind.SERVICE:
            return
        free, needed = disk_free(self.data_dir), bench_min_free_bytes()
        if free < needed:
            raise LabError(
                f"Not enough disk to build a bench: {free / 1024**3:.1f} GB free, a bench hunt "
                f"keeps at least {needed / 1024**3:.0f} GB "
                "(STRIX_LAB_BENCH_MIN_FREE_GB)."
            )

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
        product = project.get("kind") == PRODUCT
        bench = software_kind.clean(lab.get("software")) != software_kind.SERVICE
        lines = ["Versions in this lab:"]
        for slot, sha in lab["slots"].items():
            label = (labels or {}).get(slot, slot.upper())
            url = lab["urls"].get(slot)
            running = f"running at {url}" if url else "not deployed"
            if product:
                tag = (project.get("tags") or {}).get(sha) or sha[:12]
                lines.append(f"- {label} is version {tag}, {running}")
                continue
            tree = self.projects.tree_path(project["id"], slot, sha).name
            idle = "to be built as part of the bench" if bench else "not deployed (source only)"
            lines.append(
                f"- {label} at commit {sha[:12]}: source checkout '{tree}', "
                f"{running if url else idle}"
            )
        if product:
            lines.append(
                "This is a vendor build: there is no source to read and no diff between the "
                "versions. Work from the running instances -- their behaviour, their responses, "
                "their error messages, the files and binaries inside the container -- and from "
                "what the vendor's own advisories and release notes say changed. Do not report "
                "anything you have not shown against a running instance."
            )
        recipe = (project.get("deploy") or {}).get("recipe") or {}
        if lab["deployed"] and (project.get("deploy") or {}).get("mode") == "auto":
            if recipe.get("credentials"):
                lines.append(f"Login set up by the lab: {_clip(str(recipe['credentials']), 500)}")
            if recipe.get("notes"):
                lines.append(f"How the lab set it up: {_clip(str(recipe['notes']), 1500)}")
        if lab.get("oob"):
            lines.append(self.oob.text(str(lab["oob"])))
        fixtures = str((project.get("deploy") or {}).get("fixtures") or "").strip()
        if lab["deployed"] and fixtures:
            lines.append(
                "Test accounts and data the operator set up for you (use these rather than "
                f"creating your own where they fit):\n{_clip(fixtures, 4000)}"
            )
        if not lab["deployed"] and bench:
            noun = _SOFTWARE_NOUN[software_kind.clean(lab.get("software"))]
            lines.append(
                f"Nothing is deployed and nothing will be: this target is {noun}, not a service. "
                "What you attack is the bench you build yourself."
            )
        elif not lab["deployed"]:
            lines.append(
                "No instance is deployed. Where a finding needs a running app, build and run the "
                "relevant part inside your sandbox, or prove it with a harness against the code."
            )
        return "\n".join(lines)

    @staticmethod
    def bench_block(project: dict[str, Any], lab: dict[str, Any]) -> str:
        """What a hunt on a non-service target is told to build, and what counts as proof.

        A library or a local binary has nothing to deploy and nothing to point
        a URL at, so without this the hunt degrades to agents reading code with
        nothing to run. It names the two builds, the one thing that makes them
        re-usable (``bench/build.sh``) and, for a local binary, the privilege
        boundary without which a root claim from the sandbox means nothing.
        The method is in the research/bench skill; this says which target it
        is being applied to and what the run has to come back with.
        """
        software = software_kind.clean(lab.get("software") or project.get("software"))
        if software == software_kind.SERVICE:
            return ""
        if len(lab.get("slots") or {}) > 1:
            builds = (
                "Build each version listed above into a prefix of its own, the vulnerable one "
                "into /opt/bench/vuln and the patched one into /opt/bench/fixed, each pinned to "
                "the exact release it is."
            )
        else:
            builds = (
                "Build the version above into /opt/bench/vuln, pinned to the exact release it "
                "is. There is no fixed build to compare against until you have a bug; once you "
                "do, build the release that closes it, or your own patch of it, into "
                "/opt/bench/fixed the same way."
            )
        script = (
            "Everything that makes the bench goes in bench/build.sh, and the bench is what that "
            "script produces from nothing: state left in your sandbox cannot be verified, cannot "
            "be re-run, and is worth nothing to the person who reads your report."
        )
        if software == software_kind.LIBRARY:
            return (
                "THE BENCH: this target is a library, so you build the thing you attack (the "
                f"research/bench skill has the method). {builds} In front of each build put a "
                "consumer app -- a small real program that reaches the library through its "
                "ordinary public API, the way the library's own documentation shows -- built "
                "against each of them and served on two ports, so the identical exploit can be "
                f"fired at both. {script} A finding is an attack through the consumer app that "
                "works against the vulnerable build and fails against the fixed one; a crash in "
                "a harness you wrote to crash is a lead, not a finding."
            )
        return (
            "THE BENCH: this target is a binary that runs on a host, so you build the thing you "
            f"attack (the research/bench skill has the method). {builds} Install the binary "
            "setuid root under its own prefix, exactly as the distribution ships it; the fixed "
            f"build gets identical treatment or the comparison says nothing. {script}\n"
            "Your own shell has passwordless sudo, so root obtained there proves nothing at all "
            "and reporting it is worse than reporting nothing. build.sh creates an unprivileged "
            "user, victim, with no sudo entry and no group but its own; the exploit runs only as "
            "that user, through `su - victim` or setpriv, never from your own shell. The proof "
            "is the file /root/strix-proof-<run id> holding this run's id, written by the "
            "exploit itself: check it is absent before the run and read it back after. Then run "
            "the identical exploit against /opt/bench/fixed, where it must fail."
        )

    @staticmethod
    def bench_verify_block(lab: dict[str, Any]) -> str:
        """The checks a verify run makes on a bench finding before it believes it.

        A 1-day or 0-day on a local binary is the one place in the lab where
        the agent and its target share a machine, and that machine gives
        ``pentester`` passwordless sudo. So the exploit's own output is not
        evidence: the verifier has to show the privilege boundary was real,
        that the proof file was not already there, and that the fixed build
        resists. Each is a step of its own because a step folded into prose is
        a step that gets skipped.
        """
        software = software_kind.clean(lab.get("software"))
        if software == software_kind.SERVICE:
            return ""
        rebuild = "Rebuild the bench from nothing by running bench/build.sh"
        trust = "Do not verify against a sandbox somebody else left behind."
        if software == software_kind.LIBRARY:
            return (
                "THE BENCH, BEFORE ANY FINDING IS ACCEPTED: this target is a library, and what "
                "the exploit attacks is the consumer app in front of it. For every finding:\n"
                f"1. {rebuild}, which stands the consumer app up against both builds. "
                f"{trust}\n"
                "2. Fire the exploit at the consumer app on both ports: it must work against the "
                "build from /opt/bench/vuln and fail against the one from /opt/bench/fixed. "
                "Working on both means the bug is in the consumer app and not in the library; "
                "working on neither is not reproduced."
            )
        return (
            "THE BENCH, BEFORE ANY FINDING IS ACCEPTED: this target is a binary that runs on a "
            "host, and your own shell has passwordless sudo, so nothing the exploit printed is "
            "evidence by itself. For every finding, in this order:\n"
            f"1. {rebuild}. {trust}\n"
            "2. Check the privilege boundary is real: `sudo -l -U victim` lists nothing and "
            "`id victim` shows no privileged group. If either fails the finding is not "
            "reproduced, whatever the exploit printed.\n"
            "3. Check that /root/strix-proof-<run id> does not exist before the exploit runs. A "
            "proof file left behind by an earlier round is not a proof.\n"
            "4. Run the exploit as victim and only as victim, through `su - victim` or setpriv, "
            "never from your own shell, then read the proof file back: it must now exist and "
            "hold the run id.\n"
            "5. Run the identical exploit against /opt/bench/fixed. It must fail; if it "
            "succeeds, the fix is not the fix and that is a finding of its own.\n"
            "A finding that fails any of these is recorded as not reproduced."
        )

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
        bench = self.bench_block(project, lab)
        if bench:
            lines += [bench, ""]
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
            "Every report must set works_on_patched: true when your PoC still works against "
            "PATCHED (a new vulnerability: a bypass or a variant, filed under a name of its "
            "own), false when it works only on VULNERABLE (the known bug, reproduced). Run it "
            "against PATCHED before you answer.",
        ]
        lines += self._check_lines(project, lab)
        if extra.strip():
            lines += ["", "Operator notes:", _clip(extra, 3000)]
        lines += ["", _RULES, "", _DELIVERABLE, "", "The fix:", "```diff", patch, "```"]
        return "\n".join(lines)

    def vendor_one_day_instruction(
        self,
        project: dict[str, Any],
        lab: dict[str, Any],
        advisory: dict[str, Any] | None,
        extra: str,
    ) -> str:
        """The 1-day brief for software whose source nobody gave us."""
        labels = {"vulnerable": "VULNERABLE (before the fix)", "patched": "PATCHED"}
        image = str((project.get("deploy") or {}).get("image") or "")
        lines = [f"LAB 1-DAY RESEARCH (vendor build): {project['name']} ({image or 'no image'})"]
        if advisory:
            ident = " / ".join(
                x for x in [advisory.get("id"), *advisory.get("aliases", [])[:3]] if x
            )
            lines.append(f"Advisory: {ident}")
            if advisory.get("cwes"):
                lines.append(f"CWE: {', '.join(advisory['cwes'])}")
            if advisory.get("summary"):
                lines.append(f"Summary: {_clip(advisory['summary'], 600)}")
            if advisory.get("details"):
                lines.append(f"Details: {_clip(advisory['details'], 2500)}")
        notes = str(project.get("install_notes") or "").strip()
        if notes:
            lines += [
                "",
                "What the lab knows about this product and its versions:",
                _clip(notes, 4000),
            ]
        lines += ["", self._where(project, lab, labels), ""]
        if "patched" not in lab["slots"]:
            lines.append(
                "No fixed version runs here (the vendor publishes no image of it): reproduce the "
                "bug on VULNERABLE and say plainly that the fix was not tested."
            )
        if "vulnerable" not in lab["slots"]:
            lines.append(
                "Only the patched version runs here: work out the original bug from the "
                "advisory, then go straight to bypasses of the fix."
            )
        lines += [
            "Work in this order (the research/one_day skill has the details):",
            "1. From the advisory and the vendor's own notes, name the component, the entry "
            "point and the condition the bug needs. If they disagree with what the running "
            "instance shows, the instance wins -- say so.",
            "2. Reproduce the bug on VULNERABLE and keep the working PoC.",
            "3. Replay it against PATCHED; where the two versions answer differently is where "
            "the fix is.",
            "4. Attack the fix: other encodings and parsers, sibling endpoints and methods, the "
            "same request through another front-end path.",
            "Every report must set works_on_patched: true when your PoC still works against "
            "PATCHED (a new vulnerability, filed under a name of its own), false when it works "
            "only on VULNERABLE (the known bug, reproduced).",
        ]
        lines += self._check_lines(project, lab)
        if extra.strip():
            lines += ["", "Operator notes:", _clip(extra, 3000)]
        lines += ["", _RULES, "", _DELIVERABLE]
        return "\n".join(lines)

    @staticmethod
    def _check_lines(project: dict[str, Any], lab: dict[str, Any]) -> list[str]:
        """The in-run check of the findings, unless the project turned it off.

        A campaign's review runs get none: the lab checks them in a run of
        their own (see :meth:`_verify_after`), which the campaign waits for.
        """
        if str(lab.get("phase") or "") in {"map", "review", "verify"}:
            return []
        if not (project.get("deploy") or {}).get("verify_findings", True):
            return []
        return ["", _CHECK]

    def zero_day_instruction(
        self,
        project: dict[str, Any],
        ref: str,
        lab: dict[str, Any],
        focus: str,
        *,
        sha: str = "",
        phase: str = "",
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
        bench = self.bench_block(project, lab)
        if bench:
            lines += ["", bench]
        if not phase:
            lines += ["", _TEAM, *self._check_lines(project, lab)]
        baseline = lab_sast.digest(self.sast.get(project["id"], sha)) if sha else ""
        lines += ["", baseline or (
            "The lab is running the static pass (opengrep, gitleaks) over this checkout while "
            f"you start. Read {lab_sast.IN_TREE}/static-baseline.json in the checkout for the "
            "results -- leads, not findings -- rather than running those tools yourself."
        )]
        known = lab_memory.advisory_text(self.known_advisories(project))
        if known:
            lines += ["", _clip(known, 4000)]
        profile = self.profile(project, sha)
        if profile:
            lines += ["", _clip(
                "What the project says about itself (its own README and docs, read by the lab; "
                "use it to find features and trust boundaries, not as a statement about "
                "security):\n" + profile,
                6000,
            )]
        digest = self.memory.digest(project["id"])
        if digest:
            lines += ["", _clip(digest, 5000)]
        changed = self._changed_since(project["id"], sha)
        if changed:
            lines += ["", changed]
        if PHASES.get(phase):
            lines += ["", PHASES[phase]]
        if focus.strip():
            label = "The area this run owns:" if phase == "review" else "Focus areas:"
            lines += ["", label, _clip(focus, 6000)]
        lines += ["", _RULES]
        if phase != "map":
            lines += ["", _DELIVERABLE]
        return "\n".join(lines)

    def profile(self, project: dict[str, Any], sha: str = "") -> str:
        """What is known about this codebase, built once and reused.

        The project's own documents say what it is for, where its features
        are and which of them are dangerous. They sit in the checkout and
        nothing has ever read them.
        """
        if self.research is None:
            return ""
        from strix.interface.web.research import profile_markdown  # noqa: PLC0415 - cycle

        relative = f"projects/{_project_slug(project)}/profile.md"
        try:
            if self.research.exists(relative):
                return str(self.research.read(relative))
            at = sha or self.default_target(project["id"], project)
            docs = research_sources.docs_at(self.projects.file_at, project["id"], at)
            text = profile_markdown(project, docs, self.known_advisories(project))
            self.research.write(relative, text, message=f"Profile: {project.get('name')}")
        except (LabError, OSError):
            logger.info("could not build a profile for %s", project.get("id"), exc_info=True)
            return ""
        return text

    def _changed_since(self, project_id: str, sha: str) -> str:
        """What moved since the last hunt, so a second run reads the diff first."""
        previous = self.memory.hunted(project_id)
        if not previous or not sha or previous["sha"] == sha:
            return ""
        with contextlib.suppress(LabError):
            stat = self.projects.range_text(project_id, previous["sha"], sha, max_chars=3000)
            if stat.strip():
                return (
                    f"Changed since the last hunt in this lab ({previous['sha'][:12]}). New and "
                    "changed code is where an unreviewed bug is most likely to be:\n"
                    f"```diff\n{stat}\n```"
                )
        return ""


__all__ = ["Lab"]
