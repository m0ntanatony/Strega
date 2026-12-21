"""What to hunt next, worked out by the server instead of by hand.

Yield in this work is decided mostly by target choice. The lab executes a
hunt well and has never had an opinion about what to point it at, so the
operator picks from memory and habit. This module keeps a ranked list of
candidates, refreshed on a timer, for both kinds of hunt:

- **1-day candidates** come out of the local CVE mirror: recent, severe,
  exploited in the wild or likely to be, and -- the part that decides
  whether a hunt can even start -- with a fix commit in a repository we can
  clone. All of that is answered locally except the fix commit, which costs
  one OSV lookup per candidate and is cached.
- **0-day candidates** are repositories worth a hunt of their own. A project
  that has produced several CVEs recently has a codebase that keeps
  producing them; a project already in the lab costs nothing to start, and
  one that has never been hunted there is the obvious place to begin; and a
  project whose SECURITY.md mentions a bounty pays for the work.

Every candidate carries its reasons in words, because a ranked list nobody
understands is a list nobody uses. The whole thing is written to
``targets/candidates.md`` in the research repository as well, so it is
readable without the UI and its history shows how the picture changed.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from strix.interface.web import llm, software_kind
from strix.interface.web import research_sources as sources
from strix.interface.web.cves import Query
from strix.interface.web.research_pocs import SERVER_SIDE, classify


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from strix.interface.web.cves import CveTracker
    from strix.interface.web.research import Store

    #: A model, as ``goals`` and the vendor lookup take one: system, question.
    Ask = Callable[[str, str], str]

logger = logging.getLogger(__name__)

#: How often the list is rebuilt, and how far back it looks.
INTERVAL_HOURS = 12
RECENT_DAYS = 60
#: Caps, so a refresh is bounded in time and in outbound calls.
MAX_SCANNED = 120
MAX_OSV_LOOKUPS = 40
# Docker Hub questions per refresh, for CVEs in products with no public source.
MAX_VENDOR_LOOKUPS = 12
# Model questions per refresh about what kind of software a CVE is in. Only a
# candidate the cheap signals cannot place costs one, and the list is rebuilt
# over a hundred CVEs on a timer, so the questions are budgeted the same way.
MAX_SOFTWARE_ASKS = 8
MAX_ONE_DAY = 25
MAX_ZERO_DAY = 15
MAX_SECURITY_CHECKS = 8
#: An EPSS below this says nothing; above it, exploitation is being seen.
_EPSS_WORTH_NOTING = 0.1
#: While patching is still in progress, a 1-day is worth more.
_STILL_NEWS_DAYS = 14
_RAW_SECURITY = "https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{name}"
_SECURITY_NAMES = ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
_BOUNTY = re.compile(
    r"\b(bug bounty|bounty program|huntr|hackerone|bugcrowd|intigriti|yeswehack|"
    r"security\s?lab|we pay|reward)\b",
    re.IGNORECASE,
)
_GITHUB = re.compile(r"github\.com[/:]([^/]+)/([^/.]+)", re.IGNORECASE)
_REPO_API = "https://api.github.com/repos/{owner}/{repo}"
#: Stars are a poor measure of anything except how many people have heard of
#: a project -- which is the thing we want. A server-side bug in something
#: deployed in ten thousand places is worth more work than the same bug in
#: something deployed in ten.
_WIDELY_DEPLOYED = 3_000
_VERY_WIDELY_DEPLOYED = 20_000
#: Above these, a published vulnerability is being used against people and
#: reproducing its exploit is the most useful thing the lab can do today.
_KEV_EPSS = 0.3
#: A repository that has not moved in this long is not worth watching commits.
_STALE_DAYS = 120


def _interval_hours() -> float:
    """How often to rebuild the list. Cheap, so the default is generous."""
    raw = os.environ.get("STRIX_WEB_SCOUT_HOURS", "").strip()
    try:
        return float(raw) if raw else INTERVAL_HOURS
    except ValueError:
        return INTERVAL_HOURS


def _now() -> datetime:
    return datetime.now(UTC)


def _iso() -> str:
    return _now().isoformat(timespec="seconds")


class Scout:
    """Keeps a ranked list of what is worth hunting, and refreshes it on a timer."""

    def __init__(
        self,
        data_dir: Path,
        tracker: CveTracker,
        store: Store,
        *,
        already: Callable[[], set[str]] | None = None,
        projects: Callable[[], list[dict[str, Any]]] | None = None,
        hunted: Callable[[str], dict[str, Any] | None] | None = None,
        ask: Ask | None = None,
        interval_hours: float = 0.0,
    ) -> None:
        self.path = data_dir / ".web" / "research" / "scout.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.tracker = tracker
        self.store = store
        #: What has been hunted already: CVE ids and repository URLs.
        self.already = already or set
        #: The lab's own projects, which are the cheapest 0-day candidates.
        self.projects = projects or list
        #: The last 0-day run against a project, so a fresh one is preferred.
        self.hunted = hunted or (lambda _project_id: None)
        #: The model, for the one question about a candidate that cheap
        #: signals cannot answer. Taken here, the way ``GoalKeeper`` takes it,
        #: so a test can pass its own -- and defaulted to a real model on
        #: purpose: ``software_kind.classify`` with no model answers
        #: "service", which would file every undecided library as something
        #: to deploy and leave the bench hunts with nothing to run.
        self._ask: Ask = ask or functools.partial(llm.ask_sync, role="quick")
        self.interval = max(0.5, interval_hours or _interval_hours()) * 3600
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- the timer -----------------------------------------------------------------

    def start(self) -> None:
        if self._thread is not None or not sources.enabled():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="scout", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            state = self.read()
            age = _age_seconds(state.get("refreshed_at"))
            if age is None or age >= self.interval:
                try:
                    self.refresh()
                except Exception:  # noqa: BLE001 - a scout that dies stops suggesting
                    logger.warning("scout: refresh failed", exc_info=True)
            self._stop.wait(min(self.interval, 1800))

    # -- the list ------------------------------------------------------------------

    def read(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("one_day", [])
        data.setdefault("zero_day", [])
        data.setdefault("dismissed", [])
        return data

    def _save(self, state: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
            tmp.replace(self.path)
        return state

    def dismiss(self, candidate_id: str) -> dict[str, Any]:
        """Take a candidate off the list for good."""
        state = self.read()
        dismissed = set(state["dismissed"]) | {candidate_id}
        state["dismissed"] = sorted(dismissed)[-500:]
        state["one_day"] = [c for c in state["one_day"] if c["id"] != candidate_id]
        state["zero_day"] = [c for c in state["zero_day"] if c["id"] != candidate_id]
        return self._save(state)

    def refresh(self) -> dict[str, Any]:
        """Rebuild both lists. Safe to call by hand; the timer calls it too."""
        state = self.read()
        dismissed = set(state["dismissed"])
        done = self.already()
        one_day = self._one_day_candidates(dismissed, done)
        zero_day = self._zero_day_candidates(one_day, dismissed, done)
        state.update(
            {
                "one_day": one_day,
                "zero_day": zero_day,
                "refreshed_at": _iso(),
                "error": "",
            }
        )
        self._save(state)
        self._publish(state)
        logger.info("scout: %d 1-day and %d 0-day candidates", len(one_day), len(zero_day))
        return state

    # -- 1-day: a CVE we could hunt today --------------------------------------------

    def _one_day_candidates(self, dismissed: set[str], done: set[str]) -> list[dict[str, Any]]:
        rows = self._recent_rows()
        looked_up = 0
        vendor_budget = [MAX_VENDOR_LOOKUPS]
        ask_budget = [MAX_SOFTWARE_ASKS]
        found: list[dict[str, Any]] = []
        for row in rows:
            cve = str(row.get("cve") or "")
            if not cve or cve in dismissed or cve in done:
                continue
            if len(found) >= MAX_ONE_DAY:
                break
            # Only a real question to OSV costs anything. Counting cached
            # answers too froze the pool at the first 40 rows -- all KEV,
            # since KEV is queried first -- and the critical, nuclei and high
            # rows were fetched and thrown away on every refresh.
            if not self.tracker.osv_fresh(cve):
                if looked_up >= MAX_OSV_LOOKUPS:
                    continue
                looked_up += 1
            try:
                plan = self.tracker.one_day(cve).get("one_day") or {}
            except Exception:  # noqa: BLE001 - one CVE's lookup failing is not fatal
                logger.info("scout: no plan for %s", cve, exc_info=True)
                continue
            classes, verdict = _worth_hunting(row)
            if not verdict:
                continue
            # A hunt needs a repository and the commit that fixed it -- or,
            # for closed-source software, the vendor's image in a vulnerable
            # version. Without either there is nothing to diff or to run. A
            # fix commit and no product is usually a library or a local
            # binary, which is most of the mirror: those stay on the list and
            # are hunted on a bench, not dropped for having nothing to deploy.
            vendor: dict[str, Any] = {}
            if not (plan.get("repo") and plan.get("fix")):
                vendor = self._vendor_pair(cve, vendor_budget)
                if not vendor:
                    continue
            software = self._software(cve, deployed=bool(vendor), budget=ask_budget)
            score, reasons = _one_day_reasons(row, classes, vendor, software)
            found.append(
                {
                    "id": cve,
                    "kind": "one_day",
                    "cve": cve,
                    "classes": classes,
                    "title": _summary(row),
                    "repo": str(
                        vendor.get("image") or vendor.get("download") or plan.get("repo") or ""
                    ),
                    "fix": str(vendor.get("fixed") if vendor else plan.get("fix") or ""),
                    **(
                        {
                            "vendor": True,
                            "vulnerable": str(vendor.get("vulnerable") or ""),
                            "download": bool(vendor.get("download")),
                        }
                        if vendor
                        else {}
                    ),
                    "software": software,
                    "severity": str(row.get("severity") or ""),
                    "cvss": row.get("score"),
                    "epss": _epss(row),
                    "kev": bool(row.get("kev")),
                    "published": str(row.get("published") or "")[:10],
                    "score": score,
                    "reasons": reasons,
                }
            )
        for candidate in found:
            candidate["testing"] = _one_day_testing(candidate)
        found.sort(key=lambda c: -c["score"])
        return found[:MAX_ONE_DAY]

    def _software(self, cve: str, *, deployed: bool, budget: list[int]) -> str:
        """Service, library or local: what a hunt against this CVE has to attack.

        Cheap signals first and a model question only for what they leave
        open, the shape the vendor lookup already uses. Two things stop the
        question being asked: a spent budget, and an advisory with no text in
        it, because that question is the model guessing from a CVE id. Either
        way the candidate keeps its place on the list and takes
        ``software_kind``'s own default.
        """
        advisory: dict[str, Any] = {} if deployed else self._advisory(cve)
        decided = software_kind.guess(advisory, deployed=deployed)
        if decided is not None:
            return decided
        if budget[0] <= 0 or not (advisory.get("summary") or advisory.get("details")):
            logger.info("scout: nothing places %s; left at the default kind", cve)
            return software_kind.classify(advisory)
        budget[0] -= 1
        return software_kind.classify(advisory, ask=self._ask)

    def _advisory(self, cve: str) -> dict[str, Any]:
        """What the kind is read from: OSV's packages and the mirror's weaknesses.

        Both are held by the time a candidate gets this far -- the fix-commit
        lookup above fetched OSV's record and stored it, and the weaknesses
        come from the local mirror -- so neither read goes out. A tracker that
        cannot answer either is not fatal: the signals are then simply empty.
        """
        advisory: dict[str, Any] = {"id": cve}
        try:
            record = self.tracker.osv(cve) or {}
        except Exception:  # noqa: BLE001 - no OSV record is an answer, not a failure
            logger.info("scout: no OSV record for %s", cve, exc_info=True)
            record = {}
        advisory["summary"] = str(record.get("summary") or "")
        advisory["details"] = str(record.get("details") or "")
        advisory["packages"] = list(record.get("packages") or [])
        try:
            advisory["cwes"] = list(self.tracker.detail(cve).get("weaknesses") or [])
        except Exception:  # noqa: BLE001 - the weakness list is one signal of several
            logger.info("scout: no weaknesses for %s", cve, exc_info=True)
            advisory["cwes"] = []
        return advisory

    def _vendor_pair(self, cve: str, budget: list[int]) -> dict[str, Any]:
        """The vendor image and its vulnerable tag, if this CVE's product publishes one."""
        if budget[0] <= 0:
            return {}
        budget[0] -= 1
        try:
            info = self.tracker.vendor(cve, ask_ai=False)
        except Exception:  # noqa: BLE001 - Docker Hub being down is not the scout's problem
            logger.info("scout: no vendor lookup for %s", cve, exc_info=True)
            return {}
        image = str((info.get("image") or {}).get("name") or "")
        if image and info.get("vulnerable"):
            return {
                "image": image,
                "vulnerable": info["vulnerable"],
                "fixed": info.get("fixed") or "",
            }
        downloads = info.get("downloads") or {}
        if (downloads.get("vulnerable") or {}).get("url"):
            # No image, but the vendor's own archives of a vulnerable version.
            return {
                "image": "",
                "download": str(downloads.get("page") or downloads["vulnerable"]["url"]),
                "vulnerable": str(downloads["vulnerable"]["version"]),
                "fixed": str((downloads.get("fixed") or {}).get("version") or ""),
            }
        return {}

    def _recent_rows(self) -> list[dict[str, Any]]:
        """Recent CVEs worth looking at, severe ones and exploited ones first."""
        since = (_now() - timedelta(days=RECENT_DAYS)).date().isoformat()
        seen: dict[str, dict[str, Any]] = {}
        for wanted in (
            Query(kev=True, since=since),
            Query(severity="critical", since=since, min_epss=0.02),
            Query(nuclei=True, since=since),
            Query(severity="high", since=since, min_epss=0.1),
        ):
            try:
                page = self.tracker.search(wanted, size=MAX_SCANNED // 2)
            except Exception:  # noqa: BLE001 - the mirror may be rebuilding
                logger.info("scout: a query failed", exc_info=True)
                continue
            for row in page.get("rows") or []:
                if isinstance(row, dict) and row.get("cve"):
                    seen.setdefault(str(row["cve"]), row)
            if len(seen) >= MAX_SCANNED:
                break
        return list(seen.values())[:MAX_SCANNED]

    # -- 0-day: a codebase worth a hunt of its own ------------------------------------

    def _zero_day_candidates(
        self, one_day: list[dict[str, Any]], dismissed: set[str], done: set[str]
    ) -> list[dict[str, Any]]:
        history: dict[str, list[str]] = {}
        for candidate in one_day:
            if candidate.get("vendor"):
                continue  # an image, not a repository to hunt in
            repo = _normalise(candidate["repo"])
            if repo:
                history.setdefault(repo, []).append(candidate["cve"])

        found: list[dict[str, Any]] = []
        for project in self.projects():
            repo = _normalise(str(project.get("repo_url") or ""))
            if not repo or repo in dismissed:
                continue
            score, reasons = 40.0, ["Already set up in the lab: a hunt costs nothing to start."]
            previous = self.hunted(str(project.get("id") or ""))
            if previous:
                # It has had its turn. Worth another only once the code moves.
                score -= 20
                when = str(previous.get("at") or previous.get("finished_at") or "")[:10]
                reasons.append(
                    f"Last hunted at {str(previous.get('sha') or '')[:12]}"
                    + (f" on {when}" if when else "")
                    + ": worth another pass mainly if the code has moved since."
                )
            else:
                score += 15
                reasons.append("Never hunted in the lab: nothing here has been looked at yet.")
            if history.get(repo):
                score += 25
                reasons.append(f"Recent CVEs here: {', '.join(history[repo][:4])}.")
            found.append(
                _zero_day_entry(
                    repo,
                    project.get("name"),
                    score,
                    reasons,
                    known=True,
                    history=history.get(repo) or [],
                    project_id=str(project.get("id") or ""),
                )
            )

        known = {c["repo"] for c in found}
        for repo, cves in sorted(history.items(), key=lambda kv: -len(kv[1])):
            if repo in known or repo in dismissed or repo in done:
                continue
            score = 20.0 + 18 * len(cves)
            reasons = [
                f"{len(cves)} recent CVE(s) in this project ({', '.join(cves[:4])}): a codebase "
                "that has produced bugs recently tends to hold more.",
                "Not in the lab yet; hunting it starts with a clone.",
            ]
            found.append(_zero_day_entry(repo, None, score, reasons, known=False, history=cves))

        found.sort(key=lambda c: -c["score"])
        return self._add_project_signals(found[:MAX_ZERO_DAY])

    def _add_project_signals(self, candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """What the world knows about this project: how widely used, how alive, who pays.

        Two requests per candidate and only for the top few, because the
        ranking has already been done locally and this only reorders the
        shortlist.
        """
        for candidate in candidates[:MAX_SECURITY_CHECKS]:
            facts = _repo_facts(candidate["repo"])
            candidate["stars"] = int(facts.get("stars") or 0)
            candidate["archived"] = bool(facts.get("archived"))
            _weigh_deployment(candidate, facts)
            text = _security_policy(candidate["repo"])
            if text:
                candidate["security_policy"] = True
                if _BOUNTY.search(text):
                    candidate["bounty"] = True
                    candidate["score"] += 30
                    candidate["reasons"].insert(
                        0, "Its security policy mentions a bounty: the work can pay."
                    )
            candidate["testing"] = _zero_day_testing(candidate, facts)
        for candidate in candidates[MAX_SECURITY_CHECKS:]:
            candidate["testing"] = _zero_day_testing(candidate, {})
        candidates.sort(key=lambda c: -c["score"])
        return candidates

    # -- publishing ------------------------------------------------------------------

    def _publish(self, state: dict[str, Any]) -> None:
        try:
            self.store.write(
                "targets/candidates.md", markdown(state), message="Targets: what to hunt next"
            )
        except Exception:  # noqa: BLE001 - the list is already saved; this is the readable copy
            logger.info("scout: could not write the readable list", exc_info=True)


def _worth_hunting(row: dict[str, Any]) -> tuple[list[str], bool]:
    """Is this the kind of bug this lab exists for?

    High-impact and ours to prove: path traversal to code execution, SSRF,
    injection, deserialization, and -- since the lab can build a bench -- a
    library's own memory bugs and a setuid binary's privilege escalation.
    Cross-site scripting in somebody's admin page is a real bug and somebody
    else's work.

    A CVE whose description says nothing recognisable is kept only when it is
    being exploited in the wild, because then the class is worth finding out
    rather than guessing. Everything else is dropped, which is the point: a
    list that suggests everything suggests nothing.
    """
    classes = classify(str(row.get("description") or ""))
    server_side = [name for name in classes if name in SERVER_SIDE]
    if server_side:
        return server_side, True
    if classes:
        return [], False  # recognised, and not ours
    exploited = bool(row.get("kev")) or _epss(row) >= _KEV_EPSS
    return [], exploited


def _one_day_reasons(
    row: dict[str, Any], classes: list[str], vendor: dict[str, Any], software: str
) -> tuple[float, list[str]]:
    """The score, and why: what kind of bug, and how the lab can build it."""
    score, reasons = _one_day_score(row)
    if vendor.get("download"):
        reasons[-1] = (
            f"No fix commit, but the vendor publishes the vulnerable version "
            f"({vendor['vulnerable']}) for download, so the lab can install and run it."
        )
    elif vendor:
        reasons[-1] = (
            f"Closed source, but {vendor['image']} is on Docker Hub in a vulnerable "
            f"version ({vendor['vulnerable']}), so the lab can run it."
        )
    elif software == software_kind.LIBRARY:
        reasons[-1] += (
            " There is nothing to deploy -- it is a library -- so the hunt builds a consumer "
            "app against both and attacks the library through it."
        )
    elif software == software_kind.LOCAL:
        reasons[-1] += (
            " There is nothing to deploy -- it is a binary run on a host -- so the hunt "
            "installs both builds and attacks them as an unprivileged user."
        )
    if classes:
        reasons.insert(0, f"Server-side: this reads as {', '.join(classes)}.")
    else:
        reasons.insert(
            0,
            "The advisory does not say what class of bug this is, but it is being "
            "exploited: worth reading the write-ups to find out.",
        )
    return score, reasons


def _one_day_testing(candidate: dict[str, Any]) -> dict[str, Any]:
    """When this one is worth running, and what running it will actually mean."""
    return {**_one_day_urgency(candidate), "how": _one_day_how(candidate)}


def _one_day_how(candidate: dict[str, Any]) -> str:
    """What the hunt does to this one, which is decided by what kind of software it is.

    A service is deployed and attacked over the network, as every hunt has
    been until now. The other two have nothing to point a URL at, so the hunt
    builds a bench instead -- both versions, and a program that really uses
    them -- and the note says so, because the operator approving it is
    approving a long build before anything is attacked at all.
    """
    software = software_kind.clean(candidate.get("software"))
    if software == software_kind.LIBRARY:
        return (
            "A library: the hunt builds the vulnerable and the fixed version side by side, "
            "writes a consumer app that uses the library through its ordinary public API, "
            "serves that app against both builds, and exploits the bug through it. Finished "
            "means real impact through a real program and the same attempt failing on the "
            "fixed build; a crash on its own is progress, not a finding."
        )
    if software == software_kind.LOCAL:
        return (
            "A local binary: the hunt installs both builds under a bench prefix and runs the "
            "exploit only as an unprivileged user with no sudo of its own, because the agent's "
            "own shell can already become root and a root claim from it proves nothing. "
            "Finished means a file only root could have written, and the same attempt failing "
            "on the fixed build."
        )
    if candidate.get("vendor"):
        return (
            "A deployable product: the hunt runs the vendor's vulnerable version, exploits it "
            "over the network black-box, and checks the fixed version refuses the same attempt."
        )
    return (
        "A deployable service: the hunt builds the vulnerable version from the repository, "
        "deploys it, exploits it over the network, and checks the exploit fails on the build "
        "that carries the fix commit."
    )


def _one_day_urgency(candidate: dict[str, Any]) -> dict[str, Any]:
    """How soon, and how often, this one is worth running.

    A published vulnerability is a one-off piece of work: reproduce it, keep
    the exploit, move on. What changes is the urgency, and the thing that
    changes it is whether people are being attacked with it today.
    """
    if candidate.get("kev") and float(candidate.get("epss") or 0) >= _KEV_EPSS:
        return {
            "mode": "once",
            "priority": "now",
            "why": (
                "In CISA's exploited catalogue with EPSS "
                f"{float(candidate.get('epss') or 0):.0%}: reproduce the published exploit "
                "first. The hunt gathers the public PoCs and write-ups, and keeps ours beside "
                "them in the register."
            ),
        }
    if candidate.get("kev"):
        return {
            "mode": "once",
            "priority": "soon",
            "why": "Exploited in the wild: reproducing it tells us what our own exploit must do.",
        }
    if candidate.get("vendor"):
        fixed = candidate.get("fix")
        return {
            "mode": "once",
            "priority": "when there is time",
            "why": (
                (
                    "No fix commit, but the vendor's downloads have it: install "
                    if candidate.get("download")
                    else f"Closed source, but the vendor publishes {candidate.get('repo')}: run "
                )
                + f"{candidate.get('vulnerable')}"
                + (f" beside {fixed}" if fixed else " (no fixed version yet)")
                + " and reproduce it black-box."
            ),
        }
    return {
        "mode": "once",
        "priority": "when there is time",
        "why": "A published fix to diff and reproduce; nothing here repeats.",
    }


def _zero_day_testing(candidate: dict[str, Any], facts: dict[str, Any]) -> dict[str, Any]:
    """How a codebase is worth being watched, if at all.

    Three honest answers. Watch every commit when the project is in the lab,
    moving, and has produced bugs before -- that is where a silent security
    fix shows up and where a diff is small enough to read. Re-run on a timer
    when it is worth keeping an eye on but commits are not the signal. Run
    once when nobody has ever looked.
    """
    stale = _days_since(str(facts.get("pushed_at") or "")[:10])
    moving = stale is not None and stale <= _STALE_DAYS
    if candidate.get("in_lab") and moving and candidate.get("history"):
        return {
            "mode": "watch",
            "every_hours": 6,
            "why": (
                "In the lab, still moving, and it has had CVEs: watch its commits. A silent "
                "security fix is a 1-day nobody has written an advisory for yet."
            ),
        }
    if candidate.get("in_lab") and moving:
        return {
            "mode": "watch",
            "every_hours": 12,
            "why": "In the lab and still moving: its commits are the cheapest thing to watch.",
        }
    if candidate.get("in_lab") and stale is None:
        # Facts are fetched for the top of the list only. Calling everything
        # below it "barely moving" stated a guess as a finding.
        return {
            "mode": "timer",
            "every_hours": 24 * 7,
            "why": (
                "In the lab; how active it is was not looked up this time. A weekly pass "
                "until it is."
            ),
        }
    if candidate.get("in_lab"):
        return {
            "mode": "timer",
            "every_hours": 24 * 14,
            "why": (
                "In the lab but barely moving: watching commits would mostly wake up for "
                "nothing. A fortnightly pass is enough."
            ),
        }
    return {
        "mode": "once",
        "why": "Never hunted here. Start with one pass; how it goes decides whether to repeat.",
    }


def _weigh_deployment(candidate: dict[str, Any], facts: dict[str, Any]) -> None:
    """How many installations a bug here would reach.

    The user's rule, in the order it was given: a widely deployed system is
    worth hunting before an obscure one, because the same bug is worth more
    where more people run it. An archived project is the opposite -- nobody
    will ship the fix.
    """
    stars = int(facts.get("stars") or 0)
    if stars >= _VERY_WIDELY_DEPLOYED:
        candidate["score"] += 35
        candidate["reasons"].insert(
            0,
            f"{stars:,} stars: this is everywhere, so a server-side bug in it reaches a lot "
            "of installations.",
        )
    elif stars >= _WIDELY_DEPLOYED:
        candidate["score"] += 18
        candidate["reasons"].insert(0, f"{stars:,} stars: widely enough deployed to matter.")
    if facts.get("archived"):
        candidate["score"] -= 40
        candidate["reasons"].append("Archived: whatever is found here will never be fixed.")
    stale = _days_since(str(facts.get("pushed_at") or "")[:10])
    if stale is not None and stale > _STALE_DAYS:
        candidate["score"] -= 10
        candidate["reasons"].append(f"No commits for {stale} days.")


def _repo_facts(repo: str) -> dict[str, Any]:
    """How widely deployed, and how alive. One call, and only when feeds are on."""
    if not sources.enabled():
        return {}
    match = _GITHUB.search(repo or "")
    if not match:
        return {}
    url = _REPO_API.format(owner=match.group(1), repo=match.group(2))
    try:
        body = sources.fetch(url)
    except Exception:  # noqa: BLE001 - a missing repository is not an error here
        logger.info("scout: could not read %s", url, exc_info=True)
        return {}
    try:
        data = json.loads(body or "{}")
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        "stars": int(data.get("stargazers_count") or 0),
        "pushed_at": str(data.get("pushed_at") or ""),
        "archived": bool(data.get("archived")),
    }


def _zero_day_entry(
    repo: str,
    name: str | None,
    score: float,
    reasons: list[str],
    *,
    known: bool,
    history: list[str] | None = None,
    project_id: str = "",
) -> dict[str, Any]:
    match = _GITHUB.search(repo)
    return {
        "id": repo,
        "kind": "zero_day",
        "repo": repo,
        "name": name or (match.group(2) if match else repo.rsplit("/", 1)[-1]),
        "in_lab": known,
        "project": project_id,
        "bounty": False,
        "security_policy": False,
        "history": history or [],
        "stars": 0,
        "archived": False,
        "score": score,
        "reasons": reasons,
    }


def _one_day_score(row: dict[str, Any]) -> tuple[float, list[str]]:
    score, reasons = 0.0, []
    if row.get("kev"):
        score += 50
        reasons.append("In CISA's exploited catalogue: it is being used against people now.")
    epss = _epss(row)
    if epss >= _EPSS_WORTH_NOTING:
        score += min(30, epss * 60)
        reasons.append(f"EPSS {epss:.0%}: exploitation is likely in the next month.")
    cvss = float(row.get("score") or 0)
    if cvss:
        score += cvss * 2
        reasons.append(f"CVSS {cvss}.")
    if row.get("nuclei"):
        score += 8
        reasons.append("A nuclei template exists: detection is public, exploitation often is too.")
    published = str(row.get("published") or "")[:10]
    if published:
        age = _days_since(published)
        if age is not None and age <= _STILL_NEWS_DAYS:
            score += 15
            reasons.append(f"Published {age} day(s) ago: patching is still in progress.")
    reasons.append(
        "The fix commit is known, so the lab can build the vulnerable and the fixed version."
    )
    return score, reasons


def _epss(row: dict[str, Any]) -> float:
    """The mirror carries EPSS as a score and a percentile together."""
    value = row.get("epss")
    if isinstance(value, dict):
        value = value.get("score")
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _summary(row: dict[str, Any]) -> str:
    text = " ".join(str(row.get("description") or "").split())
    return text[:200] or str(row.get("cve") or "")


def _normalise(repo: str) -> str:
    match = _GITHUB.search(repo or "")
    if match:
        return f"https://github.com/{match.group(1)}/{match.group(2)}"
    return (repo or "").strip().rstrip("/")


def _security_policy(repo: str) -> str:
    # Off means off: STRIX_WEB_FEEDS=0 is a promise that nothing leaves.
    if not sources.enabled():
        return ""
    match = _GITHUB.search(repo)
    if not match:
        return ""
    for name in _SECURITY_NAMES:
        url = _RAW_SECURITY.format(owner=match.group(1), repo=match.group(2), name=name)
        request = urllib.request.Request(url, headers={"User-Agent": "strix-web-research/1.0"})  # noqa: S310
        try:
            with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310
                return str(response.read(200_000).decode("utf-8", "replace"))
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            continue
    return ""


def _days_since(day: str) -> int | None:
    try:
        when = datetime.fromisoformat(day).replace(tzinfo=UTC)
    except ValueError:
        return None
    return max(0, (_now() - when).days)


def _age_seconds(stamp: Any) -> float | None:
    try:
        when = datetime.fromisoformat(str(stamp))
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return (_now() - when).total_seconds()


def policy_for(candidate: dict[str, Any]) -> dict[str, Any]:
    """The suggested cadence as a body for ``Projects.set_config``.

    Shaped the way that function reads it -- policies under ``testing`` --
    rather than the way this module writes them. The first cut returned the
    kinds at the top level, which set_config ignored in silence: the button
    turned watching on and changed nothing else.

    Only what the suggestion actually said. "Watch its commits" turns on the
    diff review; it turns on silent-fix hunting too only when the reason
    given was that this project has had CVEs, because that is the sentence
    that promises it.
    """
    testing = candidate.get("testing") or {}
    mode = str(testing.get("mode") or "")
    if mode == "watch":
        hours = float(testing.get("every_hours") or 6)
        kinds: dict[str, Any] = {"zero_day": {"mode": "commit"}}
        if candidate.get("history"):
            kinds["one_day"] = {"mode": "commit"}
        return {"testing": kinds, "watch": {"enabled": True, "interval_hours": hours}}
    if mode == "timer":
        days = float(testing.get("every_hours") or 24) / 24
        return {"testing": {"zero_day": {"mode": "timer", "every_days": days}}}
    return {}


def _plan_line(testing: dict[str, Any]) -> str:
    """How the suggestion reads to the person deciding whether to start it."""
    mode = str(testing.get("mode") or "")
    every = testing.get("every_hours")
    how = {
        "watch": (
            "watch every commit"
            if not every or float(every) <= 6
            else f"watch its commits, checking every {int(float(every))}h"
        ),
        "timer": f"re-run every {int(float(every or 24)) // 24} day(s)",
        "once": "one pass",
    }.get(mode, mode or "unscheduled")
    priority = str(testing.get("priority") or "")
    head = f"{how} — {priority}" if priority else how
    why = str(testing.get("why") or "")
    return f"{head}. {why}" if why else head


def markdown(state: dict[str, Any]) -> str:
    """The candidate list as a page somebody can read."""
    lines = [
        "# What to hunt next",
        "",
        f"_Worked out by the lab on {state.get('refreshed_at') or _iso()}. "
        "Rebuilt every few hours; the git history shows how it changed._",
        "",
        "## 1-day: a published vulnerability the lab can reproduce today",
        "",
    ]
    for candidate in state.get("one_day") or []:
        classes = ", ".join(candidate.get("classes") or []) or "class unclear"
        testing = candidate.get("testing") or {}
        how = str(testing.get("how") or "")
        lines += [
            f"### {candidate['cve']} — {classes} ({candidate.get('severity') or 'unrated'})",
            "",
            candidate.get("title") or "",
            "",
            f"- **Run it:** {_plan_line(testing)}",
            *([f"- **The hunt:** {how}"] if how else []),
            f"- Repository: {candidate.get('repo')}",
            f"- Fix commit: `{str(candidate.get('fix') or '')[:12]}`",
            *[f"- {reason}" for reason in candidate.get("reasons") or []],
            "",
        ]
    if not state.get("one_day"):
        lines += ["_Nothing right now._", ""]
    lines += ["## 0-day: a codebase worth hunting", ""]
    for candidate in state.get("zero_day") or []:
        lines += [
            f"### {candidate.get('name')}",
            "",
            f"- {candidate.get('repo')}",
            f"- **Test it:** {_plan_line(candidate.get('testing') or {})}",
            *[f"- {reason}" for reason in candidate.get("reasons") or []],
            "",
        ]
    if not state.get("zero_day"):
        lines += ["_Nothing right now._", ""]
    return "\n".join(lines)


__all__ = ["Scout", "markdown", "policy_for"]
