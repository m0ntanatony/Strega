"""What the lab remembers about a project between runs.

A 0-day hunt that starts from nothing every time pays twice for the same
work: the same routes mapped, the same files read, the same sinks walked
back, and -- worse -- the same finding reported again with nothing linking
it to the first time. The agents already keep a ledger of what they looked
at (``coverage.json``, see :mod:`strix.tools.coverage.tools`) and what they
found (``vulnerabilities.json``). This module keeps those per project rather
than per run, so the next hunt can be told where the last one got to.

Two things live here:

- :class:`Memory` -- the project's research memory: surfaces reviewed and how
  each closed, leads left open, findings already reported, and which commits
  have been hunted. Absorbed from a run when it ends, digested into the
  instruction when the next one starts.
- :func:`advisories` -- the project's *published* vulnerabilities, from
  GitHub's per-repository advisory list. An agent that does not know these
  will report one of them as new; the method skill asks it to check, which is
  not the same as telling it.

Nothing here is authoritative about the code: coverage entries are an agent's
own account of its work. They are used to steer the next run, never to claim
a surface is safe.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

#: GitHub publishes a repository's own advisories here, no key needed.
_ADVISORY_URL = "https://api.github.com/repos/{owner}/{repo}/security-advisories"
_USER_AGENT = "strix-web-lab/1.0"
_TIMEOUT = 20
#: Advisories are re-read at most this often (seconds); GitHub allows 60/hour.
ADVISORY_TTL = 6 * 3600
MAX_ADVISORIES = 40
MAX_SURFACES = 120
MAX_LEADS = 40
MAX_FINDINGS = 60
_GITHUB_REPO = re.compile(r"^https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$", re.IGNORECASE)

#: Coverage outcomes worth carrying forward as "someone should finish this".
OPEN_OUTCOMES = frozenset({"needs_follow_up"})
#: ... and those that mean the surface was genuinely closed.
CLOSED_OUTCOMES = frozenset({"no_issue_found", "ruled_out", "not_applicable", "reported"})


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _text(value: Any, limit: int = 200) -> str:
    return " ".join(str(value or "").split())[:limit]


# -- the project's own published advisories ------------------------------------------


def _get_json(url: str) -> Any:
    request = urllib.request.Request(url, headers={  # noqa: S310 - https, fixed host
        "User-Agent": _USER_AGENT,
        "Accept": "application/vnd.github+json",
    })  # fmt: skip
    with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8", "replace"))


def advisories(repo_url: str, *, fetch: Any = None) -> list[dict[str, str]]:
    """Published advisories for a GitHub repository, newest first.

    Returns an empty list for a repository that is not on GitHub, has none,
    or cannot be reached: a hunt is not worth blocking over this.
    """
    match = _GITHUB_REPO.match((repo_url or "").strip())
    if not match:
        return []
    url = _ADVISORY_URL.format(owner=match.group(1), repo=match.group(2))
    try:
        data = (fetch or _get_json)(f"{url}?per_page={MAX_ADVISORIES}&state=published")
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
        logger.info("advisories for %s could not be read: %s", repo_url, exc)
        return []
    if not isinstance(data, list):
        return []
    found = []
    for item in data:
        if not isinstance(item, dict):
            continue
        fixed = []
        for affected in item.get("vulnerabilities") or []:
            if isinstance(affected, dict) and affected.get("patched_versions"):
                fixed.append(_text(affected["patched_versions"], 40))
        found.append(
            {
                "id": _text(item.get("ghsa_id"), 30),
                "cve": _text(item.get("cve_id"), 30),
                "severity": _text(item.get("severity"), 20),
                "summary": _text(item.get("summary"), 180),
                "published": _text(item.get("published_at"), 25)[:10],
                "fixed_in": ", ".join(dict.fromkeys(fixed))[:80],
            }
        )
    return found[:MAX_ADVISORIES]


def advisory_text(found: list[dict[str, str]]) -> str:
    """The known-and-fixed list, as the agents should read it."""
    if not found:
        return ""
    lines = [
        "Already published for this project (fixed upstream; reporting one of these as new "
        "makes the run worthless -- check here before writing anything up):",
    ]
    for item in found:
        ident = " / ".join(x for x in [item["id"], item["cve"]] if x)
        fixed = f" fixed in {item['fixed_in']}" if item["fixed_in"] else ""
        lines.append(
            f"- {ident} ({item['severity']}, {item['published']}){fixed}: {item['summary']}"
        )
    return "\n".join(lines)


def matches_known(text: str, found: list[dict[str, str]]) -> list[str]:
    """Advisory ids named in a piece of text, for flagging a re-report."""
    haystack = (text or "").upper()
    hits = []
    for item in found:
        for ident in (item.get("id") or "", item.get("cve") or ""):
            if ident and ident.upper() in haystack:
                hits.append(ident)
    return list(dict.fromkeys(hits))


# -- what previous runs covered ------------------------------------------------------


class Memory:
    """Per-project research memory, read and written as whole files."""

    def __init__(self, data_dir: Path) -> None:
        self.dir = data_dir / ".web" / "lab" / "memory"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _path(self, project_id: str) -> Path:
        return self.dir / f"{project_id}.json"

    def get(self, project_id: str) -> dict[str, Any]:
        try:
            data = json.loads(self._path(project_id).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("surfaces", [])
        data.setdefault("findings", [])
        data.setdefault("runs", [])
        return data

    def _write(self, project_id: str, memory: dict[str, Any]) -> dict[str, Any]:
        memory["updated_at"] = now_iso()
        path = self._path(project_id)
        tmp = path.with_name(f"{path.name}.{threading.get_ident():x}.tmp")
        tmp.write_text(json.dumps(memory, indent=1), encoding="utf-8")
        tmp.replace(path)
        return memory

    def forget(self, project_id: str) -> None:
        self._path(project_id).unlink(missing_ok=True)

    def absorb(
        self, project_id: str, run: str, run_dir: Path, *, sha: str = "", kind: str = ""
    ) -> dict[str, Any]:
        """Fold one finished run's coverage and findings into the memory."""
        with self._lock:
            memory = self.get(project_id)
            surfaces = {(s["surface"], s["risk_area"]): s for s in memory["surfaces"]}
            for entry in _coverage_of(run_dir):
                key = (entry["surface"], entry["risk_area"])
                previous = surfaces.get(key)
                if previous and previous["outcome"] not in OPEN_OUTCOMES:
                    # A closed surface stays closed unless this run reopened it.
                    if entry["outcome"] in OPEN_OUTCOMES:
                        surfaces[key] = {**entry, "run": run, "sha": sha, "at": now_iso()}
                    continue
                surfaces[key] = {**entry, "run": run, "sha": sha, "at": now_iso()}
            memory["surfaces"] = list(surfaces.values())[-MAX_SURFACES:]

            known = {(f["title"], f["file"]) for f in memory["findings"]}
            for found in findings_of(run_dir):
                key = (found["title"], found["file"])
                if key in known:
                    continue
                known.add(key)
                memory["findings"].append({**found, "run": run, "sha": sha, "at": now_iso()})
            memory["findings"] = memory["findings"][-MAX_FINDINGS:]

            memory["runs"] = [r for r in memory["runs"] if r.get("run") != run]
            memory["runs"].append({"run": run, "sha": sha, "kind": kind, "at": now_iso()})
            memory["runs"] = memory["runs"][-30:]
            return self._write(project_id, memory)

    def hunted(self, project_id: str, kind: str = "zero_day") -> dict[str, Any] | None:
        """The last run of this kind, to say what has changed since."""
        for record in reversed(self.get(project_id)["runs"]):
            if isinstance(record, dict) and record.get("kind") == kind and record.get("sha"):
                found: dict[str, Any] = record
                return found
        return None

    def summary(self, project_id: str) -> dict[str, Any]:
        memory = self.get(project_id)
        surfaces = memory["surfaces"]
        return {
            "surfaces": len(surfaces),
            "open_leads": sum(1 for s in surfaces if s["outcome"] in OPEN_OUTCOMES),
            "findings": len(memory["findings"]),
            "runs": len(memory["runs"]),
            "updated_at": memory.get("updated_at"),
            "last": memory["runs"][-1] if memory["runs"] else None,
        }

    def digest(self, project_id: str) -> str:
        """What earlier runs covered, for the next run's instruction."""
        memory = self.get(project_id)
        surfaces, findings = memory["surfaces"], memory["findings"]
        if not surfaces and not findings:
            return ""
        lines = ["What earlier hunts in this lab already did (the lab's own record):"]
        leads = [s for s in surfaces if s["outcome"] in OPEN_OUTCOMES][:MAX_LEADS]
        closed = [s for s in surfaces if s["outcome"] in CLOSED_OUTCOMES]
        if closed:
            lines.append(
                f"- Reviewed and closed ({len(closed)}): "
                + "; ".join(f"{s['surface']} [{s['risk_area']}]" for s in closed[:MAX_SURFACES])
            )
            lines.append(
                "  Do not redo these from scratch. Re-open one only if this version changed it "
                "or you have a concrete reason the earlier review was wrong -- then say so."
            )
        if leads:
            lines.append(f"- Left unfinished ({len(leads)}), start here:")
            lines += [
                f"  - {s['surface']} [{s['risk_area']}]: {s['evidence'] or 'no detail recorded'}"
                for s in leads
            ]
        if findings:
            lines.append(f"- Already reported from this lab ({len(findings)}):")
            lines += [
                f"  - {f['title']}" + (f" ({f['file']})" if f["file"] else "")
                for f in findings[-20:]
            ]
            lines.append("  Reporting one of these again is a duplicate, not a finding.")
        return "\n".join(lines)


def _coverage_of(run_dir: Path) -> list[dict[str, str]]:
    try:
        data = json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    entries = data.get("entries") if isinstance(data, dict) else None
    found = []
    for entry in entries or []:
        if not isinstance(entry, dict) or not entry.get("surface"):
            continue
        found.append(
            {
                "surface": _text(entry.get("surface"), 160),
                "risk_area": _text(entry.get("risk_area"), 80),
                "outcome": _text(entry.get("outcome"), 30),
                "evidence": _text(entry.get("evidence"), 220),
            }
        )
    return found


def findings_of(run_dir: Path) -> list[dict[str, str]]:
    try:
        data = json.loads((run_dir / "vulnerabilities.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = (
        data
        if isinstance(data, list)
        else (data.get("vulnerabilities") if isinstance(data, dict) else None)
    )
    found = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        title = _text(item.get("title") or item.get("name"), 160)
        if not title:
            continue
        found.append(
            {
                "title": title,
                "severity": _text(item.get("severity"), 20),
                "file": _text(item.get("file") or item.get("location"), 160),
            }
        )
    return found


__all__ = [
    "Memory",
    "advisories",
    "advisory_text",
    "findings_of",
    "matches_known",
]
