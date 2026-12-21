"""The lab's exploits, in one place, under names we can refer to.

A finding folder is good for the person holding it and useless for the
question people actually ask six months later: *do we have a working exploit
for this class of bug, on this kind of target, that somebody other than its
author has seen run?* The folders were scattered across projects and CVE
directories with no shared index and no identifiers.

So: one register, kept in the research repository as JSON and as a readable
page, with an entry per exploit.

- **Our own discoveries get an internal identifier** -- ``HHV-2026-0001`` --
  allocated once, carried by the finding folder, the register and anything
  that cites it. A bug with no CVE still needs a name, or it gets referred to
  by its title and the title changes.
- **Reproductions of published vulnerabilities keep the CVE id**, because
  that is already the name everyone uses. What they gain is a status: we have
  reproduced it, or we have not. That distinction is the whole value of
  having done the work.
- **Everything is tagged by bug class** -- rce, sqli, ssrf, lfi, pt2rce and
  the rest -- so the register answers "what do we have for SSRF" without
  anybody having opened a folder.

Status is not self-assessed. It moves to ``reproduced`` when a separate
verification run has seen the exploit work, which is the same evidence the
finding folder carries.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from strix.interface.web.research import Store

logger = logging.getLogger(__name__)

#: Where the register lives inside the research repository.
INDEX = "pocs/index.json"
PAGE = "pocs/README.md"

#: Our own identifiers. The year is the year of discovery, the counter runs
#: from one and never restarts within a year.
PREFIX = "HHV"
_ID = re.compile(rf"^{PREFIX}-(\d{{4}})-(\d{{4,}})$")

#: What a working exploit has been shown to do.
UNVERIFIED = "unverified"
REPRODUCED = "reproduced"
FAILED = "failed"

#: Bug classes worth separating, with the words that give each one away.
#: Deliberately server-side and high-impact: that is the work this lab is for.
#: A trailing ``*`` marks a stem; everything else matches whole words only.
#: Substring matching was tried first and read "source" as an RCE and a path
#: called admin/install.php as a file inclusion, which turned a reflected XSS
#: into the lab's top suggestion.
CLASSES: dict[str, tuple[str, ...]] = {
    "rce": (
        "remote code execution",
        "command injection",
        "command execution",
        "code execution",
        "arbitrary code",
        "runs code",
        "rce",
        "webshell",
    ),
    "ssrf": ("ssrf", "server-side request forgery", "request forgery"),
    "sqli": ("sql injection", "sqli", "sqlmap", "union select", "blind sql"),
    "lfi": ("local file inclusion", "file inclusion", "lfi", "arbitrary file read"),
    "traversal": (
        "path traversal",
        "directory traversal",
        "zip slip",
        "zip-slip",
        "arbitrary file write",
        "writes outside",
    ),
    "deserialization": (
        "deserializ*",
        "unserializ*",
        "pickle",
        "unmarshal*",
        "objectinputstream",
        "yaml.load",
    ),
    "xxe": ("xxe", "xml external entity"),
    "ssti": ("ssti", "template injection"),
    "auth": ("authentication bypass", "auth bypass", "idor"),
    # Its own class rather than part of auth: on a local binary this is the
    # whole bug, and the lab proves it by becoming root rather than by
    # reaching another tenant's data.
    "privesc": (
        "privilege escalation",
        "escalate privileges",
        "local privilege",
        "gain root",
        "root shell",
        "setuid",
        "suid",
    ),
    # A library's own bugs. Before benches the lab could not run a library,
    # so these were not worth recognising; now they are most of what it hunts.
    "memory": (
        "use-after-free",
        "use after free",
        "double free",
        "buffer overflow",
        "heap overflow",
        "stack overflow",
        "heap corruption",
        "memory corruption",
        "out-of-bounds",
        "out of bounds",
        "oob read",
        "oob write",
        "type confusion",
        "integer overflow",
        "off-by-one",
    ),
    # "file upload" alone catches every form that has one; the words that
    # matter are the ones that say nothing stops you putting code there.
    "upload": (
        "unrestricted file upload",
        "arbitrary file upload",
        "unrestricted upload",
        "upload of a web shell",
        "upload arbitrary files",
    ),
    # Not what this lab hunts, but worth recognising: knowing a CVE is an XSS
    # is how the scout leaves it alone, and silence would leave it guessing.
    "xss": ("cross-site scripting", "xss", "html injection"),
    "csrf": ("cross-site request forgery", "csrf"),
    "dos": ("denial of service", "dos", "crash", "infinite loop", "memory exhaustion"),
    "disclosure": ("information disclosure", "information leak", "exposes", "leaks"),
}

#: The classes this lab is for: the sort of thing that ends with code running,
#: a database read, or root. Mostly server-side, and since benches it also
#: covers a library's own memory bugs and a local binary's privilege
#: escalation, which are reached by building the thing rather than by HTTP.
#: The frontier seeds its risk areas
#: from a near-identical list for a different purpose -- what a scan owes --
#: and the two are deliberately separate: this one decides what is worth
#: starting, that one what has to be finished.
SERVER_SIDE = frozenset({
    "rce",
    "sqli",
    "ssrf",
    "ssrf2rce",
    "lfi",
    "lfi2rce",
    "pt2rce",
    "deserialization",
    "xxe",
    "ssti",
    # An unrestricted upload on a web application is a webshell away from
    # being an rce, which is why the advisories rate them critical.
    "upload",
    # Not server-side at all, and here on purpose: once the lab could build a
    # bench it stopped being a web-application lab. A use-after-free in a
    # library and a root escalation in a setuid binary are now its own work,
    # and leaving them out meant the scout never proposed the two classes
    # benches exist for.
    "memory",
    "privesc",
})

#: A chain is its two ends. The one on the left plus evidence of execution is
#: what the chain names mean, which is also how the write-ups name them: a
#: zip-slip that lands a file somewhere executed is a pt2rce, and it is not
#: worth a separate keyword list that would disagree with this one.
CHAINS: tuple[tuple[str, str, str], ...] = (
    ("ssrf", "rce", "ssrf2rce"),
    ("lfi", "rce", "lfi2rce"),
    ("traversal", "rce", "pt2rce"),
)

def _pattern(word: str) -> re.Pattern[str]:
    """One keyword as a whole word, or as a stem when it ends in ``*``."""
    stem = word.endswith("*")
    body = re.escape(word[:-1] if stem else word)
    return re.compile(r"\b" + body + ("" if stem else r"\b"))


_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    name: tuple(_pattern(word) for word in words) for name, words in CLASSES.items()
}

_lock = threading.RLock()


def classify(*texts: str) -> list[str]:
    """Bug classes a finding's own words point at.

    A guess from text, and labelled as such wherever it is shown. It is still
    better than nothing: the alternative is an unsearchable register, and the
    agent that wrote the finding already said what the bug is.
    """
    blob = " ".join(t for t in texts if t).lower()
    found = [name for name, words in _PATTERNS.items() if any(w.search(blob) for w in words)]
    for left, right, chain in CHAINS:
        if left in found and right in found:
            found = [name for name in found if name not in (left, right)]
            found.append(chain)
    return sorted(found)


class Pocs:
    """The register. Reads and writes through the research repository."""

    def __init__(self, store: Store) -> None:
        self.store = store

    # -- reading -------------------------------------------------------------------

    def all(self) -> list[dict[str, Any]]:
        try:
            data = json.loads(self.store.read(INDEX) or "{}")
        except ValueError:
            return []
        entries = data.get("entries") if isinstance(data, dict) else None
        return [e for e in entries or [] if isinstance(e, dict)]

    def find(
        self, *, kind: str = "", bug_class: str = "", status: str = "", target: str = ""
    ) -> list[dict[str, Any]]:
        """The register, filtered the way somebody looking for an exploit asks."""
        found = []
        for entry in self.all():
            if kind and entry.get("kind") != kind:
                continue
            if bug_class and bug_class not in (entry.get("classes") or []):
                continue
            if status and entry.get("status") != status:
                continue
            if target and target.lower() not in str(entry.get("target") or "").lower():
                continue
            found.append(entry)
        return found

    def get(self, identifier: str) -> dict[str, Any] | None:
        for entry in self.all():
            if entry.get("id") == identifier:
                return entry
        return None

    def summary(self) -> dict[str, Any]:
        entries = self.all()
        by_class: dict[str, int] = {}
        for entry in entries:
            for name in entry.get("classes") or []:
                by_class[name] = by_class.get(name, 0) + 1
        return {
            "total": len(entries),
            "zero_day": sum(1 for e in entries if e.get("kind") == "zero_day"),
            "one_day": sum(1 for e in entries if e.get("kind") == "one_day"),
            "reproduced": sum(1 for e in entries if e.get("status") == REPRODUCED),
            "by_class": dict(sorted(by_class.items(), key=lambda kv: -kv[1])),
        }

    # -- writing -------------------------------------------------------------------

    def allocate(self, year: int | None = None) -> str:
        """The next internal identifier.

        Derived from the register rather than from a counter file: a counter
        that drifts from the entries hands out an id somebody already has, and
        the register is the thing that must not collide.
        """
        year = year or datetime.now(UTC).year
        with _lock:
            highest = 0
            for entry in self.all():
                match = _ID.match(str(entry.get("id") or ""))
                if match and int(match.group(1)) == year:
                    highest = max(highest, int(match.group(2)))
            return f"{PREFIX}-{year}-{highest + 1:04d}"

    def record(
        self,
        *,
        identifier: str,
        kind: str,
        path: str,
        title: str,
        target: str = "",
        severity: str = "",
        cvss: Any = None,
        classes: list[str] | None = None,
        status: str = UNVERIFIED,
        run: str = "",
        advisory: str = "",
        bypass_of: str = "",
        possible_duplicate_of: list[str] | None = None,
    ) -> dict[str, Any]:
        """Add an exploit to the register, or update what we know about it.

        One run can produce more than one finding about the same published
        bug -- the reproduction, then a second way in. They share the CVE's
        id, so the later one used to erase the earlier: its folder, its class
        and its evidence all disappeared from the register while staying on
        disk. Findings that arrive under an id already held are kept beside
        it in ``also``, and only a finding with a higher severity takes over
        the headline.
        """
        entry = {
            "id": identifier,
            "kind": kind,
            "path": path,
            "title": title[:300],
            "target": target,
            "severity": severity,
            "cvss": cvss,
            "classes": classes or [],
            "status": status,
            "run": run,
            "advisory": advisory,
            "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        if bypass_of:
            entry["bypass_of"] = bypass_of
        if possible_duplicate_of:
            # It still gets filed: the folder holds the evidence either way, and
            # it may be a way around the published fix rather than the same bug.
            # A person decides; the register only says what it noticed.
            entry["possible_duplicate_of"] = list(dict.fromkeys(possible_duplicate_of))[:10]
        with _lock:
            held = next((e for e in self.all() if e.get("id") == identifier), None)
            if held is not None:
                # What a person decided about it outlives a re-filing.
                for kept in ("reported_at", "report_ref"):
                    if held.get(kept):
                        entry[kept] = held[kept]
            if held is not None and held.get("path") != path:
                entry = _merge(held, entry)
            entries = [e for e in self.all() if e.get("id") != identifier]
            entries.append(entry)
            entries.sort(key=lambda e: str(e.get("id")))
            self._write(entries, message=f"PoC register: {identifier} ({title[:80]})")
        return entry

    def set_status(self, identifier: str, status: str, *, detail: str = "") -> bool:
        """Record what an independent check made of this exploit."""
        with _lock:
            entries = self.all()
            for entry in entries:
                if entry.get("id") == identifier:
                    entry["status"] = status
                    if detail:
                        entry["status_detail"] = detail[:500]
                    self._write(entries, message=f"PoC register: {identifier} is {status}")
                    return True
        return False

    def mark_reported(self, identifier: str, *, ref: str = "", reported: bool = True) -> bool:
        """Note that this exploit has gone to the vendor or a programme -- or take it back.

        Separate from the verification status on purpose: a reproduced exploit
        is precisely the kind that gets reported, and reporting it does not
        make it any less reproduced.
        """
        with _lock:
            entries = self.all()
            for entry in entries:
                if entry.get("id") != identifier:
                    continue
                if reported:
                    entry["reported_at"] = datetime.now(UTC).isoformat(timespec="seconds")
                    entry["report_ref"] = str(ref or "").strip()[:500]
                else:
                    entry.pop("reported_at", None)
                    entry.pop("report_ref", None)
                verb = "reported" if reported else "no longer marked reported"
                self._write(entries, message=f"PoC register: {identifier} {verb}")
                return True
        return False

    def status_for_path(self, path: str, status: str, *, detail: str = "") -> int:
        """Move every exploit filed under a folder -- the verifier works by folder."""
        changed = 0
        with _lock:
            entries = self.all()
            for entry in entries:
                if entry.get("path") == path:
                    entry["status"] = status
                    if detail:
                        entry["status_detail"] = detail[:500]
                    changed += 1
            if changed:
                self._write(entries, message=f"PoC register: {path} is {status}")
        return changed

    def _write(self, entries: list[dict[str, Any]], *, message: str) -> None:
        self.store.write_all(
            {
                INDEX: json.dumps({"entries": entries}, indent=1, sort_keys=True),
                PAGE: markdown(entries),
            },
            message=message,
        )


#: Worst first, so the headline entry is the one worth reading.
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _merge(held: dict[str, Any], arriving: dict[str, Any]) -> dict[str, Any]:
    """Keep both findings under one id, the more severe one in front."""
    held = dict(held)
    others = [e for e in (held.pop("also", None) or []) if isinstance(e, dict)]
    rank = _RANK.get(str(arriving.get("severity") or "").strip().lower(), -1)
    if rank > _RANK.get(str(held.get("severity") or "").strip().lower(), -1):
        front, behind = arriving, held
    else:
        front, behind = held, arriving
    front = dict(front)
    seen = {str(e.get("path")) for e in others}
    if str(behind.get("path")) not in seen:
        others.append({k: v for k, v in behind.items() if k != "also"})
    front["also"] = others[:20]
    # Everything the run found is still this exploit's work.
    classes = list(front.get("classes") or [])
    for name in behind.get("classes") or []:
        if name not in classes:
            classes.append(name)
    front["classes"] = classes
    return front


def markdown(entries: list[dict[str, Any]]) -> str:
    """The register as a page, because JSON is not a thing people read."""
    lines = [
        "# Exploits this lab holds",
        "",
        "_Written by the lab. `HHV-` identifiers are our own, for bugs with no CVE._",
        "",
        "| Id | Class | Target | Severity | Checked | Exploit |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for entry in sorted(entries, key=lambda e: str(e.get("id"))):
        classes = ", ".join(entry.get("classes") or []) or "-"
        checked = {
            REPRODUCED: "reproduced",
            FAILED: "did not reproduce",
        }.get(str(entry.get("status")), "not checked")
        lines.append(
            f"| `{entry.get('id')}` | {classes} | {entry.get('target') or '-'} "
            f"| {entry.get('severity') or '-'} | {checked} | [{entry.get('path')}]"
            f"(../{entry.get('path')}) |"
        )
    if not entries:
        lines.append("| _nothing yet_ | | | | | |")
    lines += ["", "## What the statuses mean", ""]
    lines += [
        "- **reproduced** — a separate run, with no knowledge of the first, ran this "
        "exploit and saw it work. This is the only status worth trusting.",
        "- **did not reproduce** — that run could not make it work. Either the exploit "
        "is wrong or its conditions are not written down. Both are worth knowing.",
        "- **not checked** — nobody but its author has seen it run.",
        "",
    ]
    return "\n".join(lines)


__all__ = [
    "CHAINS",
    "CLASSES",
    "FAILED",
    "INDEX",
    "PAGE",
    "PREFIX",
    "REPRODUCED",
    "SERVER_SIDE",
    "UNVERIFIED",
    "Pocs",
    "classify",
    "markdown",
]
