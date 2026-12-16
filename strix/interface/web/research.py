"""The research repository: what the lab learned, in files you can clone.

A finding that lives only in a run's JSON is not much use three months later,
and an exploit that needs the agent's context to run is not an exploit. So
everything worth keeping is written to a real git repository on the server,
under ``<data>/research``, and committed as it lands:

- ``projects/<project>/findings/<date>-<slug>/`` -- one folder per finding,
  self-contained: the exploit, what it needs, how to run it, what it proved,
  and the machine-readable record beside it. You can copy that folder onto an
  engagement laptop and it works there.
- ``cves/<CVE>/`` -- the advisory, the write-ups the lab found, our PoC, the
  public ones, and what the comparison said.
- ``projects/<project>/profile.md`` -- what is known about the codebase before
  anyone hunts it.
- ``targets/`` -- what the scout thinks is worth hunting next.

Git because history matters here: an exploit that stopped working after a
version bump, a finding that was re-verified a month later, a candidate list
that changed its mind. The repository has no remote; it is yours to clone,
push or ignore.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.interface.web.lab_projects import LabError, git


if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

logger = logging.getLogger(__name__)

_SLUG = re.compile(r"[^a-z0-9]+")
_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
MAX_SLUG = 60
#: Extensions we recognise for an exploit, by what the script looks like.
_SHEBANG = {
    "python": ".py",
    "bash": ".sh",
    "sh": ".sh",
    "ruby": ".rb",
    "node": ".js",
    "php": ".php",
    "perl": ".pl",
}
#: Third-party imports worth pinning in requirements.txt.
_PINNED = {
    "requests": "requests>=2.32,<3",
    "httpx": "httpx>=0.27,<1",
    "websockets": "websockets>=12,<16",
    "bs4": "beautifulsoup4>=4.12,<5",
    "lxml": "lxml>=5,<7",
    "yaml": "PyYAML>=6,<7",
    "jwt": "PyJWT>=2.8,<3",
    "paramiko": "paramiko>=3.4,<4",
}


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def slug(text: str, limit: int = MAX_SLUG) -> str:
    """A file-name-safe version of a title, never empty."""
    cleaned = _SLUG.sub("-", (text or "").lower()).strip("-")
    return (cleaned[:limit].strip("-")) or "untitled"


def _fence(text: str, language: str = "") -> str:
    """Fence a block, widening the fence if the text contains one."""
    body = str(text or "").strip("\n")
    ticks = "`" * max(3, *(len(m) + 1 for m in re.findall(r"`{3,}", body)), 3)
    return f"{ticks}{language}\n{body}\n{ticks}"


class Store:
    """The research repository, and the only thing that writes to it."""

    def __init__(self, data_dir: Path) -> None:
        self.dir = data_dir / "research"
        self._lock = threading.RLock()
        self._ready = False

    # -- the repository ------------------------------------------------------------

    def ensure(self) -> Path:
        """Create the repository on first use. Safe to call from anywhere."""
        with self._lock:
            if self._ready:
                return self.dir
            self.dir.mkdir(parents=True, exist_ok=True)
            if not (self.dir / ".git").is_dir():
                git(None, "init", "-q", "-b", "main", str(self.dir))
                git(self.dir, "config", "user.name", "strix lab")
                git(self.dir, "config", "user.email", "lab@localhost")
                # .index.json is bookkeeping -- which run filed which folder, so a
                # verification run can find them again. It is not research, and
                # leaving it untracked kept the tree permanently dirty.
                (self.dir / ".gitignore").write_text(
                    "*.tmp\nprojects/.index.json\n", encoding="utf-8"
                )
                (self.dir / "README.md").write_text(_ROOT_README, encoding="utf-8")
                git(self.dir, "add", "-A")
                self._commit("The lab's research repository")
            self._ready = True
            return self.dir

    def _commit(self, message: str) -> None:
        """Commit whatever is staged. An empty commit is not an error."""
        try:
            git(self.dir, "commit", "-q", "--no-verify", "-m", message[:2000])
        except LabError as exc:
            if "nothing to commit" not in str(exc).lower():
                logger.info("research: nothing committed (%s)", str(exc)[:200])

    def path(self, *parts: str) -> Path:
        """A path inside the repository. Refuses to leave it."""
        joined = "/".join(p.strip("/") for p in parts if p)
        if not joined or not _SAFE.match(joined) or ".." in joined.split("/"):
            raise LabError(f"unsafe research path: {joined!r}")
        return self.dir / joined

    def write(self, relative: str, text: str, *, message: str = "") -> Path:
        """Write one file and commit it."""
        with self._lock:
            self.ensure()
            target = self.path(relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            git(self.dir, "add", "--", relative)
            self._commit(message or f"Update {relative}")
            return target

    def write_all(self, files: Mapping[str, str | bytes], *, message: str) -> list[str]:
        """Write a folder's worth of files (text, or bytes for images) as one commit."""
        with self._lock:
            self.ensure()
            written = []
            for relative, content in files.items():
                target = self.path(relative)
                target.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(content, bytes):
                    target.write_bytes(content)
                else:
                    target.write_text(content, encoding="utf-8")
                written.append(relative)
            if written:
                git(self.dir, "add", "--", *written)
                self._commit(message)
            return written

    def read(self, relative: str) -> str:
        try:
            return self.path(relative).read_text(encoding="utf-8", errors="replace")
        except (OSError, LabError):
            return ""

    def exists(self, relative: str) -> bool:
        try:
            return self.path(relative).exists()
        except LabError:
            return False

    def tree(self, prefix: str = "", *, limit: int = 2000) -> list[dict[str, Any]]:
        """Files under a prefix, with their size and when they last changed."""
        try:
            root = self.path(prefix) if prefix else self.ensure()
        except LabError:
            return []
        if not root.exists():
            return []
        found = []
        for item in sorted(root.rglob("*")):
            if item.is_dir() or ".git" in item.parts:
                continue
            stat = item.stat()
            found.append(
                {
                    "path": str(item.relative_to(self.dir)),
                    "size": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(
                        timespec="seconds"
                    ),
                }
            )
            if len(found) >= limit:
                break
        return found

    def log(self, limit: int = 40) -> list[dict[str, str]]:
        """Recent commits, for showing what the lab has been doing."""
        try:
            self.ensure()
            out = git(self.dir, "log", f"-{limit}", "--pretty=format:%H%x1f%aI%x1f%s", "--no-color")
        except LabError:
            return []
        entries = []
        for line in out.splitlines():
            parts = line.split("\x1f")
            if len(parts) == 3:
                entries.append({"sha": parts[0][:10], "at": parts[1], "subject": parts[2]})
        return entries

    # -- findings ------------------------------------------------------------------

    def save_finding(
        self,
        *,
        project: str,
        finding: dict[str, Any],
        run: str,
        context: dict[str, Any] | None = None,
        identifier: str = "",
        evidence_dir: Path | None = None,
    ) -> str:
        """Write one finding as a folder that works on its own. Returns its path.

        ``evidence_dir`` is the run's stored evidence: the finding's
        screenshots are copied from there into the folder, so it still shows
        the proof after the run is deleted.

        ``identifier`` is our own name for a bug that has no CVE. It leads the
        folder name because that is where somebody looking for it will read
        it, and a title is not a name: titles get rewritten, references do not.
        """
        context = context or {}
        title = str(finding.get("title") or "untitled finding")
        stamp = f"{identifier}-" if identifier else f"{datetime.now(UTC):%Y-%m-%d}-"
        folder = f"projects/{slug(project, 40)}/findings/{stamp}{slug(title)}"
        script, extension = _exploit_of(finding)
        files: dict[str, str | bytes] = {
            f"{folder}/README.md": _finding_readme(finding, run, context, extension, identifier),
            f"{folder}/meta.json": json.dumps(
                _finding_meta(finding, run, context, identifier), indent=1, sort_keys=True
            ),
        }
        if script:
            files[f"{folder}/exploit{extension}"] = script
            requirements = _requirements(script) if extension == ".py" else ""
            if requirements:
                files[f"{folder}/requirements.txt"] = requirements
        shots = _screenshots(finding, evidence_dir)
        for name, _caption, data in shots:
            files[f"{folder}/evidence/{name}"] = data
        evidence = _evidence(finding, shots)
        if evidence:
            files[f"{folder}/evidence.md"] = evidence
        self.write_all(files, message=f"{title[:120]} (from {run})")
        return folder

    def mark_verified(self, folder: str, *, verdict: str, detail: str, run: str) -> None:
        """Record what an independent check made of a finding."""
        relative = f"{folder}/meta.json"
        try:
            meta = json.loads(self.read(relative) or "{}")
        except ValueError:
            meta = {}
        meta["verification"] = {"verdict": verdict, "detail": detail[:4000], "run": run,
                                "at": now_iso()}  # fmt: skip
        note = (
            f"\n## Independent check ({verdict})\n\n"
            f"Run `{run}` re-ran this exploit against the same instance on {now_iso()}.\n\n"
            f"{detail.strip()}\n"
        )
        readme = self.read(f"{folder}/README.md")
        self.write_all(
            {
                relative: json.dumps(meta, indent=1, sort_keys=True),
                f"{folder}/README.md": readme + note,
            },
            message=f"Check: {verdict} ({folder.rsplit('/', 1)[-1]})",
        )


def profile_markdown(
    project: dict[str, Any],
    docs: list[dict[str, str]],
    advisories: list[dict[str, str]],
    extra: str = "",
) -> str:
    """What is known about a codebase before anyone hunts it."""
    lines = [
        f"# {project.get('name') or 'project'}",
        "",
        f"{project.get('repo_url') or ''}",
        "",
        f"_Built by the lab on {now_iso()}. Regenerated when the project is refreshed._",
        "",
    ]
    if advisories:
        lines += [
            "## Published advisories",
            "",
            "What has been found here before says where to look again: a parser that was "
            "wrong once is worth reading twice.",
            "",
        ]
        lines += [
            f"- **{a.get('id')}** {a.get('cve') or ''} ({a.get('severity')}, "
            f"{a.get('published')}): {a.get('summary')}"
            for a in advisories[:40]
        ]
        lines.append("")
    if extra.strip():
        lines += ["## What the lab found out", "", extra.strip(), ""]
    for doc in docs:
        lines += [f"## {doc['name']}", "", doc["text"].strip(), ""]
    return "\n".join(lines)


def _exploit_of(finding: dict[str, Any]) -> tuple[str, str]:
    """The exploit script and the extension it should have."""
    script = str(finding.get("poc_script_code") or "").strip()
    if not script:
        return "", ""
    first = script.splitlines()[0].lower() if script else ""
    for name, extension in _SHEBANG.items():
        if first.startswith("#!") and name in first:
            return script, extension
    if "import " in script or "def " in script or "print(" in script:
        return script, ".py"
    if script.startswith(("curl ", "#!/", "set -", "for ", "while ")):
        return script, ".sh"
    return script, ".txt"


def _requirements(script: str) -> str:
    """Pin what the exploit imports, so the folder runs somewhere else."""
    imported = set(re.findall(r"^\s*(?:import|from)\s+([A-Za-z_][A-Za-z0-9_]*)", script, re.M))
    pins = sorted({_PINNED[name] for name in imported if name in _PINNED})
    if not pins:
        return ""
    return "# Pinned so this folder runs the same way next year.\n" + "\n".join(pins) + "\n"


def _finding_meta(
    finding: dict[str, Any], run: str, context: dict[str, Any], identifier: str = ""
) -> dict[str, Any]:
    return {
        "id": identifier,
        "title": str(finding.get("title") or ""),
        "severity": str(finding.get("severity") or ""),
        "cvss": finding.get("cvss_score") or finding.get("cvss"),
        "cwe": finding.get("cwe") or finding.get("cwes"),
        "advisory": context.get("advisory") or "",
        "project": context.get("project_name") or "",
        "repo": context.get("repo_url") or "",
        "commit": context.get("sha") or "",
        "version": context.get("ref") or "",
        "target": str(finding.get("target") or finding.get("endpoint") or ""),
        "run": run,
        "found_at": now_iso(),
        "verification": None,
    }


def _finding_readme(
    finding: dict[str, Any],
    run: str,
    context: dict[str, Any],
    extension: str,
    identifier: str = "",
) -> str:
    title = str(finding.get("title") or "Untitled finding")
    severity = str(finding.get("severity") or "unknown")
    lines = [f"# {identifier + ': ' if identifier else ''}{title}", "", f"**Severity:** {severity}"]
    if context.get("project_name"):
        lines.append(f"**Project:** {context['project_name']} ({context.get('repo_url') or ''})")
    if context.get("ref") or context.get("sha"):
        lines.append(
            f"**Version tested:** {context.get('ref') or ''} ({str(context.get('sha') or '')[:12]})"
        )
    if context.get("advisory"):
        lines.append(f"**Advisory:** {context['advisory']}")
    lines += [f"**Found by:** run `{run}` on {now_iso()}", ""]
    for heading, key in (
        ("What it is", "description"),
        ("Why it matters", "impact"),
        ("Root cause", "technical_analysis"),
        ("Prerequisites", "assumptions"),
        ("The fix", "remediation_steps"),
    ):
        value = str(finding.get(key) or "").strip()
        if value:
            lines += [f"## {heading}", "", value, ""]
    if extension:
        how = str(finding.get("poc_description") or "").strip()
        lines += ["## Running the exploit", ""]
        if how:
            lines += [how, ""]
        command = {".py": "python3 exploit.py", ".sh": "sh exploit.sh"}.get(
            extension, f"see exploit{extension}"
        )
        lines += [
            _fence(f"pip install -r requirements.txt   # if present\n{command} --help", "console"),
            "",
            "Everything this needs is in this folder. It takes the target as an argument and "
            "leaves a marker, not damage.",
            "",
        ]
    return "\n".join(lines)


_MAX_FOLDER_SHOTS = 8
_MAX_SHOT_BYTES = 8 * 1024 * 1024


def _screenshots(
    finding: dict[str, Any], evidence_dir: Path | None
) -> list[tuple[str, str, bytes]]:
    """The finding's stored screenshots as (file name, caption, bytes)."""
    if evidence_dir is None:
        return []
    shots = []
    for entry in finding.get("screenshots") or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("file") or "")
        # Only a plain file name inside the evidence folder; nothing a finding
        # says can point the copy elsewhere.
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}", name):
            continue
        path = evidence_dir / name
        try:
            if not path.is_file() or path.stat().st_size > _MAX_SHOT_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        shots.append((name, str(entry.get("caption") or "").strip(), data))
        if len(shots) >= _MAX_FOLDER_SHOTS:
            break
    return shots


def _evidence(finding: dict[str, Any], shots: list[tuple[str, str, bytes]]) -> str:
    parts = []
    for heading, key in (
        ("Evidence", "evidence"),
        ("What argues against it", "counterevidence"),
        ("Confidence", "confidence_rationale"),
    ):
        value = str(finding.get(key) or "").strip()
        if value:
            parts += [f"## {heading}", "", value, ""]
    if shots:
        parts += ["## Screenshots", ""]
        for name, caption, _data in shots:
            label = caption.replace("]", ")").replace("\n", " ") or name
            parts += [f"![{label}](evidence/{name})", "", f"*{label}*", ""]
    return "\n".join(["# Evidence", "", *parts]) if parts else ""


_ROOT_README = """# The lab's research

Everything the lab learned, as files. Written by the server as hunts finish;
nothing here is edited by hand (but nothing stops you).

- `targets/` -- what is worth hunting next, and why.
- `projects/<name>/profile.md` -- what is known about a codebase before anyone
  hunts it: what it does, where its attack surface is, what has been found in
  it before.
- `projects/<name>/findings/<date>-<title>/` -- one folder per finding. The
  exploit, what it needs, how to run it, what it proved. Copy the folder onto
  an engagement machine and it works there.
- `cves/<CVE-ID>/` -- the advisory, write-ups the lab found, our exploit, and
  the public ones it was compared against.

This is an ordinary git repository with no remote. Clone it, push it
somewhere private, or leave it alone.
"""


__all__ = ["Store", "now_iso", "profile_markdown", "slug"]
