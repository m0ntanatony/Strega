"""The static baseline a hunt should not have to pay for.

opengrep, ast-grep and gitleaks are deterministic: the same checkout gives
the same answers however many agents run them, and running them inside the
hunt spends model budget on something a server can do once and keep. So the
lab runs them itself, per commit, in the sandbox image (which carries the
tools and their rules), caches the result, hands the agents a digest in the
instruction and leaves the full output in the checkout for them to read.

Leads, not findings: a rule hit is a place worth reviewing, and the method
skill says so. Nothing here decides anything is a vulnerability.
"""

from __future__ import annotations

import json
import logging
import shutil
import threading
from typing import TYPE_CHECKING, Any

from strix.interface.web.lab_deploy import run_command
from strix.interface.web.versions import sandbox_image


if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

#: Where the full output is left for the agents, inside the slot's checkout.
IN_TREE = ".strix-lab"
TIMEOUT = 20 * 60
MAX_LEADS = 60
#: Rule hits below this are noise for a 0-day hunt.
KEEP = ("ERROR", "WARNING", "HIGH", "CRITICAL", "MEDIUM")

_SCRIPT = """
set -u
out=/out
mkdir -p "$out"
if command -v opengrep >/dev/null 2>&1; then
  opengrep scan --config /opt/opengrep-rules --taint-intrafile --json \
    --output "$out/opengrep.json" --quiet --timeout 600 /src 2>"$out/opengrep.err" || true
fi
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source /src --no-git --report-format json \
    --report-path "$out/gitleaks.json" --exit-code 0 >/dev/null 2>&1 || true
fi
exit 0
"""


class Baseline:
    """The static pass, run once per commit and kept."""

    def __init__(
        self,
        data_dir: Path,
        *,
        runner: Any = None,
        image: str | None = None,
    ) -> None:
        self.dir = data_dir / ".web" / "lab" / "sast"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.run = runner or run_command
        self._image = image
        self._lock = threading.Lock()

    @property
    def image(self) -> str:
        return self._image or sandbox_image()

    def path(self, project_id: str, sha: str) -> Path:
        return self.dir / f"{project_id}-{sha[:12]}.json"

    def get(self, project_id: str, sha: str) -> dict[str, Any] | None:
        try:
            data = json.loads(self.path(project_id, sha).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def ensure(
        self, project_id: str, sha: str, tree: Path, *, cancel: threading.Event | None = None
    ) -> dict[str, Any]:
        """The baseline for this commit, running the tools if it is not cached."""
        with self._lock:
            cached = self.get(project_id, sha)
            if cached is not None:
                self._place(tree, cached)
                return cached
        result = self._scan(tree, cancel)
        with self._lock:
            self.path(project_id, sha).write_text(json.dumps(result, indent=1), encoding="utf-8")
        self._place(tree, result)
        return result

    def _scan(self, tree: Path, cancel: threading.Event | None) -> dict[str, Any]:
        out = self.dir / f"work-{threading.get_ident():x}"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True, exist_ok=True)
        # The sandbox image runs as its own unprivileged user, which has no
        # claim on a directory this process made: it must be able to write here.
        out.chmod(0o777)
        try:
            code, output = self.run(
                ["docker", "run", "--rm", "--network", "none",
                 "--label", "strix.lab=1",
                 "-v", f"{tree}:/src:ro", "-v", f"{out}:/out",
                 "--entrypoint", "sh", self.image, "-c", _SCRIPT],
                TIMEOUT, None, None, cancel,
            )  # fmt: skip
            produced = (out / "opengrep.json").is_file()
            if code != 0 or not produced:
                # Nothing is claimed about code the tools did not actually read.
                why = (
                    (out / "opengrep.err").read_text(encoding="utf-8", errors="replace")[-300:]
                    if (out / "opengrep.err").is_file()
                    else ""
                )
                return {
                    "ran": False,
                    "error": (why or output or f"exit {code}").strip()[-300:] or "no output",
                    "leads": [],
                }
            return {"ran": True, "error": None, "leads": _leads(out), "secrets": _secrets(out)}
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def _place(self, tree: Path, result: dict[str, Any]) -> None:
        """Leave the full result where the agents can read it."""
        try:
            where = tree / IN_TREE
            where.mkdir(parents=True, exist_ok=True)
            (where / "static-baseline.json").write_text(
                json.dumps(result, indent=1), encoding="utf-8"
            )
            (where / "README.md").write_text(
                "The lab ran opengrep and gitleaks over this checkout before the hunt "
                "started and left the results here. They are leads, not findings.\n",
                encoding="utf-8",
            )
        except OSError:
            logger.info("could not leave the static baseline in %s", tree, exc_info=True)


def digest(result: dict[str, Any] | None) -> str:
    """The baseline as the agents should read it: where to look first."""
    if not result or not result.get("ran"):
        return ""
    leads = result.get("leads") or []
    secrets = result.get("secrets") or 0
    if not leads and not secrets:
        return (
            "The lab ran opengrep and gitleaks over this checkout before you started: "
            "no rule hits. That is a statement about the rules, not about the code -- "
            f"review from the sinks as usual. The full output is in {IN_TREE}/."
        )
    lines = [
        f"The lab already ran the static pass for you (full output in {IN_TREE}/"
        "static-baseline.json). Leads, not findings -- each one still has to be traced to an "
        "entry point and proved:",
    ]
    by_rule: dict[str, int] = {}
    for lead in leads:
        by_rule[lead["rule"]] = by_rule.get(lead["rule"], 0) + 1
    top = sorted(by_rule.items(), key=lambda item: -item[1])[:12]
    lines.append("- Rules that fired: " + ", ".join(f"{rule} ({n})" for rule, n in top))
    lines.append("- Where:")
    lines += [f"  - {lead['where']}: {lead['rule']} [{lead['severity']}]" for lead in leads[:30]]
    if secrets:
        lines.append(f"- gitleaks flagged {secrets} possible secret(s); see the full output.")
    return "\n".join(lines)


def _leads(out: Path) -> list[dict[str, str]]:
    try:
        data = json.loads((out / "opengrep.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    found = []
    for item in (data.get("results") if isinstance(data, dict) else None) or []:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        severity = str(extra.get("severity") or "").upper()
        if severity and severity not in KEEP:
            continue
        path = str(item.get("path") or "").removeprefix("/src/")
        line = ((item.get("start") or {}).get("line")) or 0
        found.append(
            {
                "rule": str(item.get("check_id") or "")[-70:],
                "where": f"{path}:{line}",
                "severity": severity or "INFO",
                "message": " ".join(str(extra.get("message") or "").split())[:200],
            }
        )
    return found[:MAX_LEADS]


def _secrets(out: Path) -> int:
    try:
        data = json.loads((out / "gitleaks.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    return len(data) if isinstance(data, list) else 0


__all__ = ["IN_TREE", "Baseline", "digest"]
