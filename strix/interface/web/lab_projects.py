"""Open-source projects tracked by the research lab, and the git work behind them.

A project is one upstream repository. The lab keeps a single partial clone of
it (``--filter=blob:none``: full history, file contents fetched on demand) and
checks out each version it needs as a git worktree, so the vulnerable and the
patched version of a project share one object store on disk.

Layout under the data directory:

- ``.web/lab/projects/<id>.json``  the project record
- ``lab/repos/<id>/``              the clone (no checkout of its own)
- ``lab/trees/<id>/<slot>-<sha>/`` one worktree per deployed version

Scans bind-mount worktrees into their sandbox from the host, so these paths sit
under the data directory, which the container mounts at the same path.

Every git call goes through :func:`git` with no shell, a fixed set of
hardening options, and refs that were validated and resolved to a commit id
first. Repository URLs are restricted to https (or an existing local checkout).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import yaml


if TYPE_CHECKING:
    from collections.abc import Sequence


from strix.interface.web import software_kind
from strix.interface.web.lab_dists import DistError, digest, is_archive, safe_name, unpack
from strix.interface.web.lab_docs import MAX_NOTES_CHARS, Docs


logger = logging.getLogger(__name__)

_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
_REF_RE = re.compile(r"[A-Za-z0-9._/@^~+-]{1,200}")
_SHA_RE = re.compile(r"[0-9a-f]{7,64}")
_SLOT_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")
_ENV_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_GIT_TIMEOUT = 600
# How far back to look for the real patch when an advisory names a release commit.
_ADVISORY_ID = re.compile(r"(CVE|GHSA|OSV|PYSEC|GO|RUSTSEC)[-A-Za-z0-9]{4,40}")
_FIX_SEARCH = 400
# Tags that are not a release anyone runs.
_PRERELEASE = re.compile(
    r"(^|[-._])(rc|alpha|beta|dev|nightly|snapshot|preview|pre|canary|test)[-._0-9]*$"
    r"|[-._](rc|alpha|beta|dev|nightly|snapshot|preview|canary)[-._0-9]*(\+.*)?$",
    re.IGNORECASE,
)
# Files a release touches on its own. A commit that changes only these fixes nothing.
_METADATA = re.compile(
    r"(^|/)(pom\.xml|package(-lock)?\.json|yarn\.lock|Cargo\.(toml|lock)|go\.mod|go\.sum"
    r"|setup\.cfg|pyproject\.toml|build\.gradle(\.kts)?|gradle\.properties|.*\.gemspec"
    r"|.*\.nuspec|composer\.(json|lock)|CHANGELOG[^/]*|CHANGES[^/]*|HISTORY[^/]*|NEWS[^/]*"
    r"|RELEASE[^/]*|VERSION[^/]*|version\.(txt|py|rb|go|js|ts)|.*\.md|.*\.rst|.*\.txt"
    r"|\.github/.*|debian/changelog)$",
    re.IGNORECASE,
)
_HISTORY_MAX = 50
# A release commit's code change that is only its version number: a line
# naming a version and carrying one ("__version__ = '1.0.1'", "const Version = ...").
_VERSION_LINE = re.compile(r"version.*\d+\.\d+|\d+\.\d+.*version", re.IGNORECASE)
_VERSION_BUMP_MAX_LINES = 40
# How far back along the main line to look for the merge that brought a fix in.
_LANDING_SEARCH = 20_000
DEPLOY_MODES = ("compose", "image", "auto", "none")

#: A project whose software has source to read (the default), and one that
#: has only a vendor's published build.
SOURCE, PRODUCT = "source", "product"
#: What a vendor version may be called. Docker's own rule for a tag.
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
#: An image reference without its tag: registry, path, name.
_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,199}$")


def normalize_image(raw: str) -> str:
    """A vendor image reference, without the tag (which is the version)."""
    image = raw.strip().lower()
    if ":" in image.rsplit("/", 1)[-1]:
        image = image.rsplit(":", 1)[0]
    if not _IMAGE_RE.fullmatch(image) or ".." in image:
        raise LabError("Enter the image, such as atlassian/confluence or ghcr.io/org/app.")
    return image


def check_image_tag(raw: str) -> str:
    """One published version of a vendor image."""
    tag = str(raw or "").strip()
    if not _TAG_RE.fullmatch(tag):
        raise LabError("Enter the version as the vendor publishes it, such as 8.5.4.")
    return tag


def product_sha(tag: str) -> str:
    """A stable stand-in for a commit id, so a tag can travel as one.

    Runs, slots and deployment records all key on a commit. Rather than teach
    every one of them that a version is sometimes a string, a version gets an
    id of the shape they already expect. It is derived from the tag, so the
    same version is always the same id.
    """
    return hashlib.sha1(f"tag:{tag}".encode(), usedforsecurity=False).hexdigest()


def version_name(raw: Any) -> str:
    """What the operator calls a version, where the file's own name does not."""
    text = str(raw or "").strip()
    return check_image_tag(text) if text else ""


def version_label(project: dict[str, Any], sha: str) -> str:
    """What to call one of a vendor build's versions: as a person would.

    Its image tag, the name the operator gave it, the file it arrived as, and
    only then its id -- which is what agents and the page are shown.
    """
    tag = (project.get("tags") or {}).get(sha)
    if tag:
        return str(tag)
    record = (project.get("dists") or {}).get(sha) or {}
    return str(record.get("version") or record.get("name") or sha[:12])


#: What a key is called, where software is not.
_KEY_NAME = re.compile(
    r"(^|[._-])(api[_-]?keys?|access[_-]?keys?|private[_-]?keys?|keys?|tokens?|secrets?|"
    r"passwords?|passwd|credentials?|licen[cs]es?|id_rsa|id_ed25519|id_ecdsa)([._-]|$)"
    r"|\.(pem|key|keys|p12|pfx|ppk|jks|kbdx)$",
    re.IGNORECASE,
)


def looks_like_key(name: str) -> bool:
    """Whether a file is called like a key rather than like software.

    A version's files are shown to the setup agent. A vendor's API key,
    uploaded as the version itself, was read into the agent's first message,
    and so sent to whoever answers for the model.
    """
    return bool(_KEY_NAME.search(name))


def key_size_problem(size: int) -> str | None:
    """Why key material of this size is not taken, or None when it may be."""
    if size <= MAX_KEY_BYTES:
        return None
    limit = MAX_KEY_BYTES // 2**20
    return f"That file is larger than the {limit} MB the lab keeps for key material."


def _note(raw: Any) -> str:
    return str(raw or "").strip()[:MAX_VERSION_NOTES]


def _dist_id(sha: str, label: str) -> str:
    """A file is a version by what it holds and, once named, by what it is called.

    Unnamed, the id is the file's digest, as it always was. One installer that
    installs several versions is sent once per name, and each name is its own
    version of the same file.
    """
    if not label:
        return sha
    return hashlib.sha256(f"{sha}\n{label}".encode(), usedforsecurity=False).hexdigest()[:40]


def _named_id(label: str) -> str:
    """The id of a version that is a name and instructions and nothing else."""
    return hashlib.sha256(f"named:{label}".encode(), usedforsecurity=False).hexdigest()[:40]


def _version_text(project: dict[str, Any], record: dict[str, Any]) -> str:
    """What a slot says about its version, where the recipe can read it."""
    label = str(record.get("version") or record.get("name") or "")
    lines = [f"{project['name']}, version {label}"]
    note = str(record.get("note") or "").strip()
    if note:
        lines += ["", "How the operator says to install this version:", note]
    return "\n".join(lines) + "\n"


def _is_script(path: Path) -> bool:
    """Whether a file starts the way a script does, so it has to be runnable."""
    with contextlib.suppress(OSError), path.open("rb") as handle:
        return handle.read(2) == b"#!"
    return False


#: What a slot's tree says about the version it holds: the version's name, then
#: what the operator said about installing it. One deployment serves every
#: version of a vendor build, so this is where a recipe finds out which one is
#: running -- the way an image tag does for a product published as an image.
VERSION_FILE = "lab-version.txt"
#: What the operator may say about installing one version.
MAX_VERSION_NOTES = 4000
#: Key material is a licence or a repository key. More than this is not one.
MAX_KEY_BYTES = 4 * 1024 * 1024
_COMPOSE_NAMES = re.compile(r"^(docker-)?compose(\.[\w-]+)*\.ya?ml$", re.IGNORECASE)
_COMPOSE_SKIP_DIRS = {".git", "node_modules", "vendor", "third_party", ".venv", "dist", "build"}


class LabError(ValueError):
    """A lab request that cannot be carried out; the message is safe to show."""


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


def min_free_bytes() -> int:
    try:
        gigabytes = float(os.environ.get("STRIX_LAB_MIN_FREE_GB", "5"))
    except ValueError:
        gigabytes = 5.0
    return int(max(gigabytes, 0) * 1024**3)


def bench_min_free_bytes() -> int:
    """What a bench hunt needs free before it may start.

    A bench is two source trees, two toolchain installs and a consumer app, in
    a workspace volume that lives until the run is deleted -- gigabytes, where
    a service hunt only pulls an image. So it gets a floor of its own, four
    times the ordinary one. :func:`min_free_bytes` stays the real minimum: a
    lower setting here cannot take the lab under it.
    """
    try:
        gigabytes = float(os.environ.get("STRIX_LAB_BENCH_MIN_FREE_GB", "20"))
    except ValueError:
        gigabytes = 20.0
    return max(int(max(gigabytes, 0) * 1024**3), min_free_bytes())


def disk_free(path: Path) -> int:
    return shutil.disk_usage(path).free


def require_disk(path: Path, what: str) -> None:
    """Refuse work that writes gigabytes when the disk is nearly full."""
    free, needed = disk_free(path), min_free_bytes()
    if free < needed:
        raise LabError(
            f"Not enough disk to {what}: {free / 1024**3:.1f} GB free, the lab keeps at least "
            f"{needed / 1024**3:.0f} GB (STRIX_LAB_MIN_FREE_GB)."
        )


# -- validation ------------------------------------------------------------------


def valid_id(value: str) -> bool:
    return bool(_ID_RE.fullmatch(value))


def valid_slot(value: str) -> bool:
    return bool(_SLOT_RE.fullmatch(value))


def check_ref(ref: str) -> str:
    """A branch, tag or commit as typed by the operator, before git resolves it."""
    ref = ref.strip()
    if not _REF_RE.fullmatch(ref) or ref.startswith("-") or ".." in ref:
        raise LabError(f"Not a valid git ref: {ref[:80]!r}")
    return ref


def normalize_repo_url(raw: str, *, allow_local: bool) -> str:
    """An https repository URL (without ``.git``/trailing slash), or a local checkout."""
    url = raw.strip()
    if not url or url.startswith("-") or any(ch.isspace() for ch in url) or "\x00" in url:
        raise LabError("Enter the repository's https URL.")
    if allow_local and url.startswith("/"):
        path = Path(url).resolve()
        if not (path / ".git").exists():
            raise LabError("That local path is not a git checkout.")
        return str(path)
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.netloc or parts.username or parts.password:
        raise LabError("Use an https:// repository URL (no credentials in it).")
    repo_path = re.sub(r"\.git$", "", parts.path.rstrip("/"))
    if not re.fullmatch(r"(/[A-Za-z0-9._~-]+){2,6}", repo_path):
        raise LabError("That does not look like a repository URL.")
    return f"https://{parts.netloc.lower()}{repo_path}"


def same_repo(a: str, b: str) -> bool:
    def key(url: str) -> str:
        text = re.sub(r"\.git$", "", url.strip().rstrip("/")).lower()
        # ``git@github.com:owner/repo`` and ``https://github.com/owner/repo``
        # are the same repository, and someone who added one should not get a
        # second project when something else asks for the other.
        text = re.sub(r"^(?:ssh://)?(?:[^@/]+@)([^:/]+)[:/]", r"\1/", text)
        return text.removeprefix("https://").removeprefix("http://")

    return key(a) == key(b)


def parse_env(raw: Any) -> dict[str, str]:
    """``KEY=VALUE`` lines (or a mapping) for the deployed app's environment."""
    items: dict[str, str] = {}
    if isinstance(raw, dict):
        pairs = [(str(k), "" if v is None else str(v)) for k, v in raw.items()]
    else:
        pairs = []
        for line in str(raw or "").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            key, sep, value = stripped.partition("=")
            if not sep:
                raise LabError(f"Environment line needs KEY=VALUE: {stripped[:60]!r}")
            pairs.append((key.strip(), value))
    for key, value in pairs:
        if not _ENV_KEY_RE.fullmatch(key):
            raise LabError(f"Invalid environment variable name: {key[:60]!r}")
        if len(value) > 4096 or "\x00" in value:
            raise LabError(f"Value of {key} is too long or invalid.")
        items[key] = value
    if len(items) > 100:
        raise LabError("At most 100 environment variables.")
    return items


# -- git -------------------------------------------------------------------------


def git(
    repo: Path | None, *args: str, timeout: int = _GIT_TIMEOUT, allow_file: bool = False
) -> str:
    """Run git without a shell. Remote helpers that execute commands are refused."""
    command = [
        "git",
        "-c", "protocol.ext.allow=never",
        "-c", f"protocol.file.allow={'always' if allow_file else 'never'}",
        "-c", "core.hooksPath=/dev/null",
        "-c", "advice.detachedHead=false",
    ]  # fmt: skip
    if repo is not None:
        command += ["-C", str(repo)]
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),  # noqa: S108 - git only needs some HOME
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "LC_ALL": "C",
    }
    try:
        result = subprocess.run(  # noqa: S603 - fixed binary, validated arguments
            [*command, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"git {args[0]} timed out") from exc
    except FileNotFoundError as exc:
        raise LabError("git is not installed") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        raise LabError(f"git {args[0]} failed: {detail[-1] if detail else result.returncode}")
    return result.stdout


class Projects:
    """The project records, their clones and worktrees."""

    def __init__(self, data_dir: Path, *, allow_local_repos: bool | None = None) -> None:
        self.data_dir = data_dir
        self.records_dir = data_dir / ".web" / "lab" / "projects"
        self.repos_dir = data_dir / "lab" / "repos"
        self.trees_dir = data_dir / "lab" / "trees"
        self.docs = Docs(data_dir)
        for directory in (self.records_dir, self.repos_dir, self.trees_dir):
            directory.mkdir(parents=True, exist_ok=True)
        if allow_local_repos is None:
            allow_local_repos = os.environ.get("STRIX_LAB_ALLOW_LOCAL_REPOS") == "1"
        self.allow_local_repos = allow_local_repos
        self._lock = threading.RLock()
        self._repo_locks: dict[str, threading.Lock] = {}
        self._recover()

    # -- records ---------------------------------------------------------------

    def _path(self, project_id: str) -> Path:
        return self.records_dir / f"{project_id}.json"

    def get(self, project_id: str) -> dict[str, Any] | None:
        if not valid_id(project_id):
            return None
        try:
            data = json.loads(self._path(project_id).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def require(self, project_id: str) -> dict[str, Any]:
        project = self.get(project_id)
        if project is None:
            raise LabError("Unknown project.")
        return project

    def all(self) -> list[dict[str, Any]]:
        out = []
        for path in sorted(self.records_dir.glob("*.json")):
            project = self.get(path.stem)
            if project is not None:
                out.append(project)
        out.sort(key=lambda p: str(p.get("created") or ""), reverse=True)
        return out

    def save(self, project: dict[str, Any]) -> None:
        with self._lock:
            path = self._path(project["id"])
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(project, indent=2), encoding="utf-8")
            tmp.replace(path)

    def update(self, project_id: str, mutate: Any) -> dict[str, Any]:
        """Apply ``mutate(project)`` under the lock and save the result."""
        with self._lock:
            project = self.require(project_id)
            mutate(project)
            self.save(project)
            return project

    def _recover(self) -> None:
        """Work interrupted by a server restart cannot still be in progress."""
        for project in self.all():
            changed = False
            if project.get("state") == "cloning":
                project.update(state="error", error="Interrupted by a server restart.")
                changed = True
            for deployment in (project.get("deployments") or {}).values():
                if deployment.get("state") in {"deploying", "stopping"}:
                    deployment.update(state="failed", error="Interrupted by a server restart.")
                    changed = True
            if changed:
                self.save(project)

    # -- create / clone ----------------------------------------------------------

    def create(self, body: dict[str, Any]) -> dict[str, Any]:
        if str(body.get("kind") or "") == PRODUCT:
            return self._create_product(body)
        repo_url = normalize_repo_url(
            str(body.get("repo_url") or ""), allow_local=self.allow_local_repos
        )
        for existing in self.all():
            if same_repo(existing.get("repo_url", ""), repo_url):
                raise LabError(f"This repository is already the project '{existing['name']}'.")
        require_disk(self.data_dir, "clone a repository")
        base = re.sub(r"[^a-z0-9]+", "-", repo_url.rsplit("/", 1)[-1].lower()).strip("-")[:30]
        project_id = f"{base or 'project'}-{secrets.token_hex(2)}"
        name = " ".join(str(body.get("name") or "").split())[:80] or repo_url.rsplit("/", 1)[-1]
        project: dict[str, Any] = {
            "id": project_id,
            "name": name,
            "software": software_kind.clean(body.get("software")),
            "repo_url": repo_url,
            "state": "cloning",
            "error": None,
            "default_branch": None,
            "created": now_iso(),
            "deploy": {
                "mode": "none",
                "compose_file": None,
                "entry_service": None,
                "port": None,
                "image": None,
                "env": {},
                "fixtures": "",
                "verify_findings": True,
                "oob_dns": False,
                "auto_teardown": True,
            },
            "deployments": {},
            "watch": {
                "enabled": False,
                "interval_hours": 6,
                "branch": None,
                "last_reviewed": None,
                "last_checked": None,
                "security_only": False,
                "per_scan_budget": 5.0,
                "daily_budget": 20.0,
                "deploy": False,
                "history": [],
            },
        }
        self.save(project)
        threading.Thread(
            target=self._clone, args=(project_id,), name=f"lab-clone-{project_id}", daemon=True
        ).start()
        return project

    def _create_product(self, body: dict[str, Any]) -> dict[str, Any]:
        """A project with no source: a vendor's published image.

        Plenty of software worth hunting in is not on GitHub -- Confluence,
        Jira, GitLab's enterprise build, Nexus, the whole shelf of things a
        vendor lets you install but not read. The lab can still run two
        versions side by side and work between them, which is what a 1-day
        needs; what it cannot do is read the diff, so the hunt is black-box.

        A version here is an image tag rather than a commit. Everything
        downstream still speaks commits, so a tag is given a stable synthetic
        id (see :func:`product_sha`) and remembered against it.
        """
        raw_image = str(body.get("image") or "").strip()
        image = normalize_image(raw_image) if raw_image else ""
        for existing in self.all():
            if not image:
                break
            if (existing.get("deploy") or {}).get("image") == image and existing.get("kind") == (
                PRODUCT
            ):
                raise LabError(f"This image is already the project '{existing['name']}'.")
        asked = " ".join(str(body.get("name") or "").split())[:80]
        if not image and not asked:
            raise LabError("Give the software a name, or the image it is published as.")
        base = re.sub(r"[^a-z0-9]+", "-", (image.rsplit("/", 1)[-1] or asked).split(":")[0].lower())
        project_id = f"{base.strip('-')[:30] or 'product'}-{secrets.token_hex(2)}"
        name = asked or image.rsplit("/", 1)[-1]
        project: dict[str, Any] = {
            "id": project_id,
            "name": name,
            "software": software_kind.clean(body.get("software")),
            "kind": PRODUCT,
            # No clone, so nothing to wait for: it is usable at once.
            "repo_url": "",
            "state": "ready",
            "error": None,
            "default_branch": None,
            "created": now_iso(),
            "tags": {},
            # Uploaded distributions, keyed by the id standing in for a commit.
            "dists": {},
            # How this software is actually installed: the operator's notes,
            # the vendor's documents, and where its licence lives.
            "install_notes": "",
            "docs": [],
            "key_files": [],
            "deploy": {
                # With no image there is nothing to run yet: the versions will
                # arrive as archives, and what runs them is worked out then.
                "mode": "image" if image else "auto",
                "compose_file": None,
                "entry_service": None,
                "port": None,
                "image": image,
                "env": {},
                "fixtures": "",
                "verify_findings": True,
                "oob_dns": False,
                "auto_teardown": True,
            },
            "deployments": {},
            "watch": {
                "enabled": False,
                "interval_hours": 6,
                "branch": None,
                "last_reviewed": None,
                "last_checked": None,
                "security_only": False,
                "per_scan_budget": 5.0,
                "daily_budget": 20.0,
                "deploy": False,
                "history": [],
            },
        }
        self.save(project)
        return project

    def _clone(self, project_id: str) -> None:
        project = self.require(project_id)
        repo = self.repo_dir(project_id)
        local = project["repo_url"].startswith("/")
        try:
            if repo.exists():
                shutil.rmtree(repo)
            git(None, "clone", "--filter=blob:none", "--no-checkout", "--no-recurse-submodules",
                "--", project["repo_url"], str(repo), allow_file=local)  # fmt: skip
            branch = self.default_branch(project_id)
        except Exception as exc:  # noqa: BLE001 - anything left uncaught strands it at "cloning"
            logger.warning("lab clone of %s failed: %s", project_id, exc)
            message = str(exc) if isinstance(exc, LabError) else f"Clone failed: {exc}"
            self.update(project_id, lambda p: p.update(state="error", error=message))
            return
        self.update(
            project_id, lambda p: p.update(state="ready", error=None, default_branch=branch)
        )

    def reclone(self, project_id: str) -> dict[str, Any]:
        project = self.require(project_id)
        if project.get("state") == "cloning":
            raise LabError("Already cloning.")
        require_disk(self.data_dir, "clone a repository")
        project = self.update(project_id, lambda p: p.update(state="cloning", error=None))
        threading.Thread(target=self._clone, args=(project_id,), daemon=True).start()
        return project

    def set_config(self, project_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Change the name, software kind, deployment recipe, watch or testing policy."""
        deploy = body.get("deploy")
        watch = body.get("watch")
        testing = body.get("testing")

        def mutate(project: dict[str, Any]) -> None:
            if "name" in body:
                name = " ".join(str(body.get("name") or "").split())[:80]
                if name:
                    project["name"] = name
            if "software" in body:
                project["software"] = software_kind.clean(body.get("software"))
            if isinstance(deploy, dict):
                project["deploy"] = {**project.get("deploy", {}), **_clean_deploy(deploy)}
            if isinstance(watch, dict):
                project["watch"] = {**project.get("watch", {}), **_clean_watch(watch)}
            if isinstance(testing, dict):
                current = project.get("testing") or {}
                for kind, policy in _clean_testing(testing).items():
                    current[kind] = {**(current.get(kind) or {}), **policy}
                project["testing"] = current

        return self.update(project_id, mutate)

    def delete(self, project_id: str) -> None:
        project = self.require(project_id)
        for deployment in (project.get("deployments") or {}).values():
            if deployment.get("state") in {"up", "deploying"}:
                raise LabError("Tear down the project's deployments first.")
        with contextlib.suppress(FileNotFoundError):
            self._path(project_id).unlink()
        for directory in (self.trees_dir / project_id, self.repo_dir(project_id)):
            if directory.exists():
                shutil.rmtree(directory, ignore_errors=True)

    # -- git helpers -------------------------------------------------------------

    def repo_dir(self, project_id: str) -> Path:
        return self.repos_dir / project_id

    def repo_lock(self, project_id: str) -> threading.Lock:
        with self._lock:
            return self._repo_locks.setdefault(project_id, threading.Lock())

    def _ready_repo(self, project_id: str) -> Path:
        project = self.require(project_id)
        state = project.get("state")
        if state == "cloning":
            raise LabError("The repository is still being cloned.")
        if state != "ready":
            raise LabError("The repository clone failed; clone it again.")
        return self.repo_dir(project_id)

    def default_branch(self, project_id: str) -> str | None:
        repo = self.repo_dir(project_id)
        with contextlib.suppress(LabError):
            head = git(repo, "symbolic-ref", "--short", "refs/remotes/origin/HEAD").strip()
            return head.removeprefix("origin/") or None
        with contextlib.suppress(LabError):
            return git(repo, "symbolic-ref", "--short", "HEAD").strip() or None
        return None

    def fetch(self, project_id: str) -> None:
        repo = self._ready_repo(project_id)
        local = self.require(project_id)["repo_url"].startswith("/")
        with self.repo_lock(project_id):
            git(repo, "fetch", "--prune", "--tags", "--no-recurse-submodules", "origin",
                allow_file=local)  # fmt: skip

    def resolve(self, project_id: str, ref: str) -> str:
        """The full commit id for a branch, tag, commit or ``<sha>^``.

        For a product there is no repository: the ref is the vendor's version
        tag, and what comes back is the synthetic id standing in for it.
        """
        project = self.require(project_id)
        if project.get("kind") == PRODUCT:
            named = str(ref or "").strip()
            dists = project.get("dists") or {}
            for dist_id, record in dists.items():
                called = version_name(record.get("version"))
                if named in {dist_id, str(record.get("name") or ""), called}:
                    return str(dist_id)
            if named == "HEAD":
                # No version picked: a vendor build has no HEAD. The newest
                # file uploaded is what the operator means; with none, the
                # image's own default.
                if dists:
                    newest = max(dists.items(), key=lambda item: str(item[1].get("added") or ""))
                    return str(newest[0])
                named = "latest"
            tag = check_image_tag(named)
            sha = product_sha(tag)
            self.update(project_id, lambda p: p.setdefault("tags", {}).update({sha: tag}))
            return sha
        repo = self._ready_repo(project_id)
        ref = check_ref(ref)
        candidates = [ref]
        if not _SHA_RE.fullmatch(ref) and "^" not in ref and "~" not in ref:
            candidates.insert(0, f"origin/{ref}")
        for candidate in candidates:
            with contextlib.suppress(LabError):
                return git(repo, "rev-parse", "--verify", "--end-of-options",
                           f"{candidate}^{{commit}}").strip()  # fmt: skip
        raise LabError(f"'{ref}' is not a commit in this repository (try fetching first).")

    def list_refs(self, project_id: str) -> dict[str, Any]:
        project = self.require(project_id)
        if project.get("kind") == PRODUCT:
            # The registry is not enumerated here: the operator names the
            # version the vendor publishes. What is offered back is what this
            # project has already run, so a pair is easy to set up again.
            known = sorted({str(t) for t in (project.get("tags") or {}).values()}, reverse=True)
            versions = [{"name": tag, "sha": product_sha(tag), "date": ""} for tag in known]
            # A version that arrived as a file, or as a name, is a version like
            # any other, and the one most likely to be picked, so it comes
            # first. It goes by the name the operator gave it, where there is one.
            versions = [
                {
                    "name": str(d.get("version") or d.get("name") or i),
                    "sha": str(i),
                    "date": str(d.get("added") or ""),
                }
                for i, d in sorted(
                    (project.get("dists") or {}).items(),
                    key=lambda kv: str(kv[1].get("added") or ""),
                    reverse=True,
                )
            ] + versions
            return {"default_branch": None, "tags": versions, "branches": []}
        repo = self._ready_repo(project_id)
        out = git(repo, "for-each-ref", "--sort=-creatordate", "--count=300",
                  "--format=%(refname)\t%(objectname)\t%(creatordate:iso-strict)",
                  "refs/tags", "refs/remotes/origin")  # fmt: skip
        tags, branches = [], []
        for line in out.splitlines():
            refname, sha, date = [*line.split("\t"), "", ""][:3]
            if refname.startswith("refs/tags/"):
                tags.append({"name": refname[10:], "sha": sha, "date": date})
            elif refname.startswith("refs/remotes/origin/") and not refname.endswith("/HEAD"):
                branches.append({"name": refname[20:], "sha": sha, "date": date})
        return {
            "default_branch": self.require(project_id).get("default_branch"),
            "tags": tags[:150],
            "branches": branches[:150],
        }

    def commit_info(self, project_id: str, sha: str) -> dict[str, Any]:
        project = self.require(project_id)
        if project.get("kind") == PRODUCT:
            tag = str((project.get("tags") or {}).get(sha) or "")
            image = str((project.get("deploy") or {}).get("image") or "")
            return {
                "sha": sha,
                "parents": [],
                "author": image or "vendor",
                "date": "",
                "subject": f"version {tag}" if tag else "unknown version",
                "body": "",
            }
        repo = self._ready_repo(project_id)
        out = git(repo, "show", "-s", "--format=%H%x00%P%x00%an%x00%aI%x00%s%x00%b",
                  "--end-of-options", sha)  # fmt: skip
        full, parents, author, date, subject, body = (out.split("\x00") + [""] * 6)[:6]
        return {
            "sha": full.strip(),
            "parents": parents.split(),
            "author": author,
            "date": date,
            "subject": subject,
            "body": body.strip()[:4000],
        }

    def patch_text(self, project_id: str, sha: str, *, max_chars: int = 12_000) -> str:
        """The fix as a reviewer reads it: stat, then the diff, truncated."""
        repo = self._ready_repo(project_id)
        text = git(repo, "show", "--stat", "--patch", "--format=commit %H%n%s%n%n%b",
                   "--no-color", "--end-of-options", sha)  # fmt: skip
        if len(text) > max_chars:
            text = text[:max_chars] + f"\n... (truncated; full patch: git show {sha})"
        return text

    def changed_files(self, project_id: str, sha: str) -> list[str]:
        """The files a commit changes (empty for a merge that changes nothing)."""
        repo = self._ready_repo(project_id)
        out = git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-m",
                  "--first-parent", "--end-of-options", sha)  # fmt: skip
        return [line.strip() for line in out.splitlines() if line.strip()][:2000]

    def fixes_code(self, project_id: str, sha: str) -> bool:
        """Whether a commit changes code, rather than only release metadata.

        A release that bumps a version string kept in code (``__version__``,
        ``version.go``'s constant) is still only a release.
        """
        files = [name for name in self.changed_files(project_id, sha) if not _METADATA.search(name)]
        return bool(files) and not self._only_version_lines(project_id, sha, files)

    def _only_version_lines(self, project_id: str, sha: str, files: list[str]) -> bool:
        repo = self._ready_repo(project_id)
        try:
            diff = git(repo, "show", "--format=", "--unified=0", "--no-color", "-m",
                       "--first-parent", sha, "--", *files[:200])  # fmt: skip
        except LabError:
            return False
        changed = [
            line[1:].strip()
            for line in diff.splitlines()
            if line[:1] in {"+", "-"} and not line.startswith(("+++", "---"))
        ]
        changed = [line for line in changed if line]
        return (
            0 < len(changed) <= _VERSION_BUMP_MAX_LINES
            and all(len(line) < 200 and _VERSION_LINE.search(line) for line in changed)
        )

    def _is_ancestor(self, repo: Path, older: str, newer: str) -> bool:
        try:
            git(repo, "merge-base", "--is-ancestor", older, newer)
        except LabError:
            return False
        return True

    def _landing(self, project_id: str, sha: str) -> str:
        """The commit on the main line that brought ``sha`` in.

        ``sha`` itself when it is on the main line; otherwise the merge of the
        pull request it was part of. The main line is the default branch, or
        else a branch holding ``sha`` (a backport branch).
        """
        repo = self._ready_repo(project_id)
        branch = self.require(project_id).get("default_branch")
        tips = [f"refs/remotes/origin/{branch}"] if branch else []
        with contextlib.suppress(LabError):
            tips += git(repo, "for-each-ref", "--contains", sha, "--format=%(refname)",
                        "refs/remotes/origin").split()  # fmt: skip
        for tip in dict.fromkeys(tips):
            if tip.endswith("/HEAD") or not self._is_ancestor(repo, sha, tip):
                continue
            try:
                chain = git(repo, "rev-list", "--first-parent", f"--max-count={_LANDING_SEARCH}",
                            "--end-of-options", tip).split()  # fmt: skip
            except LabError:
                continue
            if sha in chain:
                return sha
            # Newest first: every commit up to the landing holds ``sha``, none after.
            low, high = 0, len(chain) - 1
            if not self._is_ancestor(repo, sha, chain[0]) or self._is_ancestor(
                repo, sha, chain[high]
            ):
                continue
            while low < high - 1:
                middle = (low + high) // 2
                if self._is_ancestor(repo, sha, chain[middle]):
                    low = middle
                else:
                    high = middle
            return chain[low]
        return sha

    def _fix_by_message(self, project_id: str, ids: Sequence[str], before: str) -> str:
        """The oldest commit before ``before`` whose message cites the advisory."""
        repo = self._ready_repo(project_id)
        wanted = [i for i in dict.fromkeys(ids) if _ADVISORY_ID.fullmatch(i)][:6]
        for ident in wanted:
            with contextlib.suppress(LabError):
                out = git(repo, "log", "--first-parent", f"--max-count={_FIX_SEARCH}",
                          "--format=%H", "--fixed-strings", f"--grep={ident}", "-i",
                          "--end-of-options", before)  # fmt: skip
                found = out.split()
                # Oldest first: the commit that fixed it, not a later mention of it.
                for sha in reversed(found):
                    if self.fixes_code(project_id, sha):
                        return sha
        return ""

    def one_day_refs(
        self,
        project_id: str,
        fix_ref: str,
        *,
        advisory_ids: Sequence[str] = (),
        advisory_fixes: Sequence[str] = (),
    ) -> dict[str, str]:
        """The pair of commits a 1-day runs on (see :meth:`_pair`), checked
        against every fix commit the advisory names: a vulnerable build that
        already holds one of them moves back to before the oldest."""
        refs = self._pair(project_id, fix_ref, advisory_ids=advisory_ids)
        repo = self._ready_repo(project_id)
        held = []
        for ref in dict.fromkeys(advisory_fixes):
            with contextlib.suppress(LabError):
                sha = self.resolve(project_id, ref)
                if (
                    sha != refs["fix"]
                    and self._is_ancestor(repo, sha, refs["vulnerable"])
                    and self.fixes_code(project_id, sha)
                ):
                    held.append(sha)
        if not held:
            return refs
        # The one none of the others is older than.
        oldest = next(
            sha
            for sha in held
            if not any(other != sha and self._is_ancestor(repo, other, sha) for other in held)
        )
        parents = self.commit_info(project_id, self._landing(project_id, oldest))["parents"]
        if not parents:
            return refs
        was = refs["vulnerable"]
        return {
            "fix": refs["fix"],
            "vulnerable": parents[0],
            "kind": "range",
            "note": (
                f"{was[:10]}, the build before {refs['fix'][:10]}, already holds the advisory's "
                f"fix {oldest[:10]}, so the vulnerable version is the one before that: "
                f"{parents[0][:10]}. The fix is the range between the two."
            ),
        }

    def _pair(
        self, project_id: str, fix_ref: str, *, advisory_ids: Sequence[str] = ()
    ) -> dict[str, str]:
        """The pair of commits a 1-day runs on: what to attack, and what fixed it.

        Advisories name "the commit that fixed it", but for a great many of
        them that commit is the *release* -- "Bump to v4.17.21", "[maven-
        release-plugin] prepare release 2.3.1-rc1" -- and the fix itself
        landed days earlier. Taking the release's parent as the vulnerable
        version then hands the agents a tree that already contains the fix.
        So: use the parent only when the named commit really changes code,
        otherwise look for the commit that cites the advisory, and failing
        that fall back to the release before it, which is vulnerable by
        definition.
        """
        fix = self.resolve(project_id, fix_ref)
        info = self.commit_info(project_id, fix)
        if self.fixes_code(project_id, fix):
            landing = self._landing(project_id, fix)
            if landing != fix:
                # One commit of a pull request; the commits before it in the
                # same pull request may hold the fix itself.
                parents = self.commit_info(project_id, landing)["parents"]
                if parents:
                    return {
                        "fix": landing,
                        "vulnerable": parents[0],
                        "kind": "pr",
                        "note": (
                            f"{fix[:10]} came in with {landing[:10]}, the merge of a pull "
                            "request, so the vulnerable version is the main line just before "
                            "that merge and the fix is the whole pull request."
                        ),
                    }
            if not info["parents"]:
                raise LabError("The fix commit has no parent to use as the vulnerable version.")
            return {"fix": fix, "vulnerable": info["parents"][0], "kind": "patch", "note": ""}

        named = f'{fix[:10]} ("{info["subject"][:60]}") only changes release metadata'
        better = self._fix_by_message(project_id, advisory_ids, fix)
        if better:
            parent = self.commit_info(project_id, better)["parents"]
            if parent:
                return {
                    "fix": better,
                    "vulnerable": parent[0],
                    "kind": "patch",
                    "note": f"{named}, so the fix itself was used instead: {better[:10]}.",
                }

        previous = self.previous_tag(project_id, fix)
        if previous:
            return {
                "fix": fix,
                "vulnerable": self.resolve(project_id, previous),
                "kind": "release",
                "note": (
                    f"{named}, so the release before it, {previous}, is the vulnerable version. "
                    "The fix is somewhere in the diff between the two, not in one commit."
                ),
            }
        if not info["parents"]:
            raise LabError("The fix commit has no parent to use as the vulnerable version.")
        return {
            "fix": fix,
            "vulnerable": info["parents"][0],
            "kind": "unknown",
            "note": (
                f"{named} and neither the fix commit nor an earlier release could be found. "
                "Check that the vulnerable version really is before trusting a result."
            ),
        }

    def previous_tag(self, project_id: str, sha: str) -> str:
        """The newest release tag that is an ancestor of ``sha`` but not ``sha``."""
        repo = self._ready_repo(project_id)
        with contextlib.suppress(LabError):
            parents = self.commit_info(project_id, sha)["parents"]
            if not parents:
                return ""
            # No --always: without a tag there is no previous release, and a
            # bare commit id would be the wrong answer dressed as the right one.
            return git(repo, "describe", "--tags", "--abbrev=0",
                       "--end-of-options", parents[0]).strip()  # fmt: skip
        return ""

    def range_text(self, project_id: str, base: str, head: str, *, max_chars: int = 12_000) -> str:
        """What changed between two versions: the stat, then as much diff as fits."""
        repo = self._ready_repo(project_id)
        stat = git(repo, "diff", "--stat", "--no-color", "--end-of-options", f"{base}..{head}")
        body = git(repo, "diff", "--no-color", "--end-of-options", f"{base}..{head}")
        text = f"diff {base[:12]}..{head[:12]}\n{stat}\n{body}"
        if len(text) > max_chars:
            span = f"{base[:12]}..{head[:12]}"
            text = text[:max_chars] + f"\n... (truncated; full diff: git diff {span})"
        return text

    def latest_release(self, project_id: str) -> str:
        """The newest release tag, pre-releases ignored; '' when there are none.

        What users run is a release, so that -- not a branch that moved this
        morning -- is what a 0-day hunt should be aimed at.
        """
        repo = self._ready_repo(project_id)
        branch = self.require(project_id).get("default_branch")
        # Version first, date only to break ties: a lightweight tag carries its
        # commit's date, and a batch of them can share one second.
        args = ["for-each-ref", "--sort=-creatordate", "--sort=-v:refname", "--count=300",
                "--format=%(refname:short)"]  # fmt: skip
        if branch:
            args.append(f"--merged=origin/{branch}")
        args.append("refs/tags")
        with contextlib.suppress(LabError):
            for line in git(repo, *args).splitlines():
                tag = line.strip()
                if tag and not _PRERELEASE.search(tag):
                    return tag
        return ""

    def commits_since(self, project_id: str, base: str, head: str) -> list[dict[str, Any]]:
        """Commits in ``base..head`` (oldest first) with the files each touches."""
        repo = self._ready_repo(project_id)
        out = git(repo, "log", "--reverse", "--no-merges", "--max-count=200", "--name-only",
                  "--format=%x01%H%x00%an%x00%aI%x00%s%x00%b%x02", "--end-of-options",
                  f"{base}..{head}")  # fmt: skip
        commits = []
        for chunk in out.split("\x01")[1:]:
            header, _, files = chunk.partition("\x02")
            sha, author, date, subject, body = (header.split("\x00") + [""] * 5)[:5]
            commits.append(
                {
                    "sha": sha,
                    "author": author,
                    "date": date,
                    "subject": subject,
                    "body": body.strip()[:2000],
                    "files": [f for f in files.strip().splitlines() if f.strip()],
                }
            )
        return commits

    # -- worktrees -------------------------------------------------------------

    def file_at(self, project_id: str, sha: str, path: str, *, max_chars: int = 200_000) -> str:
        """One file's contents at a commit, without checking anything out."""
        repo = self._ready_repo(project_id)
        with contextlib.suppress(LabError):
            return git(repo, "show", "--end-of-options", f"{sha}:{path}", timeout=60)[:max_chars]
        return ""

    # -- distributions ---------------------------------------------------------

    def dists_dir(self, project_id: str) -> Path:
        path = self.data_dir / ".web" / "lab" / "dists" / project_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def check_dist(self, project_id: str, name: str, size: int | None = None) -> str:
        """The file's clean name, if this project can take it; else why not.

        Any file is a version: an archive, an installer, a licence. What the
        lab does with it depends on what it is (see ``_product_tree``), and an
        archive that cannot be unpacked is refused then, with the reason.

        Run before an upload starts, so a file that would be refused is
        refused before a gigabyte of it has been sent. With ``size``, the disk
        is checked too: the file itself, plus the room the lab always keeps.
        """
        project = self.require(project_id)
        if project.get("kind") != PRODUCT:
            raise LabError("Only a vendor build takes distributions; a repository has commits.")
        try:
            clean = safe_name(name)
        except DistError as exc:
            raise LabError(str(exc)) from exc
        if not is_archive(clean) and looks_like_key(clean):
            # An archive is software whatever it is called: its name says
            # nothing about what is in it, and its files are not all read.
            raise LabError(
                "That file is named like a key, not like software, and a version's files are "
                "shown to the setup agent. Keep keys under 'Licence or key material', where they "
                "are not. If it really is the software, send it packed in an archive with the "
                "rest of what it needs to run."
            )
        if size is not None:
            folder = self.dists_dir(project_id)
            free, keep = disk_free(folder), min_free_bytes()
            if free < size + keep:
                raise LabError(
                    f"Not enough disk on the server for this file: {free / 1024**3:.1f} GB free, "
                    f"it needs {size / 1024**3:.1f} GB plus the {keep / 1024**3:.0f} GB the lab "
                    "keeps free (STRIX_LAB_MIN_FREE_GB). Delete old versions, runs or images "
                    "first."
                )
        return clean

    def adopt_dist(
        self,
        project_id: str,
        name: str,
        incoming: Path,
        *,
        version: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        """Take a downloaded or uploaded file in as a version of this product.

        The file is kept by what it holds: the same file sent twice is the
        same version, and a file swapped under the same name is another one.

        ``version`` is what to call it where the file's own name does not say
        -- one installer installs several versions -- and ``note`` is what the
        operator says about installing it. The same file under the same name
        stays one version, so sending it again changes only what it says.
        """
        try:
            clean = self.check_dist(project_id, name)
        except LabError:
            incoming.unlink(missing_ok=True)
            raise
        sha = digest(incoming)
        kept = self.dists_dir(project_id) / f"{sha}-{clean}"
        if kept.exists():
            incoming.unlink(missing_ok=True)
        else:
            incoming.replace(kept)
        label = version_name(version)
        identifier = _dist_id(sha, label)
        earlier = (self.require(project_id).get("dists") or {}).get(identifier) or {}
        record = {
            "id": identifier,
            "name": clean,
            "file": kept.name,
            "size": kept.stat().st_size,
            "added": earlier.get("added") or now_iso(),
            **({"version": label} if label else {}),
            "note": _note(note),
        }

        def mutate(project: dict[str, Any]) -> None:
            project.setdefault("dists", {})[identifier] = record

        self.update(project_id, mutate)
        return record

    def add_version(self, project_id: str, version: str, note: str = "") -> dict[str, Any]:
        """A version that is a name and the operator's instructions, and no file.

        Some vendors ship nothing to upload: their installer is fetched while
        the image is built, and what differs between two versions is the
        version it is asked for. The instructions say how, the name says which.
        The same name is the same version, so adding it again changes only
        what it says.
        """
        project = self.require(project_id)
        if project.get("kind") != PRODUCT:
            raise LabError(
                "Only a vendor build has versions without files; a repository has commits."
            )
        label = check_image_tag(str(version or "").strip())
        identifier = _named_id(label)
        earlier = (project.get("dists") or {}).get(identifier) or {}
        record = {
            "id": identifier,
            "name": label,
            "file": "",
            "size": 0,
            "added": earlier.get("added") or now_iso(),
            "version": label,
            "note": _note(note),
        }
        self.update(
            project_id, lambda p: p.setdefault("dists", {}).update({identifier: record})
        )
        return record

    def described(self, version: str, note: str) -> dict[str, Any]:
        """What an upload says about the version it is: checked, and shaped for its record.

        Called before an upload starts, so a version name the lab cannot use is
        refused before a byte of the file has been sent.
        """
        label = version_name(version)
        return {**({"version": label} if label else {}), "note": _note(note)}

    def describe_dist(self, project_id: str, dist_id: str, note: str) -> dict[str, Any]:
        """Change what a version says about installing it; nothing else about it moves."""
        project = self.require(project_id)
        record = (project.get("dists") or {}).get(dist_id)
        if not record:
            raise LabError("No such distribution.")
        record = {**record, "note": _note(note)}

        def mutate(current: dict[str, Any]) -> None:
            current.setdefault("dists", {})[dist_id] = record

        self.update(project_id, mutate)
        return record

    def remove_dist(self, project_id: str, dist_id: str) -> None:
        project = self.require(project_id)
        record = (project.get("dists") or {}).get(dist_id)
        if not record:
            raise LabError("No such distribution.")
        for slot, deployment in (project.get("deployments") or {}).items():
            if deployment.get("sha") == dist_id and deployment.get("state") not in {"", "down"}:
                raise LabError(f"The {slot} slot is running this version; take it down first.")
        for tree in self.trees_dir.glob(f"{project_id}/*-{dist_id[:12]}"):
            shutil.rmtree(tree, ignore_errors=True)
        self.update(project_id, lambda p: (p.get("dists") or {}).pop(dist_id, None) and None)
        others = (self.require(project_id).get("dists") or {}).values()
        used = {str(d.get("file") or "") for d in others}
        installer = record.get("installer") or {}
        kept = {str(record.get("file") or ""), str(installer.get("file") or "")} - {""}
        # One installer named as several versions is one file on disk.
        for name in kept - used:
            (self.dists_dir(project_id) / name).unlink(missing_ok=True)

    def keep_fetched(
        self, project_id: str, sha: str, tree: Path, placed: dict[str, str] | None = None
    ) -> dict[str, Any]:
        """Keep what an installer downloaded, with the version.

        The installer ran in one slot's copy of the version. Packed into the
        version's stored file, what it downloaded is what every slot unpacks
        from then on: without it, the other slot of a 1-day would hold the
        installer and not the product.

        What the lab adds to a slot itself is left out -- its copies of the key
        files, and the note naming the version. ``placed`` says where the
        installer needed a key file; it is remembered so that every slot gets
        one there too. What the installer wrote is kept as it wrote it, a key
        in an env file included: the software needs it, and the agent is never
        shown a file that holds one.
        """
        project = self.require(project_id)
        record = (project.get("dists") or {}).get(sha)
        if not record:
            raise LabError("No such distribution.")
        root = tree.resolve()
        placed = {str(key): str(folder) for key, folder in (placed or {}).items()}
        left_out = {
            Path(str(k.get("path") or "")).name for k in project.get("key_files") or []
        } | {VERSION_FILE, ".unpacked"}
        for name, where in placed.items():
            left_out.add(f"{where.strip('/')}/{name}" if where.strip("/") else name)
        require_disk(self.data_dir, "keep what the installer fetched")
        folder = self.dists_dir(project_id)
        archive = folder / f"{sha}-fetched-{secrets.token_hex(3)}.tar.gz"
        holding = folder / f".{archive.name}.tmp"
        top = str(record.get("version") or record["name"])
        kept = 0
        try:
            with tarfile.open(holding, "w:gz") as tar:
                for path in sorted(root.rglob("*")):
                    if not (path.is_symlink() or path.is_file() or path.is_dir()):
                        continue
                    relative = path.relative_to(root).as_posix()
                    if relative in left_out or (path.parent == root and path.name in left_out):
                        continue
                    info = tar.gettarinfo(str(path), arcname=f"{top}/{relative}")
                    if info.type not in (tarfile.REGTYPE, tarfile.SYMTYPE, tarfile.DIRTYPE):
                        continue
                    # What the lab unpacks is refused if it carries setuid bits, so none are kept.
                    info.mode &= 0o777
                    if info.type == tarfile.REGTYPE:
                        with path.open("rb") as handle:
                            tar.addfile(info, handle)
                        kept += info.size
                    else:
                        tar.addfile(info)
            holding.replace(archive)
        except OSError as exc:
            holding.unlink(missing_ok=True)
            archive.unlink(missing_ok=True)
            raise LabError(f"Could not keep what the installer fetched: {exc}") from exc
        installer = record.get("installer") or {
            "name": record["name"],
            "file": str(record.get("file") or ""),
        }
        updated = {
            **record,
            "file": archive.name,
            "size": archive.stat().st_size,
            "fetched": now_iso(),
            "installer": installer,
            **({"placed": placed} if placed else {}),
        }
        self.update(project_id, lambda p: p.setdefault("dists", {}).update({sha: updated}))
        previous = str(record.get("file") or "")
        kept_now = (self.require(project_id).get("dists") or {}).values()
        in_use = {str(d.get("file") or "") for d in kept_now}
        if previous and previous not in in_use and previous != str(installer.get("file") or ""):
            (folder / previous).unlink(missing_ok=True)
        return {**updated, "unpacked": kept}

    # -- installation material -------------------------------------------------

    def set_notes(self, project_id: str, notes: str) -> None:
        """The operator's own account of how this software is installed."""
        text = str(notes or "")[:MAX_NOTES_CHARS]
        self.update(project_id, lambda p: p.update(install_notes=text))

    def add_doc(self, project_id: str, *, title: str, text: str, origin: str) -> dict[str, Any]:
        """Keep a vendor document against this project."""
        project = self.require(project_id)
        if project.get("kind") != PRODUCT:
            raise LabError("Documents belong to a vendor build; a repository has its own docs.")
        record = self.docs.write(project_id, title, text, origin)
        self.update(project_id, lambda p: p.setdefault("docs", []).append(record))
        return record

    def remove_doc(self, project_id: str, doc_id: str) -> None:
        self.require(project_id)
        self.docs.forget(project_id, doc_id)
        self.update(
            project_id,
            lambda p: p.update(
                docs=[d for d in (p.get("docs") or []) if str(d.get("id")) != doc_id]
            ),
        )

    def add_key_file(self, project_id: str, name: str, content: str | bytes) -> dict[str, Any]:
        """Licence or key material, written into every slot but never shown.

        The setup agent is told the path and told not to read it. Keeping it
        out of the compose document keeps it out of the deploy log, the
        project record and anything the agents are handed.

        Taken as bytes, so a key that is not text arrives as it was.
        """
        project = self.require(project_id)
        if project.get("kind") != PRODUCT:
            raise LabError("Key material belongs to a vendor build.")
        clean = safe_name(name) if name else ""
        if not clean:
            raise LabError("Name the file, such as licence.xml.")
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        if not data.strip():
            raise LabError("Paste the licence or key.")
        if data.startswith(b"#!"):
            # The one thing the setup agent must be able to read is the installer,
            # and the one thing it may never read is what is kept here.
            raise LabError(
                "That file is a script, not key material: the setup agent may not read key "
                "material, and an installer is the one thing it has to read. Add it under "
                "Versions, or as a document."
            )
        too_big = key_size_problem(len(data))
        if too_big:
            raise LabError(too_big)
        path = self.keys_dir(project_id) / clean
        path.write_bytes(data)
        path.chmod(0o600)
        record = {"path": clean, "added": now_iso(), "bytes": path.stat().st_size}
        self.update(
            project_id,
            lambda p: p.update(
                key_files=[k for k in (p.get("key_files") or []) if k.get("path") != clean]
                + [record]
            ),
        )
        return record

    def stored_scripts(self, project: dict[str, Any]) -> list[str]:
        """Key material that is a script: an installer kept where it cannot be read."""
        found = []
        for record in project.get("key_files") or []:
            name = Path(str(record.get("path") or "")).name
            if name and _is_script(self.keys_dir(project["id"]) / name):
                found.append(name)
        return found

    def remove_key_file(self, project_id: str, name: str) -> None:
        self.require(project_id)
        clean = Path(str(name)).name
        (self.keys_dir(project_id) / clean).unlink(missing_ok=True)
        self.update(
            project_id,
            lambda p: p.update(
                key_files=[k for k in (p.get("key_files") or []) if k.get("path") != clean]
            ),
        )

    def keys_dir(self, project_id: str) -> Path:
        path = self.data_dir / ".web" / "lab" / "keys" / project_id
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o700)
        return path

    def place_key_files(
        self, project: dict[str, Any], tree: Path, record: dict[str, Any] | None = None
    ) -> list[str]:
        """Copy the key material into a slot's tree, where the software can read it.

        At the top of the tree, and -- where an installer said it needed a key
        somewhere else (``placed``) -- there too.
        """
        placed = []
        where: dict[str, str] = {}
        for item in project.get("key_files") or []:
            name = Path(str(item.get("path") or "")).name
            if name:
                where[name] = ""
        for name, folder in ((record or {}).get("placed") or {}).items():
            where[str(name)] = str(folder).strip("/")
        for name, folder in where.items():
            source = self.keys_dir(project["id"]) / name
            if not source.is_file():
                continue
            target = tree / folder / name if folder else tree / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            target.chmod(0o600)
            placed.append(f"{folder}/{name}" if folder else name)
        return placed

    def dist_file(self, project: dict[str, Any], sha: str) -> Path | None:
        """The file a version arrived as; None for an image tag, or a version that is words."""
        record = (project.get("dists") or {}).get(sha)
        if not record or not record.get("file"):
            return None
        return self.dists_dir(project["id"]) / str(record["file"])

    def _product_tree(self, project: dict[str, Any], slot: str, sha: str) -> Path:
        """A stand-in for the worktree: there is no source, only a version.

        Everything downstream expects a directory per slot, so it gets one.
        For a version that arrived as a file it holds that file -- unpacked
        where it is an archive, as it is where it is an installer -- beside the
        project's key material and :data:`VERSION_FILE`, which says which
        version this is. For a version that is only a name it holds the last
        two. For an image tag, which image and tag that is.
        """
        path = self.tree_path(project["id"], slot, sha)
        record = (project.get("dists") or {}).get(sha)
        if record is not None:
            archive = self.dist_file(project, sha)
            if archive is not None and is_archive(archive.name):
                # An archive's own files are the slot's tree, so the compose
                # modes and the AI setup work on it exactly as on a checkout.
                if not (path / ".unpacked").exists():
                    require_disk(self.data_dir, "unpack a distribution")
                    try:
                        unpack(archive, path)
                    except DistError as exc:
                        raise LabError(str(exc)) from exc
                    (path / ".unpacked").write_text(f"{archive.name}\n", encoding="utf-8")
            else:
                path.mkdir(parents=True, exist_ok=True)
                if archive is not None:
                    # Not an archive: the file is put there as the vendor
                    # shipped it, and the setup agent works out how to run it.
                    # A file of the lab's own note's name keeps its contents
                    # under a name of its own.
                    shipped = str(record["name"])
                    target = path / (f"vendor-{shipped}" if shipped == VERSION_FILE else shipped)
                    if not target.exists():
                        shutil.copyfile(archive, target)
                        target.chmod(0o755 if _is_script(archive) else 0o644)
            self.place_key_files(project, path, record)
            (path / VERSION_FILE).write_text(_version_text(project, record), encoding="utf-8")
            return path
        tag = str((project.get("tags") or {}).get(sha) or "")
        if not tag:
            raise LabError("That version was never resolved; set it again in Setup.")
        path.mkdir(parents=True, exist_ok=True)
        image = (project.get("deploy") or {}).get("image") or ""
        (path / "VERSION").write_text(
            f"{project['name']}\n{image}:{tag}\n\nNo source: this is a vendor build.\n",
            encoding="utf-8",
        )
        self.place_key_files(project, path)
        return path

    def product_image(self, project: dict[str, Any], sha: str) -> str:
        """The image this slot's version means, repository and tag."""
        image = str((project.get("deploy") or {}).get("image") or "")
        tag = str((project.get("tags") or {}).get(sha) or "")
        if not image or not tag:
            raise LabError("This product has no image for that version.")
        return f"{image}:{tag}"

    def tree_path(self, project_id: str, slot: str, sha: str) -> Path:
        return self.trees_dir / project_id / f"{slot}-{sha[:12]}"

    def checkout(self, project_id: str, slot: str, sha: str) -> Path:
        """A worktree of ``sha`` for ``slot`` (reused when it already exists)."""
        if not valid_slot(slot) or not _SHA_RE.fullmatch(sha):
            raise LabError("Invalid slot or commit.")
        project = self.require(project_id)
        if project.get("kind") == PRODUCT:
            return self._product_tree(project, slot, sha)
        repo = self._ready_repo(project_id)
        path = self.tree_path(project_id, slot, sha)
        with self.repo_lock(project_id):
            if (path / ".git").exists():
                return path
            require_disk(self.data_dir, "check out a version")
            path.parent.mkdir(parents=True, exist_ok=True)
            git(repo, "worktree", "prune")
            git(repo, "worktree", "add", "--detach", "--force", str(path), sha)
        return path

    def remove_tree(self, project_id: str, path: Path) -> None:
        root = (self.trees_dir / project_id).resolve()
        resolved = path.resolve()
        if root not in resolved.parents:
            return
        with self.repo_lock(project_id):
            with contextlib.suppress(LabError):
                git(self.repo_dir(project_id), "worktree", "remove", "--force", str(resolved))
            if resolved.exists():
                shutil.rmtree(resolved, ignore_errors=True)
            with contextlib.suppress(LabError):
                git(self.repo_dir(project_id), "worktree", "prune")

    def record_watch(self, project_id: str, entry: dict[str, Any], **changes: Any) -> None:
        def mutate(project: dict[str, Any]) -> None:
            watch = project.setdefault("watch", {})
            watch.update(changes)
            history = [entry, *(watch.get("history") or [])]
            watch["history"] = history[:_HISTORY_MAX]

        self.update(project_id, mutate)


# -- compose discovery -------------------------------------------------------------


def detect_compose(projects: Projects, project_id: str, sha: str) -> list[dict[str, Any]]:
    """Compose files at a commit, with the services that publish a port.

    Read straight from git, so no checkout is needed. Only a hint to pre-fill
    the form: a deployment renders the file with ``docker compose config``.
    """
    repo = projects.repo_dir(project_id)
    listing = git(repo, "ls-tree", "-r", "--name-only", "--end-of-options", sha)
    candidates = []
    for path in listing.splitlines():
        parts = path.split("/")
        if len(parts) > 4 or any(p in _COMPOSE_SKIP_DIRS for p in parts[:-1]):
            continue
        if _COMPOSE_NAMES.match(parts[-1]):
            candidates.append(path)
    candidates.sort(key=lambda f: (f.count("/"), "override" in f, f))
    found: list[dict[str, Any]] = []
    for path in candidates[:20]:
        with contextlib.suppress(LabError):
            content = git(repo, "show", "--end-of-options", f"{sha}:{path}", timeout=60)
            services = _compose_services(content)
            if services is not None:
                found.append({"file": path, "services": services})
    return found


def _compose_services(content: str) -> list[dict[str, Any]] | None:
    if len(content) > 512 * 1024:
        return None
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError:
        return None
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return None
    out = []
    for name, raw in services.items():
        spec = raw if isinstance(raw, dict) else {}
        ports = [p for p in (_container_port(item) for item in spec.get("ports") or []) if p]
        out.append(
            {
                "name": str(name),
                "ports": ports,
                "image": spec.get("image") if isinstance(spec.get("image"), str) else None,
                "build": bool(spec.get("build")),
                "infra": _is_infra(str(name), spec),
            }
        )
    return out


# Databases, caches, queues, mail catchers and proxies: rarely what the agents
# should attack, so the form does not pick them as the entry service.
_INFRA = re.compile(
    r"^(postgres(ql)?|postgis|mysql|mariadb|mongo(db)?|redis|valkey|memcached|elasticsearch|"
    r"opensearch|rabbitmq|kafka|zookeeper|nats|minio|mailhog|mailpit|maildev|smtp|clickhouse|"
    r"cassandra|couchdb|influxdb|etcd|consul|vault|adminer|pgadmin\d*|phpmyadmin|traefik|"
    r"caddy|haproxy|localstack|meilisearch|typesense|qdrant|chroma|db|database|cache|queue)$"
)


def _is_infra(name: str, spec: dict[str, Any]) -> bool:
    if spec.get("build"):
        return False
    raw = spec.get("image")
    image = raw if isinstance(raw, str) else ""
    base = image.rsplit("/", 1)[-1].split(":", 1)[0].split("@", 1)[0].lower()
    return bool(_INFRA.match(base) or _INFRA.match(name.lower()))


def _container_port(item: Any) -> int | None:
    if isinstance(item, dict):
        raw = item.get("target")
    else:
        text = re.sub(r"\$\{[^}:]*:?-?([^}]*)\}", r"\1", str(item)).split("/")[0]
        raw = text.rsplit(":", 1)[-1].split("-")[0]
    try:
        port = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def _clean_deploy(body: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "mode" in body:
        mode = str(body.get("mode") or "none")
        if mode not in DEPLOY_MODES:
            raise LabError(f"Deployment mode must be one of {', '.join(DEPLOY_MODES)}.")
        out["mode"] = mode
    if "compose_file" in body:
        compose_file = str(body.get("compose_file") or "").strip() or None
        if compose_file and (
            compose_file.startswith(("/", "-")) or ".." in Path(compose_file).parts
            or not _COMPOSE_NAMES.match(Path(compose_file).name)
        ):  # fmt: skip
            raise LabError("Pick a compose file inside the repository.")
        out["compose_file"] = compose_file
    if "entry_service" in body:
        service = str(body.get("entry_service") or "").strip() or None
        if service and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", service):
            raise LabError("Invalid service name.")
        out["entry_service"] = service
    if "port" in body:
        raw = body.get("port")
        port: int | None = None
        if raw not in (None, ""):
            try:
                port = int(str(raw))
            except ValueError as exc:
                raise LabError("Port must be a number.") from exc
            if not 0 < port < 65536:
                raise LabError("Port must be between 1 and 65535.")
        out["port"] = port
    if "image" in body:
        image = str(body.get("image") or "").strip() or None
        if image and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}", image):
            raise LabError("Invalid image name.")
        out["image"] = image
    if "env" in body:
        out["env"] = parse_env(body.get("env"))
    if "recipe" in body:
        out["recipe"] = clean_recipe(body.get("recipe"))
    if "fixtures" in body:
        # Accounts and data the operator has set up in the app for the agents
        # to use: two tenants and a victim are what authz bugs need.
        out["fixtures"] = str(body.get("fixtures") or "").strip()[:_MAX_FIXTURES]
    if "oob_dns" in body:
        out["oob_dns"] = bool(body.get("oob_dns"))
    if "verify_findings" in body:
        out["verify_findings"] = bool(body.get("verify_findings"))
    if "auto_teardown" in body:
        out["auto_teardown"] = bool(body.get("auto_teardown"))
    if "host" in body:
        host = str(body.get("host") or "").strip() or None
        if host and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", host):
            raise LabError("Invalid host name.")
        out["host"] = host
    return out


_MAX_RECIPE_CHARS = 64_000
_MAX_FIXTURES = 4_000


def clean_recipe(raw: Any) -> dict[str, Any] | None:
    """A generated (or hand-edited) deployment: compose text plus what it says about itself."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise LabError("The deployment recipe must be an object.")
    compose = str(raw.get("compose") or "").replace("\r\n", "\n")
    if len(compose) > _MAX_RECIPE_CHARS:
        raise LabError(f"The compose document is limited to {_MAX_RECIPE_CHARS} characters.")
    out: dict[str, Any] = {"compose": compose}
    for key, limit in (("notes", 4000), ("credentials", 1000), ("for_sha", 40), ("model", 200),
                       ("generated_at", 40)):  # fmt: skip
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            out[key] = value.strip()[:limit]
    out["verified"] = bool(raw.get("verified"))
    out["edited"] = bool(raw.get("edited"))
    return out


#: How a project gets tested, set for 0-days and 1-days separately because
#: they answer to different signals. A 1-day follows commits: a fix that
#: lands before its advisory is a 1-day for everyone still on the last
#: release. A 0-day hunt is work the lab chooses to spend, so it runs when
#: the code has moved, or on a clock, or not at all.
TESTING_MODES = ("off", "commit", "timer")


def _clean_testing(body: dict[str, Any]) -> dict[str, Any]:
    """The two policies, each validated on its own."""
    out: dict[str, Any] = {}
    for kind in ("zero_day", "one_day"):
        given = body.get(kind)
        if not isinstance(given, dict):
            continue
        policy: dict[str, Any] = {}
        if "mode" in given:
            mode = str(given.get("mode") or "off").strip().lower()
            if mode not in TESTING_MODES:
                raise LabError(f"Testing mode must be one of {', '.join(TESTING_MODES)}.")
            policy["mode"] = mode
        if "every_days" in given:
            try:
                days = float(str(given.get("every_days")))
            except ValueError as exc:
                raise LabError("The timer is a number of days.") from exc
            if not 0.25 <= days <= 365:
                raise LabError("The timer must be between six hours and a year.")
            policy["every_days"] = days
        if "budget" in given:
            try:
                budget = float(str(given.get("budget")))
            except ValueError as exc:
                raise LabError("Budgets must be numbers.") from exc
            if not 0 < budget <= 10_000:
                raise LabError("Budgets must be positive.")
            policy["budget"] = budget
        if policy:
            out[kind] = policy
    return out


def _clean_watch(body: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "enabled" in body:
        out["enabled"] = bool(body.get("enabled"))
    for key in ("security_only", "deploy"):
        if key in body:
            out[key] = bool(body.get(key))
    if "branch" in body:
        branch = str(body.get("branch") or "").strip() or None
        out["branch"] = check_ref(branch) if branch else None
    if "interval_hours" in body:
        try:
            hours = float(str(body.get("interval_hours")))
        except ValueError as exc:
            raise LabError("Interval must be a number of hours.") from exc
        if not 0.25 <= hours <= 24 * 7:
            raise LabError("Interval must be between 15 minutes and a week.")
        out["interval_hours"] = hours
    for key in ("per_scan_budget", "daily_budget"):
        if key in body:
            try:
                value = float(str(body.get(key)))
            except ValueError as exc:
                raise LabError("Budgets must be numbers.") from exc
            if not 0 < value <= 10_000:
                raise LabError("Budgets must be positive.")
            out[key] = value
    return out


__all__ = [
    "DEPLOY_MODES",
    "TESTING_MODES",
    "LabError",
    "Projects",
    "bench_min_free_bytes",
    "check_ref",
    "detect_compose",
    "disk_free",
    "git",
    "normalize_repo_url",
    "now_iso",
    "parse_env",
    "require_disk",
    "same_repo",
    "valid_id",
    "valid_slot",
]
