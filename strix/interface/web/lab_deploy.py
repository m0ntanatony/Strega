"""Run a version of an open-source project for the lab, without trusting it.

A compose file from an arbitrary repository is untrusted input that the host
Docker daemon would happily execute: ``privileged: true``, ``network_mode:
host``, a bind mount of ``/`` or of the Docker socket, or an ``external``
volume that is really another application's data. So the lab never runs the
project's file. It renders it with ``docker compose config`` (in a scrubbed
environment, so interpolation cannot read the web server's secrets), passes
the result through :func:`sanitize_compose`, and runs the sanitized document.

The sanitizer **refuses** anything that reaches outside the project (and names
each reason) rather than quietly dropping it, and strips what would collide
with the host: published ports and fixed container names. Every deployment
joins one private Docker network per project, ``strixlab-<id>``, where its
entry service answers as ``<slot>.<project>.lab``; the scan's sandbox joins
the same network (``STRIX_DOCKER_SANDBOX_NETWORK``). Nothing is published on
the host.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shlex
import subprocess
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from strix.interface.web.lab_dists import is_archive
from strix.interface.web.lab_projects import (
    PRODUCT,
    VERSION_FILE,
    LabError,
    min_free_bytes,
    now_iso,
    require_disk,
    valid_slot,
)


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.interface.web.lab_hosts import LabHosts
    from strix.interface.web.lab_projects import Projects

    # (argv, timeout, extra env, log file to stream to) -> (exit code, output)
    Runner = Callable[..., tuple[int, str]]


logger = logging.getLogger(__name__)

SLOTS = ("vulnerable", "patched", "target", "watch")
_UP_TIMEOUT = 1800
_CMD_TIMEOUT = 120
_LOG_TAIL = 64 * 1024
# A tiny container on the lab network checks that the app answers; pinned so
# the check never runs an image that changed under the same tag.
_PROBE_IMAGE = (
    "busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
)
_PROBE_SCRIPT = (
    'end=$(( $(date +%s) + $3 )); while :; do nc -z -w 3 "$1" "$2" && exit 0; '
    '[ "$(date +%s)" -ge "$end" ] && exit 1; sleep 2; done'
)
# Ports an image declares that are never the web app (SSH, mail, databases, ...).
_NON_HTTP_PORTS = frozenset(
    {21, 22, 23, 25, 53, 110, 143, 465, 587, 993, 995, 1433, 1521, 2375, 2376, 3306,
     5432, 5672, 6379, 9042, 11211, 27017}
)  # fmt: skip
_HTTP_PORTS = (80, 8080, 3000, 8000, 5000, 8081, 8888, 9000)
# The local end of an app running on another host: ssh port forwards on the
# lab network under the app's alias.
_RELAY_IMAGE = "strix-lab-relay:1"
_RELAY_DOCKERFILE = (
    "FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc\n"
    "RUN apk add --no-cache openssh-client && mkdir -m 700 /lab\n"
)

# Capabilities a normal application may ask for. Anything else (SYS_ADMIN,
# SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH, BPF, ALL, ...) reaches the host.
_SAFE_CAPS = frozenset(
    {
        "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "IPC_LOCK", "KILL",
        "MKNOD", "NET_ADMIN", "NET_BIND_SERVICE", "NET_RAW", "SETFCAP", "SETGID", "SETPCAP",
        "SETUID", "SYS_CHROOT", "SYS_NICE", "SYS_RESOURCE",
    }
)  # fmt: skip
_HOST_NAMESPACES = ("pid", "ipc", "uts", "userns_mode", "cgroup")
# Keys that let a container escape its sandbox or reach the host directly.
_REFUSED_KEYS = (
    "privileged", "devices", "device_cgroup_rules", "cgroup_parent", "runtime",
    "volume_driver", "external_links", "gpus", "credential_spec", "provider",
)  # fmt: skip
_STRIPPED_KEYS = ("ports", "container_name", "develop", "oom_kill_disable")


class DeployRefusedError(LabError):
    """The project's compose file asks for something the lab will not run."""

    def __init__(self, reasons: list[str]) -> None:
        self.reasons = reasons
        super().__init__("The lab will not run this compose file: " + "; ".join(reasons))


def network_name(project_id: str, host: str | None = None) -> str:
    """The project's lab network; on a lab host the app's side has its own name,
    so it never shares an alias with the relay if that host is this machine."""
    return f"strixlab-{project_id}-remote" if host else f"strixlab-{project_id}"


def compose_project(project_id: str, slot: str) -> str:
    return f"strixlab-{project_id}-{slot}"


def alias_for(project_id: str, slot: str) -> str:
    return f"{slot}.{project_id}.lab"


def _within(path: str, root: Path) -> bool:
    try:
        resolved = Path(path).resolve()
    except (OSError, RuntimeError):
        return False
    return resolved == root or root in resolved.parents


def _limits() -> tuple[str, float]:
    memory = os.environ.get("STRIX_LAB_MEM_LIMIT", "2g")
    try:
        cpus = float(os.environ.get("STRIX_LAB_CPUS", "2"))
    except ValueError:
        cpus = 2.0
    return memory, cpus


#: Where a Dockerfile written inline is put, for the builder to find.
INLINE_DOCKERFILE = "Dockerfile.strix-{}"


def write_inline_dockerfiles(doc: dict[str, Any], tree: Path) -> None:
    """Put each ``build.dockerfile_inline`` in a file, and point the build at it.

    Strega's own container ships the Docker CLI and the compose plugin, and no
    buildx. So what the lab builds goes through Docker's classic builder, which
    ignores an inline Dockerfile and looks for one called ``Dockerfile`` in the
    context -- every build the setup agent wrote without one failed at once.
    BuildKit reads the file just as well, so one way serves both. The file goes
    in the build context, which is the version's folder: that is what travels
    to a lab host with the rest of it.
    """
    root = tree.resolve()
    services = doc.get("services") if isinstance(doc, dict) else None
    for name, raw in (services or {}).items():
        build = raw.get("build") if isinstance(raw, dict) else None
        if not isinstance(build, dict) or "dockerfile_inline" not in build:
            continue
        context = Path(str(build.get("context") or "."))
        folder = (context if context.is_absolute() else tree / context).resolve()
        if not _within(str(folder), root):
            continue  # the sanitizer refuses to build from there; nothing is written
        target = folder / INLINE_DOCKERFILE.format(name)
        try:
            target.write_text(str(build.get("dockerfile_inline") or ""), encoding="utf-8")
        except OSError as exc:
            raise LabError(f"Could not write the Dockerfile of '{name}': {exc}") from exc
        build["dockerfile"] = INLINE_DOCKERFILE.format(name)
        del build["dockerfile_inline"]


def sanitize_compose(  # noqa: PLR0915
    doc: dict[str, Any],
    *,
    tree: Path,
    project_id: str,
    slot: str,
    entry_service: str | None,
    network: str,
    dns: str = "",
) -> tuple[dict[str, Any], list[str]]:
    """A copy of a rendered compose document that is safe to run, plus notes.

    Raises :class:`DeployRefusedError` listing every problem at once.
    """
    root = tree.resolve()
    reasons: list[str] = []
    notes: list[str] = []
    services = doc.get("services")
    if not isinstance(services, dict) or not services:
        raise DeployRefusedError(["it defines no services"])
    if entry_service and entry_service not in services:
        raise DeployRefusedError([f"there is no service named '{entry_service}'"])
    memory, cpus = _limits()
    clean_services: dict[str, Any] = {}

    for name, raw in services.items():
        spec = dict(raw) if isinstance(raw, dict) else {}
        where = f"service '{name}'"
        for key in _REFUSED_KEYS:
            if spec.get(key):
                reasons.append(f"{where} sets {key}")
        network_mode = spec.get("network_mode")
        if network_mode and not (
            network_mode == "none"
            or (network_mode.startswith("service:") and network_mode[8:] in services)
        ):
            reasons.append(f"{where} uses network_mode: {network_mode}")
        for key in _HOST_NAMESPACES:
            value = str(spec.get(key) or "")
            if value == "host" or value.startswith("container:"):
                reasons.append(
                    f"{where} shares the {key.removesuffix('_mode')} namespace ({value})"
                )
        for option in spec.get("security_opt") or []:
            text = str(option).lower()
            if "unconfined" in text or "disable" in text:
                reasons.append(f"{where} weakens confinement ({option})")
        bad_caps = sorted(
            str(c).upper().removeprefix("CAP_")
            for c in spec.get("cap_add") or []
            if str(c).upper().removeprefix("CAP_") not in _SAFE_CAPS
        )
        if bad_caps:
            reasons.append(f"{where} adds capabilities {', '.join(bad_caps)}")
        for volume in spec.get("volumes") or []:
            problem = _volume_problem(volume, root)
            if problem:
                reasons.append(f"{where} {problem}")
        for source in spec.get("volumes_from") or []:
            if str(source).startswith("container:") or str(source).split(":")[0] not in services:
                reasons.append(f"{where} mounts volumes from outside the project ({source})")
        build = spec.get("build")
        if isinstance(build, dict):
            reasons.extend(f"{where} {p}" for p in _build_problems(build, root))
        for item in spec.get("secrets") or []:
            if isinstance(item, dict) and str(item.get("source", "")).startswith("/"):
                reasons.append(f"{where} reads a secret from the host")
        if spec.get("build"):
            # Build this version from the checkout. A published image name
            # (often with ``pull_policy: always``) would run upstream's latest
            # release in every slot and share one tag between slots; without
            # it compose names the image per slot and ``down --rmi local``
            # removes it again.
            if spec.pop("image", None):
                notes.append(f"'{name}': built from this version's source, not the published image")
            spec.pop("pull_policy", None)
        for key in _STRIPPED_KEYS:
            if key in spec:
                spec.pop(key)
                if key == "ports":
                    notes.append(
                        f"'{name}': published ports removed (reached over the lab network)"
                    )
        spec["labels"] = {
            **_as_mapping(spec.get("labels")),
            "strix.lab.project": project_id,
            "strix.lab.slot": slot,
        }
        spec["restart"] = "on-failure:5" if spec.get("restart") not in (None, "no") else "no"
        spec["logging"] = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "2"}}
        limits = ((spec.get("deploy") or {}).get("resources") or {}).get("limits") or {}
        if not spec.get("mem_limit") and not limits.get("memory"):
            spec["mem_limit"] = memory
        if not spec.get("cpus") and not limits.get("cpus"):
            spec["cpus"] = cpus
        spec.setdefault("pids_limit", 2048)
        if name == entry_service and not network_mode:
            nets = _as_mapping(spec.get("networks")) or {"default": None}
            nets["strixlab"] = {"aliases": [alias_for(project_id, slot)]}
            spec["networks"] = nets
        if dns:
            # The lab's own listener, so a name the app resolves is recorded.
            # It forwards everything that is not a lab name to Docker's resolver.
            spec["dns"] = [dns]
        clean_services[name] = spec

    for key, label in (("networks", "network"), ("volumes", "volume")):
        for name, raw in (doc.get(key) or {}).items():
            spec = raw if isinstance(raw, dict) else {}
            if spec.get("external"):
                reasons.append(f"{label} '{name}' is external (belongs to something else)")
            explicit = spec.get("name")
            if explicit and explicit != f"{doc.get('name', '')}_{name}":
                reasons.append(f"{label} '{name}' has a fixed name ({explicit})")
            if spec.get("driver") not in (None, "", "local", "bridge", "default"):
                reasons.append(f"{label} '{name}' uses driver {spec.get('driver')}")
            if spec.get("driver_opts"):
                reasons.append(f"{label} '{name}' sets driver_opts")
    for key in ("secrets", "configs"):
        for name, raw in (doc.get(key) or {}).items():
            spec = raw if isinstance(raw, dict) else {}
            if spec.get("external") or spec.get("environment"):
                reasons.append(f"{key[:-1]} '{name}' reads from outside the project")
            if spec.get("file") and not _within(str(spec["file"]), root):
                reasons.append(f"{key[:-1]} '{name}' reads a file outside the repository")

    if reasons:
        raise DeployRefusedError(sorted(set(reasons)))

    networks = {
        name: {k: v for k, v in (spec or {}).items() if k != "name"}
        for name, spec in (doc.get("networks") or {}).items()
    }
    networks["strixlab"] = {"external": True, "name": network}
    volumes = {
        name: {k: v for k, v in (spec or {}).items() if k != "name"}
        for name, spec in (doc.get("volumes") or {}).items()
    }
    clean: dict[str, Any] = {
        "name": compose_project(project_id, slot),
        "services": clean_services,
        "networks": networks,
    }
    if volumes:
        clean["volumes"] = volumes
    for key in ("secrets", "configs"):
        if doc.get(key):
            clean[key] = doc[key]
    return clean, notes


def _version_blind(project: dict[str, Any], sha: str, rendered: dict[str, Any]) -> str | None:
    """A note where every version would run as the one the document was written for.

    One document serves every version of a vendor build. A version that is an
    installer, or only a name, differs from the others by nothing but what
    ``lab-version.txt`` says -- so a document that never reads that file gives
    the same installation in every slot, and a "patched" slot is not patched.
    """
    record = (project.get("dists") or {}).get(sha)
    if record is None:
        return None  # an image tag: the document names it per slot
    shipped = str(record.get("file") or "")
    if shipped and is_archive(shipped):
        return None  # the version is its own files
    if VERSION_FILE in _document_text(rendered):
        return None
    return (
        f"this version differs from the others only by {VERSION_FILE}, which the deployment "
        "never reads: every version will run as the one the document was written for"
    )


def _document_text(rendered: dict[str, Any]) -> str:
    """Everything a deployment says: its document, and the Dockerfiles it builds from.

    A Dockerfile written inline is put in a file before the build (see
    ``write_inline_dockerfiles``), so the document alone no longer holds it.
    """
    text = json.dumps(rendered)
    services = rendered.get("services") if isinstance(rendered, dict) else None
    for raw in (services or {}).values():
        build = raw.get("build") if isinstance(raw, dict) else None
        if not isinstance(build, dict) or not build.get("dockerfile"):
            continue
        context = Path(str(build.get("context") or "."))
        dockerfile = context / str(build["dockerfile"])
        with contextlib.suppress(OSError, UnicodeDecodeError):
            text += dockerfile.read_text(encoding="utf-8", errors="replace")
    return text


def _as_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, list):
        out: dict[str, Any] = {}
        for item in value:
            key, _, val = str(item).partition("=")
            out[key] = val
        return out
    return {}


def _volume_problem(volume: Any, root: Path) -> str | None:
    if isinstance(volume, str):
        source = volume.split(":", 1)[0] if ":" in volume else ""
        kind = "bind" if source.startswith(("/", ".", "~")) else "volume"
    elif isinstance(volume, dict):
        source = str(volume.get("source") or "")
        kind = str(volume.get("type") or "volume")
    else:
        return "has an unreadable volume entry"
    if "docker.sock" in source or "docker.sock" in str(volume):
        return "mounts the Docker socket"
    if kind == "bind":
        if not source or not _within(source, root):
            return f"mounts a host path outside the repository ({source or '?'})"
    elif kind not in {"volume", "tmpfs"}:
        return f"uses a {kind} mount"
    return None


def _build_problems(build: dict[str, Any], root: Path) -> list[str]:
    problems = []
    contexts = [str(build.get("context") or "")]
    contexts += [str(v) for v in (build.get("additional_contexts") or {}).values()]
    for context in contexts:
        remote = re.match(r"^[a-z][a-z0-9+.-]*://|^git@", context)
        if (
            context
            and not remote
            and not context.startswith(("docker-image:", "service:"))
            and (not _within(context, root))
        ):
            problems.append(f"builds from outside the repository ({context})")
    if str(build.get("network") or "") == "host":
        problems.append("builds with host networking")
    if build.get("privileged"):
        problems.append("builds privileged")
    if build.get("ssh"):
        problems.append("forwards SSH keys into the build")
    if build.get("entitlements"):
        problems.append("asks for build entitlements")
    for secret in build.get("secrets") or []:
        if isinstance(secret, dict) and str(secret.get("source", "")).startswith("/"):
            problems.append("reads a host secret during the build")
    return problems


def ready_timeout() -> int:
    """Seconds a fresh deployment gets to start answering on its port."""
    try:
        return max(10, int(os.environ.get("STRIX_LAB_READY_TIMEOUT", "300")))
    except ValueError:
        return 300


def pick_port(exposed: list[str]) -> int | None:
    """The web port among an image's declared ports (``["22/tcp", "3000/tcp"]`` -> 3000)."""
    ports = set()
    for item in exposed:
        number, _, proto = str(item).partition("/")
        if (proto or "tcp") == "tcp" and number.isdigit():
            ports.add(int(number))
    for port in _HTTP_PORTS:
        if port in ports:
            return port
    candidates = sorted(ports - _NON_HTTP_PORTS)
    return candidates[0] if candidates else None


def rebase_paths(value: Any, old: str, new: str) -> Any:
    """``value`` with every path under ``old`` moved under ``new`` (for another host)."""
    if isinstance(value, dict):
        return {k: rebase_paths(v, old, new) for k, v in value.items()}
    if isinstance(value, list):
        return [rebase_paths(v, old, new) for v in value]
    if isinstance(value, str) and (value == old or value.startswith(old.rstrip("/") + "/")):
        return new + value[len(old.rstrip("/")) :]
    return value


def image_compose(image: str, env: dict[str, str]) -> dict[str, Any]:
    """The compose document for a single published image."""
    return {"services": {"app": {"image": image, "environment": dict(env)}}}


# -- docker ------------------------------------------------------------------------


def _watched(
    argv: list[str],
    timeout: int,
    env: dict[str, str],
    log: Path | None,
    cancel: threading.Event,
) -> tuple[int, str]:
    """Run a command, ending it if ``cancel`` is set before it finishes."""
    handle = log.open("ab") if log is not None else None
    try:
        if handle is not None:
            handle.write(f"\n$ {' '.join(argv[:6])} ...\n".encode())
            handle.flush()
        try:
            proc = subprocess.Popen(  # noqa: S603 - fixed binary, no shell
                argv,
                stdout=handle or subprocess.PIPE,
                stderr=subprocess.STDOUT if handle else subprocess.PIPE,
                env=env,
                text=handle is None,
            )
        except FileNotFoundError:
            return 127, "docker is not installed"
        deadline = time.monotonic() + timeout
        while True:
            try:
                proc.wait(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                pass
            if cancel.is_set():
                _end(proc)
                return 130, "stopped"
            if time.monotonic() > deadline:
                _end(proc)
                return 124, "timed out"
        output = ""
        if handle is None and proc.stdout is not None:
            output = proc.stdout.read() or ""
        return proc.returncode, "" if handle is not None else output
    finally:
        if handle is not None:
            handle.close()


def _end(proc: subprocess.Popen[Any]) -> None:
    """Ask the command to stop, then insist."""
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)


def run_command(
    argv: list[str],
    timeout: int,
    env: dict[str, str] | None = None,
    log: Path | None = None,
    cancel: threading.Event | None = None,
) -> tuple[int, str]:
    """Run docker without a shell; stream output to ``log`` when given.

    With ``cancel`` the command is watched rather than waited on, so a build
    that takes twenty minutes can be ended the moment somebody asks for it to
    stop instead of when it happens to finish.
    """
    base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),  # noqa: S108
    }
    for key in ("DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"):
        if key in os.environ:
            base_env[key] = os.environ[key]
    full_env = {**base_env, **(env or {})}
    if cancel is not None:
        return _watched(argv, timeout, full_env, log, cancel)
    try:
        if log is not None:
            with log.open("ab") as handle:
                handle.write(f"\n$ {' '.join(argv[:6])} ...\n".encode())
                handle.flush()
                proc = subprocess.run(  # noqa: S603 - fixed binary, no shell
                    argv, stdout=handle, stderr=subprocess.STDOUT, env=full_env,
                    timeout=timeout, check=False,
                )  # fmt: skip
            return proc.returncode, ""
        result = subprocess.run(  # noqa: S603 - fixed binary, no shell
            argv, capture_output=True, text=True, env=full_env, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except FileNotFoundError:
        return 127, "docker is not installed"
    # On success only stdout is the answer: compose prints warnings (such as an
    # obsolete ``version:`` key) on stderr, which must not corrupt its JSON.
    if result.returncode == 0:
        return 0, result.stdout or ""
    return result.returncode, (result.stdout or "") + (result.stderr or "")


class Deployer:
    """Deploy, inspect and tear down project versions on the lab network."""

    def __init__(
        self, projects: Projects, runner: Runner | None = None, hosts: LabHosts | None = None
    ) -> None:
        self.projects = projects
        self.run = runner or run_command
        self.hosts = hosts
        # Set by the lab: the address of the out-of-band listener for a
        # project, when the operator asked for the app to resolve through it.
        self.resolver: Callable[[str], str] | None = None
        self.logs_dir = projects.data_dir / ".web" / "lab" / "deploy"
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._busy: set[tuple[str, str]] = set()
        # Set to end a deployment that is still building or coming up.
        self._cancels: dict[tuple[str, str], threading.Event] = {}

    def cancel(self, project_id: str, slot: str) -> bool:
        """End a build or start-up under way. True if there was one."""
        with self._lock:
            event = self._cancels.get((project_id, slot))
        if event is None:
            return False
        event.set()
        return True

    def log_path(self, project_id: str, slot: str) -> Path:
        return self.logs_dir / f"{project_id}-{slot}.log"

    def compose_path(self, project_id: str, slot: str) -> Path:
        return self.logs_dir / f"{project_id}-{slot}.compose.json"

    # -- where commands run -----------------------------------------------------------

    def on(self, host: str | None) -> Runner:
        """A runner for ``host``: this machine, or a lab host over SSH."""
        if not host:
            return self.run
        if self.hosts is None:
            raise LabError("Lab hosts are not available.")
        hosts = self.hosts

        def remote(
            argv: list[str],
            timeout: int,
            env: dict[str, str] | None,
            log: Path | None,
            cancel: threading.Event | None = None,
        ) -> tuple[int, str]:
            del env  # compose files are rendered here; the host gets the finished document
            # Ending the ssh command ends the build on the host with it.
            return self.run(hosts.ssh_argv(host, shlex.join(argv)), timeout, None, log, cancel)

        return remote

    @staticmethod
    def host_of(project: dict[str, Any]) -> str | None:
        return (project.get("deploy") or {}).get("host") or None

    def _deployed_host(self, project_id: str, slot: str) -> str | None:
        project = self.projects.get(project_id) or {}
        return ((project.get("deployments") or {}).get(slot) or {}).get("host") or None

    @staticmethod
    def relay_name(project_id: str, slot: str) -> str:
        return f"strixlab-relay-{project_id}-{slot}"

    @staticmethod
    def port_for(project: dict[str, Any]) -> int:
        """The port the app answers on: the one set, else the image's own, else 80."""
        deploy = project.get("deploy") or {}
        if deploy.get("port"):
            return int(deploy["port"])
        if (
            deploy.get("mode") == "image"
            and deploy.get("detected_for") == deploy.get("image")
            and deploy.get("detected_port")
        ):
            return int(deploy["detected_port"])
        return 80

    def url_for(self, project: dict[str, Any], slot: str) -> str | None:
        deploy = project.get("deploy") or {}
        if deploy.get("mode") == "none":
            return None
        return f"http://{alias_for(project['id'], slot)}:{self.port_for(project)}"

    def image_ports(self, image: str, *, pull: bool, host: str | None = None) -> list[str] | None:
        """The ports ``image`` declares, pulling it first when asked; None if unreadable."""
        run = self.on(host)
        argv = ["docker", "image", "inspect", "--format", "{{json .Config.ExposedPorts}}", image]
        code, output = run(argv, _CMD_TIMEOUT, None, None)
        if code != 0 and pull:
            pulled, _ = run(["docker", "pull", "--quiet", image], _UP_TIMEOUT, None, None)
            if pulled == 0:
                code, output = run(argv, _CMD_TIMEOUT, None, None)
        if code != 0:
            return None
        try:
            data = json.loads(output.strip() or "null")
        except json.JSONDecodeError:
            return None
        return sorted(data) if isinstance(data, dict) else []

    def detect_port(self, project_id: str, *, pull: bool = True) -> int | None:
        """For an image with no port set, read and remember the port it declares."""
        project = self.projects.get(project_id) or {}
        deploy = project.get("deploy") or {}
        image = deploy.get("image")
        if deploy.get("mode") != "image" or not image or deploy.get("port"):
            return None
        if deploy.get("detected_for") == image:
            return deploy.get("detected_port")
        try:
            ports = self.image_ports(str(image), pull=pull, host=self.host_of(project))
        except LabError:
            return None
        if ports is None:
            return None
        port = pick_port(ports)

        def mutate(p: dict[str, Any]) -> None:
            p.setdefault("deploy", {}).update(
                detected_port=port, detected_for=image, exposed_ports=ports
            )

        self.projects.update(project_id, mutate)
        logger.info("lab: %s declares ports %s; using %s", image, ports, port)
        return port

    def probe(
        self,
        project_id: str,
        url: str | None,
        seconds: int | None = None,
        *,
        host: str | None = None,
        cancel: threading.Event | None = None,
    ) -> str | None:
        """Wait for ``url`` to accept connections on the lab network.

        For an app on another host the check runs there first: the local
        relay accepts connections whether or not the app behind it answers.
        Returns None once it answers, else a sentence saying why not.
        """
        parts = urlsplit(url or "")
        address = parts.hostname
        if not address:
            return None
        port = parts.port or 80
        seconds = seconds or ready_timeout()
        for where in [host, None] if host else [None]:
            code, output = self.on(where)(
                ["docker", "run", "--rm", "--network", network_name(project_id, where),
                 "--label", "strix.lab=1", "--label", f"strix.lab.project={project_id}",
                 _PROBE_IMAGE, "sh", "-c", _PROBE_SCRIPT, "probe", address, str(port),
                 str(seconds)],
                seconds + _CMD_TIMEOUT, None, None, cancel,
            )  # fmt: skip
            if cancel is not None and cancel.is_set():
                return "Stopped."
            if code in (1, 124):
                if host and not where:
                    relay = self._relay_problem(project_id, address, host)
                    if relay:
                        return relay
                on_host = f" on {where}" if where else (" through the relay" if host else "")
                return f"Nothing answered at {address}:{port}{on_host} within {seconds}s."
            if code != 0:
                return f"Could not run the readiness check: {output.strip()[-300:]}"
        if host:
            # The relay accepts before it asks the host to connect; did the host agree?
            time.sleep(1)
            return self._relay_problem(project_id, address, host)
        return None

    def _relay_problem(self, project_id: str, alias: str, host: str) -> str | None:
        logs = self._relay_logs(project_id, alias)
        if "Permission denied" in logs:
            return (
                f"{host} refused the relay's key: add the relay line from Lab → Lab hosts "
                '(command="/bin/false",restrict,port-forwarding ...) to the user\'s '
                "authorized_keys."
            )
        if "administratively prohibited" in logs:
            return (
                f"{host} refuses SSH port forwarding: set AllowTcpForwarding to yes (or "
                "local) in the host's sshd_config and restart sshd."
            )
        if "open failed" in logs:
            return f"The relay could not reach the app on {host}: {logs.strip()[-200:]}"
        return None

    def port_hint(self, project: dict[str, Any]) -> str:
        deploy = project.get("deploy") or {}
        if deploy.get("mode") == "image":
            declared = (
                deploy.get("exposed_ports")
                if deploy.get("detected_for") == deploy.get("image")
                else None
            )
            if declared:
                return f"The image declares {', '.join(declared)}; set the app's port in Setup."
            return "Set the port the app listens on in Setup."
        entry = deploy.get("entry_service") or "the entry service"
        return f"Check that {entry} listens on that port (Setup), and read the app logs."

    # -- deployment lifecycle -----------------------------------------------------

    def deploy(
        self,
        project_id: str,
        slot: str,
        sha: str,
        *,
        wait: bool = False,
        cancel: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Bring ``sha`` up in ``slot``. Reuses a deployment of the same commit.

        With ``cancel``, the deployment is the caller's to end: setting it stops
        the build, and a build that has not started by then never starts.
        """
        if not valid_slot(slot):
            raise LabError("Invalid slot.")
        project = self.projects.require(project_id)
        current = (project.get("deployments") or {}).get(slot) or {}
        mode = (project.get("deploy") or {}).get("mode") or "none"
        host = self.host_of(project) if mode != "none" else None
        if host:
            if self.hosts is None:
                raise LabError("Lab hosts are not available.")
            self.hosts.require_trusted(host)
        if (
            current.get("sha") == sha
            and current.get("state") in {"up", "deploying"}
            and (current.get("host") or None) == host
        ):
            if wait:
                self.wait_until_settled(project_id, slot)
            return self._deployment(project_id, slot)
        with self._lock:
            if (project_id, slot) in self._busy:
                raise LabError(f"The {slot} deployment is busy; try again in a moment.")
            self._busy.add((project_id, slot))
        try:
            tree = self.projects.checkout(project_id, slot, sha)
        except LabError:
            with self._lock:
                self._busy.discard((project_id, slot))
            raise
        entry: dict[str, Any] = {
            "slot": slot, "sha": sha, "tree": str(tree), "state": "deploying", "error": None,
            "url": self.url_for(project, slot), "notes": [], "started_at": now_iso(),
            "host": host,
        }  # fmt: skip
        previous_tree = current.get("tree") if current.get("sha") != sha else None
        self._set(project_id, slot, entry)
        log = self.log_path(project_id, slot)
        log.write_text(f"=== {now_iso()} deploying {slot} at {sha[:12]}\n", encoding="utf-8")
        worker = threading.Thread(
            target=self._deploy_worker,
            args=(project_id, slot, sha, tree, previous_tree, current, cancel),
            name=f"lab-deploy-{project_id}-{slot}",
            daemon=True,
        )
        worker.start()
        if wait:
            worker.join()
        return self._deployment(project_id, slot)

    def _deploy_worker(  # noqa: PLR0915
        self,
        project_id: str,
        slot: str,
        sha: str,
        tree: Path,
        previous_tree: str | None,
        previous: dict[str, Any],
        cancel: threading.Event | None = None,
    ) -> None:
        log = self.log_path(project_id, slot)
        logger.info("lab: deploying %s/%s at %s", project_id, slot, sha[:12])
        cancel = cancel or threading.Event()
        with self._lock:
            self._cancels[(project_id, slot)] = cancel
        try:
            if cancel.is_set():
                # Asked to stop before this worker existed, while the version's
                # files were being got ready: nothing is started.
                raise LabError("Stopped before the deployment started.")
            project = self.projects.require(project_id)
            mode = (project.get("deploy") or {}).get("mode") or "none"
            # A different commit in this slot replaces the old deployment.
            self._compose_down(project_id, slot, log, previous)
            if previous_tree:
                self.projects.remove_tree(project_id, Path(previous_tree))
            if mode == "none":
                self._update(project_id, slot, state="up", error=None)
                return
            host = self._deployed_host(project_id, slot)
            self._require_disk(host)
            self.ensure_network(project_id)
            if host:
                self.ensure_network(project_id, host)
            clean, notes = self.render(project, slot, tree, host, sha)
            if blind := _version_blind(project, sha, clean):
                notes = [*notes, blind]
            path = self.compose_path(project_id, slot)
            path.write_text(json.dumps(clean, indent=2), encoding="utf-8")
            self._update(project_id, slot, notes=notes)
            compose_file, project_dir = str(path), str(tree)
            if host:
                compose_file, project_dir = self._send(
                    project_id, slot, sha, host, tree, clean, log
                )
            code, _ = self.on(host)(
                ["docker", "compose", "-p", compose_project(project_id, slot), "-f", compose_file,
                 "--project-directory", project_dir, "up", "-d", "--build", "--remove-orphans"],
                _UP_TIMEOUT, None, log, cancel,
            )  # fmt: skip
            if cancel.is_set():
                raise LabError("Stopped while the app was being built.")
            if code != 0:
                raise LabError(f"docker compose up failed (exit {code}); see the deploy log.")
            # The image is local now, so its declared port is cheap to read.
            self.detect_port(project_id, pull=False)
            project = self.projects.require(project_id)
            url = self.url_for(project, slot)
            self._update(project_id, slot, url=url)
            if host:
                self._start_relay(project_id, slot, host, project)
            seconds = ready_timeout()
            with log.open("a", encoding="utf-8") as handle:
                handle.write(f"\n=== waiting up to {seconds}s for {url} to answer\n")
            problem = self.probe(project_id, url, seconds, host=host, cancel=cancel)
            if cancel.is_set():
                raise LabError("Stopped while waiting for the app to answer.")
            if problem:
                with log.open("a", encoding="utf-8") as handle:
                    handle.write("\n=== app logs\n" + self.app_logs(project_id, slot, 60))
                    if host:
                        handle.write("\n=== relay logs\n" + self._relay_logs(project_id, slot))
                hint = self.port_hint(project) if problem.startswith("Nothing answered") else ""
                raise LabError(f"{problem} {hint}".strip())
            self._update(project_id, slot, state="up", error=None, up_at=now_iso())
        except LabError as exc:
            with log.open("a", encoding="utf-8") as handle:
                handle.write(f"\n!! {exc}\n")
            self._update(project_id, slot, state="failed", error=str(exc))
        except Exception as exc:
            logger.exception("lab deployment %s/%s crashed", project_id, slot)
            self._update(project_id, slot, state="failed", error=f"Unexpected error: {exc}")
        finally:
            with self._lock:
                self._busy.discard((project_id, slot))
                self._cancels.pop((project_id, slot), None)

    def _require_disk(self, host: str | None) -> None:
        if not host or self.hosts is None:
            require_disk(self.projects.data_dir, "build and start the app")
            return
        free = self.hosts.free_bytes(host)
        if free is not None and free < min_free_bytes():
            raise LabError(
                f"{host} has {free / 1e9:.1f} GB free; the lab keeps "
                f"{min_free_bytes() / 1e9:.0f} GB free there. Free some disk on the host."
            )

    def _send(
        self,
        project_id: str,
        slot: str,
        sha: str,
        host: str,
        tree: Path,
        clean: dict[str, Any],
        log: Path,
    ) -> tuple[str, str]:
        """Copy the version and its compose document to ``host``; their paths there."""
        assert self.hosts is not None
        root = self.hosts.remote_root(host)
        remote_tree = f"{root}/trees/{project_id}/{slot}-{sha[:12]}"
        remote_compose = f"{root}/compose/{project_id}-{slot}.json"
        with log.open("a", encoding="utf-8") as handle:
            handle.write(f"\n=== sending {slot} ({sha[:12]}) to {host}:{remote_tree}\n")
        self._update(project_id, slot, remote_tree=remote_tree, remote_compose=remote_compose)
        self.hosts.upload_tree(host, tree, remote_tree)
        document = rebase_paths(clean, str(tree), remote_tree)
        self.hosts.upload_file(host, json.dumps(document, indent=2).encode(), remote_compose)
        return remote_compose, remote_tree

    def _ensure_relay_image(self) -> None:
        code, _ = self.run(["docker", "image", "inspect", _RELAY_IMAGE], _CMD_TIMEOUT, None, None)
        if code == 0:
            return
        context = self.logs_dir.parent / "relay"
        context.mkdir(parents=True, exist_ok=True)
        (context / "Dockerfile").write_text(_RELAY_DOCKERFILE, encoding="utf-8")
        code, output = self.run(
            ["docker", "build", "--quiet", "-t", _RELAY_IMAGE, str(context)],
            _UP_TIMEOUT, None, None,
        )  # fmt: skip
        if code != 0:
            raise LabError(f"Could not build the relay image: {output.strip()[-300:]}")

    def _start_relay(self, project_id: str, slot: str, host: str, project: dict[str, Any]) -> None:
        """Forward the app's port from ``host`` onto the local lab network."""
        assert self.hosts is not None
        deploy = project.get("deploy") or {}
        service = "app" if deploy.get("mode") == "image" else str(deploy.get("entry_service"))
        remote = self.on(host)
        compose = str(self._deployment(project_id, slot).get("remote_compose") or "")
        code, output = remote(
            ["docker", "compose", "-p", compose_project(project_id, slot), "-f", compose,
             "ps", "-q", service],
            _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        container = (output.split() or [""])[0] if code == 0 else ""
        if not container:
            raise LabError(f"The {service} container is not running on {host}.")
        code, output = remote(
            ["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", container],
            _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        try:
            address = json.loads(output)[network_name(project_id, host)]["IPAddress"]
        except (ValueError, KeyError, TypeError):
            address = None
        if code != 0 or not address:
            raise LabError(f"Could not find the {service} container's address on {host}.")
        port = self.port_for(project)
        self._ensure_relay_image()
        self.hosts.relay_public_key()  # made on first use
        name = self.relay_name(project_id, slot)
        self.run(["docker", "rm", "-f", name], _CMD_TIMEOUT, None, None)
        code, output = self.run(
            ["docker", "create", "--name", name, "--network", network_name(project_id),
             "--network-alias", alias_for(project_id, slot), "--label", "strix.lab=1",
             "--label", f"strix.lab.project={project_id}", "--restart", "unless-stopped",
             _RELAY_IMAGE,
             *self.hosts.relay_args(host, [f"0.0.0.0:{port}:{address}:{port}"])],
            _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        if code != 0:
            raise LabError(f"Could not create the relay: {output.strip()[-300:]}")
        for source, target in (
            (self.hosts.relay_key_path, "/lab/key"),
            (self.hosts.known_hosts_path, "/lab/known_hosts"),
        ):
            code, output = self.run(
                ["docker", "cp", str(source), f"{name}:{target}"], _CMD_TIMEOUT, None, None
            )
            if code != 0:
                raise LabError(f"Could not set up the relay: {output.strip()[-300:]}")
        code, output = self.run(["docker", "start", name], _CMD_TIMEOUT, None, None)
        if code != 0:
            raise LabError(f"Could not start the relay: {output.strip()[-300:]}")

    def _relay_logs(self, project_id: str, slot_or_alias: str) -> str:
        slot = slot_or_alias.split(".", 1)[0]
        # ssh reports on stderr, which the runner keeps only through a log file.
        capture = self.logs_dir / f"{project_id}-{slot}.relay.log"
        capture.write_bytes(b"")
        self.run(
            ["docker", "logs", "--tail", "20", self.relay_name(project_id, slot)],
            _CMD_TIMEOUT, None, capture,
        )  # fmt: skip
        try:
            return capture.read_text(encoding="utf-8", errors="replace")
        finally:
            capture.unlink(missing_ok=True)

    def render(
        self,
        project: dict[str, Any],
        slot: str,
        tree: Path,
        host: str | None = None,
        sha: str = "",
    ) -> tuple[dict[str, Any], list[str]]:
        """The project's compose document (or image), rendered and sanitized."""
        deploy = project.get("deploy") or {}
        env = {str(k): str(v) for k, v in (deploy.get("env") or {}).items()}
        product = project.get("kind") == PRODUCT
        if deploy.get("mode") == "image":
            if product and sha and sha in (project.get("dists") or {}):
                # This version is not an image tag. It arrived as a file, whose
                # contents are in the tree, or as a name and instructions, so it
                # runs the way source does -- but only if the mode says so.
                raise LabError(
                    "This version is not an image tag, so there is no image to run. "
                    "In Setup, pick a compose file among its files, or Set up with AI."
                )
            if not deploy.get("image"):
                raise LabError("Set the image to deploy.")
            # A product's slots are different versions of the same image, so
            # the tag comes from the slot, not from the project.
            image = self.projects.product_image(project, sha) if product and sha else (
                str(deploy["image"])
            )
            doc = image_compose(image, env)
            entry: str | None = "app"
        else:
            if deploy.get("mode") == "auto":
                # The setup agent's compose document lives with the lab, not in
                # the repository; relative paths in it mean the version's tree.
                text = str((deploy.get("recipe") or {}).get("compose") or "")
                if not text.strip():
                    raise LabError("There is no generated deployment yet. Generate one in Setup.")
                source = self.logs_dir / f"{project['id']}-{slot}.recipe.yaml"
                source.write_text(text, encoding="utf-8")
                compose_file, project_dir = "the generated compose file", tree
            else:
                compose_file = str(deploy.get("compose_file") or "")
                if not compose_file:
                    raise LabError("Pick the compose file to deploy.")
                source = (tree / compose_file).resolve()
                if tree.resolve() not in source.parents or not source.is_file():
                    raise LabError(f"{compose_file} does not exist in this version.")
                project_dir = source.parent
            # Interpolation sees only the operator's variables, never the
            # server's own environment (API keys, the web password).
            code, output = self.run(
                ["docker", "compose", "-p", compose_project(project["id"], slot), "-f",
                 str(source), "--project-directory", str(project_dir), "config",
                 "--format", "json"],
                _CMD_TIMEOUT, env, None,
            )  # fmt: skip
            if code != 0:
                raise LabError(
                    f"docker compose could not read {compose_file}: {output.strip()[-400:]}"
                )
            try:
                # raw_decode tolerates anything printed after the document.
                doc, _ = json.JSONDecoder().raw_decode(output, output.index("{"))
            except (ValueError, json.JSONDecodeError) as exc:
                raise LabError(
                    f"docker compose config returned unreadable output: {output.strip()[:300]}"
                ) from exc
            entry = str(deploy.get("entry_service") or "") or None
            write_inline_dockerfiles(doc, tree)
        return sanitize_compose(
            doc,
            tree=tree,
            project_id=project["id"],
            slot=slot,
            entry_service=entry,
            network=network_name(project["id"], host),
            dns=self.resolver(project["id"]) if self.resolver and not host else "",
        )

    def ensure_network(self, project_id: str, host: str | None = None) -> None:
        name = network_name(project_id, host)
        run = self.on(host)
        code, _ = run(["docker", "network", "inspect", name], _CMD_TIMEOUT, None, None)
        if code == 0:
            return
        code, output = run(
            ["docker", "network", "create", "--driver", "bridge", "--label", "strix.lab=1",
             "--label", f"strix.lab.project={project_id}", name],
            _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        if code != 0 and "already exists" not in output:
            raise LabError(f"Could not create the lab network: {output.strip()[-300:]}")

    def teardown(self, project_id: str, slot: str, *, keep_tree: bool = False) -> None:
        project = self.projects.require(project_id)
        current = (project.get("deployments") or {}).get(slot)
        if not current:
            raise LabError("Nothing is deployed in that slot.")
        with self._lock:
            if (project_id, slot) in self._busy:
                raise LabError(f"The {slot} deployment is busy; try again in a moment.")
            self._busy.add((project_id, slot))
        self._update(project_id, slot, state="stopping")
        host = current.get("host") or None
        try:
            log = self.log_path(project_id, slot)
            self._compose_down(project_id, slot, log, current)
            if not keep_tree and current.get("tree"):
                self.projects.remove_tree(project_id, Path(current["tree"]))
        finally:
            with self._lock:
                self._busy.discard((project_id, slot))

        def drop(p: dict[str, Any]) -> None:
            (p.get("deployments") or {}).pop(slot, None)

        project = self.projects.update(project_id, drop)
        remaining = (project.get("deployments") or {}).values()
        if not remaining:
            self.run(
                ["docker", "network", "rm", network_name(project_id)], _CMD_TIMEOUT, None, None
            )
        if host and not any((d.get("host") or None) == host for d in remaining):
            with contextlib.suppress(LabError):
                self.on(host)(
                    ["docker", "network", "rm", network_name(project_id, host)],
                    _CMD_TIMEOUT,
                    None,
                    None,
                )

    def _compose_down(
        self, project_id: str, slot: str, log: Path, deployment: dict[str, Any]
    ) -> None:
        """Stop what ``deployment`` (the slot's record) brought up, wherever it runs."""
        path = self.compose_path(project_id, slot)
        host = deployment.get("host") or None
        down = ["down", "--volumes", "--rmi", "local", "--remove-orphans", "--timeout", "20"]
        if not host:
            if path.is_file():
                self.run(
                    ["docker", "compose", "-p", compose_project(project_id, slot), "-f",
                     str(path), *down],
                    _UP_TIMEOUT, None, log,
                )  # fmt: skip
        else:
            self.run(["docker", "rm", "-f", self.relay_name(project_id, slot)],
                     _CMD_TIMEOUT, None, None)  # fmt: skip
            try:
                remote = self.on(host)
                compose = deployment.get("remote_compose")
                if compose:
                    remote(
                        ["docker", "compose", "-p", compose_project(project_id, slot), "-f",
                         compose, *down],
                        _UP_TIMEOUT, None, log,
                    )  # fmt: skip
                tree = deployment.get("remote_tree")
                leftovers = [p for p in (compose, tree) if p]
                if leftovers:
                    remote(["rm", "-rf", "--", *leftovers], _CMD_TIMEOUT, None, log)
                if tree:  # the project's folder, once its last version is gone
                    remote(["find", str(tree).rsplit("/", 1)[0], "-maxdepth", "0", "-type", "d",
                            "-empty", "-delete"], _CMD_TIMEOUT, None, log)  # fmt: skip
            except LabError as exc:
                with log.open("a", encoding="utf-8") as handle:
                    handle.write(f"\n!! could not clean up on {host}: {exc}\n")
        with contextlib.suppress(FileNotFoundError):
            path.unlink()

    # -- inspection ----------------------------------------------------------------

    def status(self, project_id: str, slot: str) -> list[dict[str, Any]]:
        """Containers of a deployment as ``docker compose ps`` reports them."""
        try:
            run = self.on(self._deployed_host(project_id, slot))
        except LabError:
            return []
        code, output = run(
            ["docker", "compose", "-p", compose_project(project_id, slot), "ps", "--all",
             "--format", "json"],
            _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        if code != 0:
            return []
        rows: list[dict[str, Any]] = []
        text = output.strip()
        try:
            parsed = json.loads(text) if text.startswith("[") else None
        except json.JSONDecodeError:
            parsed = None
        items = parsed if isinstance(parsed, list) else []
        if parsed is None:
            for line in text.splitlines():
                with contextlib.suppress(json.JSONDecodeError):
                    items.append(json.loads(line))
        for item in items:
            if isinstance(item, dict):
                rows.append(
                    {
                        "service": item.get("Service"),
                        "state": item.get("State"),
                        "health": item.get("Health") or None,
                        "status": item.get("Status"),
                        "exit_code": item.get("ExitCode"),
                        "publishers": item.get("Publishers") or [],
                    }
                )
        return rows

    def is_up(self, project_id: str, slot: str) -> bool:
        project = self.projects.get(project_id) or {}
        deployment = (project.get("deployments") or {}).get(slot) or {}
        if deployment.get("state") != "up":
            return False
        if (project.get("deploy") or {}).get("mode") == "none":
            return True
        return any(row.get("state") == "running" for row in self.status(project_id, slot))

    def read_log(self, project_id: str, slot: str) -> str:
        path = self.log_path(project_id, slot)
        try:
            size = path.stat().st_size
            with path.open("rb") as handle:
                if size > _LOG_TAIL:
                    handle.seek(size - _LOG_TAIL)
                data = handle.read()
        except OSError:
            return ""
        return re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", data.decode("utf-8", errors="replace"))

    def app_logs(self, project_id: str, slot: str, tail: int = 200) -> str:
        path = self.compose_path(project_id, slot)
        if not path.is_file():
            return ""
        deployment = self._deployment(project_id, slot) if self.projects.get(project_id) else {}
        host = deployment.get("host") or None
        compose = str(deployment.get("remote_compose") or "") if host else str(path)
        try:
            run = self.on(host)
        except LabError as exc:
            return str(exc)
        _, output = run(
            ["docker", "compose", "-p", compose_project(project_id, slot), "-f", compose,
             "logs", "--no-color", "--tail", str(max(1, min(tail, 2000)))],
            _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        return output[-_LOG_TAIL:]

    def wait_until_settled(self, project_id: str, slot: str, timeout: float = _UP_TIMEOUT) -> str:
        """Block until a deployment is no longer 'deploying'; returns its state."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            project = self.projects.get(project_id) or {}
            state = ((project.get("deployments") or {}).get(slot) or {}).get("state")
            if state != "deploying":
                return str(state)
            time.sleep(2)
        return "deploying"

    # -- bookkeeping ---------------------------------------------------------------

    def _deployment(self, project_id: str, slot: str) -> dict[str, Any]:
        project = self.projects.require(project_id)
        return dict((project.get("deployments") or {}).get(slot) or {})

    def _set(self, project_id: str, slot: str, entry: dict[str, Any]) -> None:
        self.projects.update(
            project_id, lambda p: p.setdefault("deployments", {}).update({slot: entry})
        )

    def touch(self, project_id: str, slot: str) -> None:
        """Mark a deployment as wanted just now, so it is not swept yet."""
        self._update(project_id, slot, used_at=now_iso())

    def pin(self, project_id: str, slot: str, *, keep: bool) -> None:
        """Hold a deployment up, or let it be swept again.

        The only way to tell the lab "I am in the middle of looking at this".
        """
        self._update(project_id, slot, keep=bool(keep))

    def _update(self, project_id: str, slot: str, **changes: Any) -> None:
        def mutate(p: dict[str, Any]) -> None:
            deployment = p.setdefault("deployments", {}).get(slot)
            if deployment is not None:
                deployment.update(changes)

        self.projects.update(project_id, mutate)


__all__ = [
    "SLOTS",
    "DeployRefusedError",
    "Deployer",
    "alias_for",
    "compose_project",
    "image_compose",
    "network_name",
    "pick_port",
    "ready_timeout",
    "rebase_paths",
    "sanitize_compose",
]
