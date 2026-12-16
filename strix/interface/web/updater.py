"""Update this strix web deployment from the UI.

Run from a git checkout (no container): fast-forward the checkout, sync the
dependencies if they changed, and restart the server process in place.

In docker: the server runs as a docker compose service built from a git checkout on the
host. Updating it means: fast-forward that checkout to the newest commit of the
strix web repository, then ``docker compose up -d --build`` the service. The
server cannot do that to itself (the rebuild replaces its container), so it
starts a one-shot helper container from its own image, with the docker socket
and the checkout mounted, that runs ``update_helper`` and then exits.

The old container keeps serving while the new image builds. If anything fails
(local changes in the checkout, a merge that is not a fast-forward, a failed
build), the running version stays as it is. The helper writes its progress to
``<data>/.web/update/last.json`` and its output to ``last.log``; the new server
shows both after it starts.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from strix.interface.web.update_helper import Helper, StepError
from strix.interface.web.versions import build_info, checkout_root
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.interface.web.jobs import JobManager
    from strix.interface.web.versions import VersionService


logger = logging.getLogger(__name__)

_CONTAINER_ID = re.compile(r"/containers/([0-9a-f]{64})/(?:hostname|hosts|resolv\.conf)$")
# Docker bind-mounts these three files into every container, from its own
# directory. Other lines (another container's shm, seen from a host install)
# must not be mistaken for this process's container.
_OWN_MOUNTS = {"/etc/hostname", "/etc/hosts", "/etc/resolv.conf"}
_LOCK_STALE_SECONDS = 2 * 3600
# Install-when-idle runs only in this local-time window.
_AUTO_HOURS = range(3, 6)
_AUTO_RETRY_SECONDS = 24 * 3600


class UpdateError(Exception):
    pass


class ScansActive(UpdateError):  # noqa: N818 - reported to the user as is
    def __init__(self, names: list[str]) -> None:
        super().__init__(
            f"{len(names)} scan(s) running: stop them first, or choose to stop them and update."
        )
        self.names = names


@dataclass
class Deployment:
    container: str
    image: str
    project: str
    service: str
    working_dir: str
    config_files: list[str]
    checkout: str
    socket: str
    data_dir: str


@dataclass
class CheckoutInstall:
    """The server runs from this git checkout directly (no container)."""

    checkout: str


def own_container_id() -> str | None:
    """This process's container: named by the setting, or found in its own mounts."""
    configured = os.environ.get("STRIX_WEB_CONTAINER", "").strip()
    if configured:
        return configured
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    return container_id_from_mountinfo(lines)


def container_id_from_mountinfo(lines: list[str]) -> str | None:
    for line in lines:
        fields = line.split()
        # id parent major:minor root mount-point ...
        if len(fields) > 4 and fields[4] in _OWN_MOUNTS:
            match = _CONTAINER_ID.search(fields[3])
            if match:
                return match.group(1)
    return None


def _docker(*args: str, timeout: float = 30) -> str:
    try:
        out = subprocess.run(  # noqa: S603
            ["docker", *args],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateError(f"docker is unavailable: {exc}") from exc
    if out.returncode != 0:
        lines = (out.stderr or out.stdout).strip().splitlines()
        raise UpdateError(lines[-1][:300] if lines else "docker failed")
    return out.stdout


def _checkout_root(working_dir: str) -> str:
    """The git checkout holding the compose project (deploy/web inside it, normally)."""
    path = PurePosixPath(working_dir)
    if path.parts[-2:] == ("deploy", "web"):
        return str(path.parents[1])
    return str(path)


class Updater:
    def __init__(self, data_dir: Path, jobs: JobManager, versions: VersionService) -> None:
        self.data_dir = data_dir
        self.dir = data_dir / ".web" / "update"
        self.jobs = jobs
        self.versions = versions
        self._lock = threading.Lock()
        # Set by `strix web`: stop serving and re-exec the process (checkout installs).
        self.restart: Callable[[], None] | None = None

    # -- where we run ----------------------------------------------------------

    def locate(self) -> Deployment | CheckoutInstall:
        if own_container_id() is None and (checkout_root() / ".git").exists():
            if self.restart is None:
                raise UpdateError("This server cannot restart itself.")
            return CheckoutInstall(checkout=str(checkout_root()))
        return self._compose_deployment()

    def _compose_deployment(self) -> Deployment:
        if shutil.which("docker") is None:
            raise UpdateError("Not running in the strix web container (no docker CLI).")
        container = own_container_id()
        if container is None:
            raise UpdateError("Cannot tell which container this server runs in.")
        try:
            data = json.loads(_docker("inspect", container))[0]
        except (json.JSONDecodeError, IndexError, KeyError) as exc:
            raise UpdateError("docker inspect gave no answer for this container.") from exc
        labels = (data.get("Config") or {}).get("Labels") or {}
        project = labels.get("com.docker.compose.project")
        working_dir = labels.get("com.docker.compose.project.working_dir")
        config_files = [
            f for f in (labels.get("com.docker.compose.project.config_files") or "").split(",") if f
        ]
        service = labels.get("com.docker.compose.service")
        if not (project and working_dir and config_files and service):
            raise UpdateError("This server was not started with docker compose.")
        checkout = _checkout_root(working_dir)
        outside = [f for f in config_files if not f.startswith(checkout + "/")]
        if outside:
            raise UpdateError(f"Compose file outside the checkout: {outside[0]}")
        mounts = data.get("Mounts") or []
        socket = next(
            (m.get("Source") for m in mounts if m.get("Destination") == "/var/run/docker.sock"),
            None,
        )
        if not socket:
            raise UpdateError("The docker socket is not mounted into this container.")
        data_dir = str(self.data_dir.resolve())
        if not any(
            m.get("Destination") == data_dir and m.get("Source") == data_dir for m in mounts
        ):
            raise UpdateError("The data directory is not mounted at the same path as on the host.")
        return Deployment(
            container=str(data.get("Id") or container),
            image=str(data.get("Image") or ""),
            project=project,
            service=service,
            working_dir=working_dir,
            config_files=config_files,
            checkout=checkout,
            socket=socket,
            data_dir=data_dir,
        )

    # -- state -----------------------------------------------------------------

    def last(self) -> dict[str, Any] | None:
        try:
            data = json.loads((self.dir / "last.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        if data.get("state") == "running" and not self._lock_held():
            # The helper is gone without a verdict (host restart, killed).
            data = {**data, "state": "lost"}
        return data

    def log(self, limit: int = 64 * 1024) -> str:
        try:
            with (self.dir / "last.log").open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - limit))
                return handle.read().decode("utf-8", errors="replace")
        except OSError:
            return ""

    def _lock_path(self) -> Path:
        return self.dir / "lock"

    def _lock_held(self) -> bool:
        try:
            age = time.time() - self._lock_path().stat().st_mtime
        except OSError:
            return False
        if age < _LOCK_STALE_SECONDS:
            return True
        with contextlib.suppress(OSError):
            self._lock_path().unlink()
        return False

    def busy(self) -> bool:
        return self._lock_held()

    def availability(self) -> dict[str, Any]:
        try:
            deployment = self.locate()
        except UpdateError as exc:
            return {"available": False, "reason": str(exc)}
        if isinstance(deployment, CheckoutInstall):
            return {"available": True, "mode": "checkout", "checkout": deployment.checkout}
        return {
            "available": True,
            "mode": "compose",
            "checkout": deployment.checkout,
            "project": deployment.project,
        }

    def status(self) -> dict[str, Any]:
        return {**self.availability(), "busy": self.busy(), "last": self.last()}

    # -- run -------------------------------------------------------------------

    def start(self, *, stop_scans: bool = False, reason: str = "manual") -> dict[str, Any]:
        with self._lock:
            deployment = self.locate()
            config = self.versions.config()
            repo = self.versions.repo()
            if not repo:
                raise UpdateError("Set the repository to update from first.")
            active = self.jobs.active_jobs()
            if active and not stop_scans:
                raise ScansActive(active)
            self.dir.mkdir(parents=True, exist_ok=True)
            try:
                fd = os.open(self._lock_path(), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                if self._lock_held():
                    raise UpdateError("An update is already running.") from None
                fd = os.open(self._lock_path(), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            try:
                for name in active:
                    self.jobs.stop(name)
                if isinstance(deployment, CheckoutInstall):
                    return self._update_in_place(
                        deployment, repo, config.branch, config.token, reason, active
                    )
                return self._launch(deployment, repo, config.branch, config.token, reason, active)
            except Exception:
                with contextlib.suppress(OSError):
                    self._lock_path().unlink()
                raise

    def _begin(self, repo: str, branch: str, reason: str, stopped: list[str]) -> dict[str, Any]:
        record = {
            "state": "running",
            "step": "starting",
            "reason": reason,
            "from": build_info().get("commit"),
            "repo": repo,
            "branch": branch,
            "started_at": _now(),
            "stopped_scans": stopped,
        }
        (self.dir / "last.log").write_text("", encoding="utf-8")
        (self.dir / "last.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
        return record

    def _update_in_place(
        self,
        install: CheckoutInstall,
        repo: str,
        branch: str,
        token: str | None,
        reason: str,
        stopped: list[str],
    ) -> dict[str, Any]:
        record = self._begin(repo, branch, reason, stopped)
        spec = {
            "repo": repo,
            "branch": branch,
            "token": token,
            "checkout": install.checkout,
            "update_dir": str(self.dir.resolve()),
        }
        threading.Thread(
            target=self._run_in_place, args=(spec,), name="strix-web-update", daemon=True
        ).start()
        return record

    def _run_in_place(self, spec: dict[str, Any]) -> None:
        restart = False
        try:
            with (self.dir / "last.log").open("a", encoding="utf-8") as log:
                helper = Helper(spec, log)
                try:
                    restart = helper.update_checkout(Path(sys.prefix))
                except (StepError, OSError, subprocess.SubprocessError) as exc:
                    helper.say(f"FAILED: {exc}")
                    helper.save(state="failed", error=str(exc), finished_at=_now())
                except Exception as exc:
                    logger.exception("update failed")
                    helper.say(f"FAILED: {exc!r}")
                    helper.save(state="failed", error=repr(exc)[:300], finished_at=_now())
        except OSError:
            logger.exception("update failed")
        finally:
            with contextlib.suppress(OSError):
                self._lock_path().unlink()
        if restart and self.restart is not None:
            self.restart()

    def _launch(
        self,
        deployment: Deployment,
        repo: str,
        branch: str,
        token: str | None,
        reason: str,
        stopped: list[str],
    ) -> dict[str, Any]:
        now = datetime.now(UTC)
        record = self._begin(repo, branch, reason, stopped)
        # Everything the helper needs, the token included, in a private file it
        # deletes on start: never in the helper's command line or environment.
        spec = {
            "repo": repo,
            "branch": branch,
            "token": token,
            "checkout": deployment.checkout,
            "project": deployment.project,
            "service": deployment.service,
            "working_dir": deployment.working_dir,
            "config_files": deployment.config_files,
            "update_dir": str(self.dir.resolve()),
        }
        spec_path = self.dir / "spec.json"
        write_secret_text(spec_path, json.dumps(spec))
        name = f"{deployment.project}-updater-{int(now.timestamp())}"
        try:
            helper = _docker(
                "run", "-d", "--rm",
                "--name", name,
                "--label", "strix-web.updater=1",
                "--network", "host",
                "-v", f"{deployment.socket}:/var/run/docker.sock",
                "-v", f"{deployment.checkout}:{deployment.checkout}",
                "-v", f"{deployment.data_dir}:{deployment.data_dir}",
                "--entrypoint", "/app/.venv/bin/python",
                deployment.image,
                "-m", "strix.interface.web.update_helper", str(spec_path.resolve()),
                timeout=60,
            ).strip()  # fmt: skip
        except UpdateError:
            with contextlib.suppress(OSError):
                spec_path.unlink()
            record.update(
                state="failed",
                step="starting",
                finished_at=_now(),
                error="Could not start the update helper.",
            )
            (self.dir / "last.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
            raise
        record["helper"] = helper[:12]
        return record

    # -- automatic -------------------------------------------------------------

    def maybe_auto(self, status: dict[str, Any]) -> None:
        """After a check: install an available update when idle at night, if enabled."""
        if status["config"].get("mode") != "auto" or not status["web"].get("update_available"):
            return
        if _local_hour() not in _AUTO_HOURS:
            return
        if self.jobs.active_jobs():
            return
        last = self.last() or {}
        head = status["web"].get("head")
        if last.get("target") == head and last.get("state") in {"failed", "lost"}:
            started = last.get("started_at") or ""
            with contextlib.suppress(ValueError):
                if time.time() - datetime.fromisoformat(started).timestamp() < _AUTO_RETRY_SECONDS:
                    return
        try:
            self.start(reason="automatic")
        except UpdateError as exc:
            logger.info("automatic update not started: %s", exc)


def _local_hour() -> int:
    return datetime.now().astimezone().hour


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
