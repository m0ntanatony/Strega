"""Files and a shell inside the running scan's own sandbox.

Both tabs are deliberately scoped to **one run**: the workspace you see and the
shell you type into belong to the scan that is open, and when that scan's
container is gone they are gone with it. There is no browsing of the host, and
no way to reach another run's container from this one.

Every scan the web UI starts is labelled ``strix-run-id=<run>`` (see
``jobs._spawn``), which is the only way a container is ever located here -- the
run name comes from the URL, is checked against the runs on disk by the caller,
and is passed to Docker as a label filter, never as shell text.

Paths are confined to ``/workspace``. Commands are always argv lists, never a
shell string, so a filename can never become a command.
"""

from __future__ import annotations

import contextlib
import fcntl
import logging
import os
import posixpath
import re
import shutil
import struct
import subprocess
import termios
import threading
import time
from typing import TYPE_CHECKING, Any

from strix.runtime import workspace_volume


if TYPE_CHECKING:
    from collections.abc import Iterator


logger = logging.getLogger(__name__)

WORKSPACE = "/workspace"
# The sandbox image ships bash; overridable for an image that does not.
SHELL_BIN = os.environ.get("STRIX_SANDBOX_SHELL", "/bin/bash")
LABEL = "strix-run-id"

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_ENTRIES = 4_000
MAX_DEPTH = 12
_TIMEOUT = 20.0

# One shell's scrollback. Enough to read a long `ls -la` back, small enough
# that a runaway `yes` cannot eat the server.
SCROLLBACK_BYTES = 256 * 1024
#: What a shell believes its window is until the browser says otherwise.
DEFAULT_ROWS, DEFAULT_COLS = 24, 80
#: A window bigger than this is a bad number, not a big screen.
MAX_ROWS, MAX_COLS = 300, 500
MAX_SHELLS = 4
_IDLE_SECONDS = 60 * 60

_RUN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class SandboxUnavailableError(RuntimeError):
    """The run has no container right now: finished, not started, or torn down."""


def docker_available() -> bool:
    return shutil.which("docker") is not None


def _run(argv: list[str], *, timeout: float = _TIMEOUT, stdin: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(  # noqa: S603 - fixed argv, never a shell
            argv, capture_output=True, timeout=timeout, input=stdin, check=False
        )
    except FileNotFoundError as exc:
        raise SandboxUnavailableError("docker is not installed on the server") from exc
    except subprocess.TimeoutExpired as exc:
        msg = f"docker did not answer within {int(timeout)}s"
        raise SandboxUnavailableError(msg) from exc
    except OSError as exc:
        raise SandboxUnavailableError(f"could not run docker: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()[:300]
        raise SandboxUnavailableError(detail or "that command failed in the sandbox")
    return result.stdout


def container_for(run: str) -> str:
    """The sandbox container of one run. Raises when there is not exactly one."""
    if not _RUN_NAME.match(run):
        msg = "unknown run"
        raise SandboxUnavailableError(msg)
    if not docker_available():
        msg = "Docker is not available to this server."
        raise SandboxUnavailableError(msg)
    out = _run(
        [
            "docker",
            "ps",
            "--filter",
            f"label={LABEL}={run}",
            "--filter",
            "status=running",
            "--format",
            "{{.ID}}",
        ]
    )
    ids = [line for line in out.decode().split() if line]
    if not ids:
        msg = "This scan has no sandbox running. It has either finished or not started yet."
        raise SandboxUnavailableError(msg)
    return ids[0]


def remove_workspace(run: str) -> bool:
    """Delete the volume a run's ``/workspace`` was kept in; True when one went.

    Best-effort: no Docker, no such volume, or a container still holding it
    all leave it be (the reason goes to the log).
    """
    if not _RUN_NAME.match(run) or not docker_available():
        return False
    try:
        _run(["docker", "volume", "rm", workspace_volume.volume_name(run)])
    except SandboxUnavailableError as exc:
        if "no such volume" not in str(exc).lower():
            logger.warning("could not remove the workspace volume of %s: %s", run, exc)
        return False
    return True


# -- paths ---------------------------------------------------------------------------


def safe_path(raw: Any) -> str:
    """Resolve a requested path and refuse anything outside the workspace."""
    text = str(raw or "").strip() or WORKSPACE
    if not text.startswith("/"):
        text = posixpath.join(WORKSPACE, text)
    resolved = posixpath.normpath(text)
    if resolved != WORKSPACE and not resolved.startswith(WORKSPACE + "/"):
        msg = "That path is outside the workspace."
        raise ValueError(msg)
    return resolved


# -- files ---------------------------------------------------------------------------

# `find -printf` is GNU-only, but `stat -c` is understood by both GNU coreutils
# and busybox, so this reads the same on any image the sandbox might be built
# from. The name comes last and the separator is a pipe, so a filename
# containing one still parses -- the field is split off from the left.
_STAT_FORMAT = "%F|%s|%Y|%n"


def list_files(run: str, path: str = WORKSPACE) -> dict[str, Any]:
    """One directory's entries. Not recursive: the UI walks as you open folders."""
    target = safe_path(path)
    container = container_for(run)
    argv = ["docker", "exec", container, "find", target]
    argv += ["-maxdepth", "1", "-mindepth", "1", "-exec", "stat", "-c", _STAT_FORMAT, "{}", "+"]
    out = _run(argv)
    entries = []
    for line in out.decode("utf-8", "replace").splitlines()[:MAX_ENTRIES]:
        parts = line.split("|", 3)
        if len(parts) != 4:
            continue
        kind, size, mtime, full = parts
        entries.append(
            {
                "name": posixpath.basename(full),
                "path": full,
                "dir": kind == "directory",
                "size": int(size) if size.isdigit() else 0,
                "mtime": float(mtime) if _is_number(mtime) else 0.0,
            }
        )
    entries.sort(key=lambda e: (not e["dir"], str(e["name"]).lower()))
    return {"path": target, "parent": _parent(target), "entries": entries}


def _parent(path: str) -> str | None:
    if path == WORKSPACE:
        return None
    return posixpath.dirname(path)


def _is_number(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return True


def read_file(run: str, path: str) -> dict[str, Any]:
    """A file's text, capped. Binary is reported rather than dumped."""
    target = safe_path(path)
    container = container_for(run)
    raw = _run(["docker", "exec", container, "head", "-c", str(MAX_FILE_BYTES + 1), target])
    truncated = len(raw) > MAX_FILE_BYTES
    raw = raw[:MAX_FILE_BYTES]
    if _is_binary(raw, truncated=truncated):
        return {"path": target, "binary": True, "text": "", "truncated": False}
    return {
        "path": target,
        "binary": False,
        "text": raw.decode("utf-8", "replace"),
        "truncated": truncated,
    }


def _is_binary(raw: bytes, *, truncated: bool) -> bool:
    """Decide before showing it, because mojibake is worse than saying no.

    A NUL settles it. Otherwise strict UTF-8 is the test: arbitrary bytes
    almost never form valid UTF-8, while any text file this tool produces
    does. A truncated read can split a multi-byte character at the very end,
    so the last few bytes are not held against it.
    """
    if b"\x00" in raw:
        return True
    candidate = raw[:-4] if truncated else raw
    try:
        candidate.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def archive(run: str) -> Iterator[bytes]:
    """The whole workspace as a gzipped tar, streamed rather than buffered."""
    container = container_for(run)
    argv = ["docker", "exec", container, "tar", "-czf", "-", "-C", WORKSPACE, "."]
    try:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, never a shell
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise SandboxUnavailableError(f"could not run docker: {exc}") from exc
    stream = proc.stdout
    try:
        while stream is not None and (chunk := stream.read(64 * 1024)):
            yield chunk
    finally:
        if stream is not None:
            stream.close()
        proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)


# -- the shell -----------------------------------------------------------------------


def _own_the_terminal() -> None:
    """Put the client in its own session and give it the pty for real.

    ``setsid`` alone keeps Ctrl-C inside the shell, but it leaves the process
    with no controlling terminal -- and a process with no controlling terminal
    is never sent ``SIGWINCH``. The docker client watches for that signal to
    learn the window has changed and to pass the new size to the container, so
    without ``TIOCSCTTY`` every resize stops here and the shell inside spends
    its life believing it is 80x24.
    """
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


class Shell:
    """One `docker exec` with a pty, its output kept in a ring buffer.

    The browser cannot hold a socket open to this server, so the transport is
    polling: everything the shell has written is kept with a byte offset, and
    the client asks for whatever arrived after the offset it last saw. What
    travels is raw pty bytes, escape sequences and all, so a real terminal
    emulator at the other end renders ``top`` and ``vim`` as the shell meant
    them -- the polling only decides when the bytes arrive, not what they are.
    """

    def __init__(self, container: str, shell_id: str) -> None:
        self.id = shell_id
        self.container = container
        self.buffer = bytearray()
        # Bytes dropped off the front of the buffer, so offsets keep rising
        # even once the scrollback has wrapped.
        self.dropped = 0
        self.touched = time.monotonic()
        self._lock = threading.Lock()
        self._master, slave = os.openpty()
        # The size is set before the client starts, so it reads the right one
        # at startup rather than beginning at 80x24 and being corrected.
        self.resize(DEFAULT_ROWS, DEFAULT_COLS)
        argv = ["docker", "exec", "-i", "-t", "-e", "TERM=xterm-256color"]
        argv += ["-w", WORKSPACE, container, SHELL_BIN, "-l"]
        try:
            self.proc = subprocess.Popen(  # noqa: S603 - fixed argv, never a shell
                argv,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                preexec_fn=_own_the_terminal,  # noqa: PLW1509 - see the helper
            )
        except OSError as exc:
            os.close(self._master)
            raise SandboxUnavailableError(f"could not run docker: {exc}") from exc
        finally:
            os.close(slave)
        self._reader = threading.Thread(target=self._pump, name=f"shell-{shell_id}", daemon=True)
        self._reader.start()

    def _pump(self) -> None:
        while True:
            try:
                data = os.read(self._master, 8192)
            except OSError:
                break
            if not data:
                break
            with self._lock:
                self.buffer.extend(data)
                if len(self.buffer) > SCROLLBACK_BYTES:
                    cut = len(self.buffer) - SCROLLBACK_BYTES
                    del self.buffer[:cut]
                    self.dropped += cut

    def write(self, text: str) -> None:
        self.touched = time.monotonic()
        os.write(self._master, text.encode("utf-8"))

    def resize(self, rows: int, cols: int) -> None:
        """Tell the pty how big its window is.

        Without this every shell believes it is 80x24, and anything that draws
        itself -- a pager, an editor, a progress bar, even `ls` in columns --
        wraps at the wrong place. The browser knows the real size, so it says.
        """
        self.touched = time.monotonic()
        rows = max(1, min(rows, MAX_ROWS))
        cols = max(1, min(cols, MAX_COLS))
        with contextlib.suppress(OSError):
            fcntl.ioctl(self._master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def read(self, since: int) -> dict[str, Any]:
        self.touched = time.monotonic()
        with self._lock:
            start = max(0, since - self.dropped)
            chunk = bytes(self.buffer[start:])
            offset = self.dropped + len(self.buffer)
        return {
            "id": self.id,
            "data": chunk.decode("utf-8", "replace"),
            "offset": offset,
            "alive": self.alive(),
        }

    def alive(self) -> bool:
        return self.proc.poll() is None

    def close(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            self.proc.terminate()
        with contextlib.suppress(OSError):
            os.close(self._master)


class Shells:
    """Every open shell, keyed by run. Shells never outlive their container."""

    def __init__(self) -> None:
        self._shells: dict[str, dict[str, Shell]] = {}
        self._lock = threading.Lock()
        self._seq = 0

    def open(self, run: str) -> dict[str, Any]:
        container = container_for(run)
        with self._lock:
            existing = self._shells.setdefault(run, {})
            self._reap(existing)
            if len(existing) >= MAX_SHELLS:
                msg = f"That scan already has {MAX_SHELLS} shells open."
                raise SandboxUnavailableError(msg)
            self._seq += 1
            shell_id = f"s{self._seq}"
            existing[shell_id] = Shell(container, shell_id)
        return {"id": shell_id}

    def get(self, run: str, shell_id: str) -> Shell:
        with self._lock:
            shell = (self._shells.get(run) or {}).get(shell_id)
        if shell is None:
            msg = "That shell is no longer open."
            raise SandboxUnavailableError(msg)
        return shell

    def listing(self, run: str) -> list[dict[str, Any]]:
        with self._lock:
            shells = self._shells.get(run) or {}
            self._reap(shells)
            return [{"id": s.id, "alive": s.alive()} for s in shells.values()]

    def close(self, run: str, shell_id: str) -> None:
        with self._lock:
            shell = (self._shells.get(run) or {}).pop(shell_id, None)
        if shell is not None:
            shell.close()

    def close_run(self, run: str) -> None:
        """Called when a scan is deleted: its shells go with it."""
        with self._lock:
            shells = self._shells.pop(run, {})
        for shell in shells.values():
            shell.close()

    def stop(self) -> None:
        with self._lock:
            runs = list(self._shells.values())
            self._shells.clear()
        for shells in runs:
            for shell in shells.values():
                shell.close()

    @staticmethod
    def _reap(shells: dict[str, Shell]) -> None:
        """Drop shells whose process has gone, and ones nobody has looked at."""
        now = time.monotonic()
        for shell_id, shell in list(shells.items()):
            if not shell.alive() or now - shell.touched > _IDLE_SECONDS:
                shell.close()
                del shells[shell_id]
