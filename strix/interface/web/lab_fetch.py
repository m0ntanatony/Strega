"""Fetching what a vendor's installer fetches, and nothing else.

Some vendors ship neither an image nor an archive: one installer script, and a
key for their repository. The installer is written for a host -- it checks for
Docker, asks for the key, downloads the product and starts it -- so there is
nothing in it the lab can deploy as it is, and the setup agent, which only
reads files, cannot get hold of what it downloads.

So the lab runs the installer for the agent, inside a throwaway container:

- Its working folder is the version's own folder, mounted so that whatever it
  downloads lands there.
- The project's key material is mounted read-only at ``/keys``. The agent
  names which key is fed to the installer on its input, which environment
  variables are taken from which keys, and which keys are copied into which
  folder of the version. It is never shown what any of them holds.
- There is no Docker to reach. A stand-in ``docker`` answers the installer's
  checks so it gets as far as downloading, writes down every call it was
  asked to make, and starts nothing: starting the product is the lab's to do,
  the lab's way.
- No shell touches anything the agent named. The lab builds the command
  itself, with the arguments as they are.
- Nothing the installer printed is handed on, or left on disk, before the
  keys' contents have been cut out of it.

The agent's request is input like any other: everything it names is checked
here, and refused if it would reach past the container.
"""

from __future__ import annotations

import contextlib
import re
import shutil
import threading
import time
from dataclasses import dataclass
from secrets import token_hex
from typing import TYPE_CHECKING, Any

from strix.interface.web.lab_projects import LabError


if TYPE_CHECKING:
    from pathlib import Path

    from strix.interface.web.lab_deploy import Runner


#: The image installers run in: a plain Debian with what they assume is there.
FETCH_IMAGE = "strix-lab-fetch:1"
#: Pinned by digest, so that what runs a vendor's installer does not change under it.
FETCH_BASE = (
    "debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"
)

#: A stand-in for Docker, first in the image's path.
STANDIN_DOCKER = """#!/bin/sh
# A stand-in for Docker inside the lab's fetch container.
#
# A vendor's installer checks for Docker and then starts the product with it.
# In here there is no Docker to reach: the checks are answered so the installer
# gets as far as downloading, and every call is written to standard error, so
# the lab can see what the installer wanted to start, and start it itself.
case "$1" in
  version)
    if [ "$2" = "{{.Server.Version}}" ] || [ "$3" = "{{.Server.Version}}" ]; then
      echo "27.5.1"
    else
      echo "Docker version 27.5.1, build a187fa5"
    fi
    ;;
  compose)
    if [ "$2" = "version" ]; then
      echo "Docker Compose version v2.32.1"
    else
      echo "docker: the lab starts the product's containers itself; nothing was run here." >&2
      echo "docker (not run): $*" >&2
    fi
    ;;
  ""|-h|--help|--version)
    echo "Docker version 27.5.1, build a187fa5"
    ;;
  *)
    echo "docker: the lab does this itself; nothing was run here." >&2
    echo "docker (not run): $*" >&2
    ;;
esac
exit 0
"""

FETCH_DOCKERFILE = (
    f"FROM {FETCH_BASE}\n"
    "RUN apt-get update \\\n"
    " && apt-get install -y --no-install-recommends \\\n"
    "    bash ca-certificates curl wget unzip jq openssl sudo iputils-ping iproute2 \\\n"
    "    ncurses-bin xz-utils \\\n"
    " && rm -rf /var/lib/apt/lists/*\n"
    "COPY docker /usr/local/bin/docker\n"
    "RUN chmod 0755 /usr/local/bin/docker\n"
)

#: How long an installer gets, and the most it may ask for.
DEFAULT_SECONDS = 900
MAX_SECONDS = 1800
#: The end of what the installer printed that the agent is given.
OUTPUT_CHARS = 6000
#: How much of a log is kept once it has the keys cut out of it.
_LOG_KEEP_BYTES = 8 * 1024 * 1024
_MAX_ARGS = 32
_ARG_CHARS = 200
_SCRIPT_BYTES = 2_000_000

#: Run inside the container: the script, with its arguments as they are, its
#: input taken from the key the agent named. Both are quoted, so nothing the
#: agent wrote is ever split or expanded.
WRAPPER = 'exec bash "$0" "$@" < "$STRIX_STDIN"'

#: What key material is replaced with wherever the lab would hand it back.
REDACTED = "[key material]"

_VARIABLE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
#: Of the lab's own run, or of the shell that carries it: not the agent's to set.
_RESERVED = (
    "STRIX_",
    "BASH_",
    "LD_",
    "PATH",
    "HOME",
    "TERM",
    "ENV",
    "IFS",
    "SHELL",
    "PWD",
    "OLDPWD",
    "BASHOPTS",
    "SHELLOPTS",
    "PROMPT_COMMAND",
)
_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Z0-9]")

_build_lock = threading.Lock()


class RefusedError(ValueError):
    """The agent's request would reach past the container, or names what is not there."""


@dataclass(frozen=True)
class Request:
    """One run of an installer, as the agent asked for it and the lab checked it."""

    script: str
    args: tuple[str, ...]
    #: The key file fed to the installer on its input; "" for none.
    stdin_from: str
    #: Environment variables taken from key files: (variable, key file).
    env_from: tuple[tuple[str, str], ...]
    #: Key files copied into the version before it runs: (key file, folder).
    copy: tuple[tuple[str, str], ...]
    seconds: int

    def describe(self) -> str:
        """For the log. Names only: no key's contents are ever in it."""
        said = f"bash {self.script}"
        if self.args:
            said += " " + " ".join(self.args)
        parts = []
        if self.stdin_from:
            parts.append(f"stdin: {self.stdin_from}")
        if self.env_from:
            parts.append(
                "env: " + ", ".join(f"{variable}={key}" for variable, key in self.env_from)
            )
        if self.copy:
            parts.append("copies: " + ", ".join(f"{key} -> {folder}" for key, folder in self.copy))
        return said + (f" ({'; '.join(parts)})" if parts else "")


@dataclass(frozen=True)
class Outcome:
    """How the run went: its exit code, how long it took, and what it said at the end."""

    code: int
    seconds: int
    output: str

    def ok(self) -> bool:
        return self.code == 0


def clean(text: str) -> str:
    """A terminal's output as text: no carriage returns, no escape sequences."""
    return _ESCAPE.sub("", text.replace("\r", ""))


def redact(text: str, secrets: list[str]) -> str:
    """``text`` with every key's contents replaced, wherever they appear in it."""
    for secret in secrets:
        if secret:
            text = text.replace(secret, REDACTED)
    return text


# -- what the agent may ask for -------------------------------------------------------


def _is_script(path: Path) -> bool:
    """Whether a file is something to run: it says so, or is named like it."""
    if path.suffix.lower() in {".sh", ".bash"}:
        return True
    with contextlib.suppress(OSError), path.open("rb") as handle:
        return handle.read(2) == b"#!"
    return False


def _is_text(path: Path) -> bool:
    with contextlib.suppress(OSError), path.open("rb") as handle:
        return b"\x00" not in handle.read(4096)
    return False


def inside(tree: Path, relative: str) -> Path | None:
    """Where ``relative`` points inside ``tree``, or None if it points out of it."""
    text = str(relative or "").strip().replace("\\", "/").rstrip("/")
    if not text or text.startswith("/") or "\x00" in text:
        return None
    path = (tree / text).resolve()
    root = tree.resolve()
    return path if root in path.parents else None


def _not_a_key(what: str, named: object, keys: frozenset[str]) -> str:
    have = f" The key files are: {', '.join(sorted(keys))}." if keys else ""
    return f"{what} names {named!r}, which is not one of the key files.{have}"


def _script_of(action: dict[str, Any], tree: Path) -> str:
    """The file to run: named by the agent, or the one script the version holds."""
    script = str(action.get("script") or "").strip()
    if not script:
        found = sorted(p.name for p in tree.iterdir() if p.is_file() and _is_script(p))
        if len(found) == 1:
            script = found[0]
        elif not found:
            raise RefusedError(
                "There is no installer in this version to run: upload it as the version's file."
            )
        else:
            raise RefusedError(
                "Name the script to run under script: this version has several that could be "
                f"it ({', '.join(found[:6])})."
            )
    path = inside(tree, script)
    if path is None or not path.is_file():
        raise RefusedError(
            f"script {script!r} is not a file in this version. Paths start at its root."
        )
    if not _is_script(path) or not _is_text(path) or path.stat().st_size > _SCRIPT_BYTES:
        raise RefusedError(f"script {script!r} is not a script, so it cannot be run.")
    return script


def _args_of(action: dict[str, Any]) -> tuple[str, ...]:
    args_raw = action.get("args") or []
    if isinstance(args_raw, str):
        args_raw = [args_raw]
    if not isinstance(args_raw, list):
        raise RefusedError("args is a list of strings, one for each argument.")
    if len(args_raw) > _MAX_ARGS:
        raise RefusedError(f"An installer takes at most {_MAX_ARGS} arguments here; send fewer.")
    args: list[str] = []
    for raw in args_raw:
        if not isinstance(raw, (str, int, float)) or isinstance(raw, bool):
            raise RefusedError("args is a list of strings, one for each argument.")
        text = str(raw)
        if len(text) > _ARG_CHARS or "\x00" in text or "\n" in text:
            raise RefusedError("Each argument is one short line of text.")
        args.append(text)
    return tuple(args)


def _env_of(action: dict[str, Any], keys: frozenset[str]) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for variable, key in (action.get("env_from") or {}).items():
        if not isinstance(variable, str) or not _VARIABLE.fullmatch(variable):
            raise RefusedError(
                "Names of environment variables are upper-case words (letters, digits, _): "
                f"{variable!r} cannot be set."
            )
        if variable.startswith(_RESERVED):
            raise RefusedError(f"{variable} is the lab's own, or the shell's: it cannot be set.")
        if key not in keys:
            raise RefusedError(_not_a_key(f"env_from {variable!r}", key, keys))
        pairs.append((variable, str(key)))
    return tuple(pairs)


def _copies_of(
    action: dict[str, Any], tree: Path, keys: frozenset[str]
) -> tuple[tuple[str, str], ...]:
    copies: list[tuple[str, str]] = []
    for key, folder in (action.get("copy") or {}).items():
        if key not in keys:
            raise RefusedError(_not_a_key("copy", key, keys))
        text = str(folder or "").strip().replace("\\", "/").rstrip("/")
        if text and inside(tree, text) is None:
            raise RefusedError(f"copy {key} to a folder inside the version, not {folder!r}.")
        copies.append((str(key), text))
    return tuple(copies)


def _seconds_of(action: dict[str, Any]) -> int:
    try:
        seconds = int(action.get("timeout_seconds") or action.get("seconds") or DEFAULT_SECONDS)
    except (TypeError, ValueError) as exc:
        raise RefusedError("timeout_seconds is a number of seconds.") from exc
    return max(30, min(seconds, MAX_SECONDS))


def parse(action: dict[str, Any], tree: Path, keys: frozenset[str]) -> Request:
    """The agent's request, checked against the version and the project's keys.

    Raises :class:`RefusedError` with a reason the agent can act on.
    """
    script = _script_of(action, tree)
    stdin_from = str(action.get("stdin_from") or "").strip()
    if stdin_from and stdin_from not in keys:
        raise RefusedError(_not_a_key("stdin_from", stdin_from, keys))
    return Request(
        script=script,
        args=_args_of(action),
        stdin_from=stdin_from,
        env_from=_env_of(action, keys),
        copy=_copies_of(action, tree, keys),
        seconds=_seconds_of(action),
    )


# -- the image ------------------------------------------------------------------------


def ensure_image(runner: Runner, context: Path, log: Path | None = None) -> bool:
    """See that the image installers run in is there, building it the first time.

    Returns whether it was built. The image is small and the same for every
    installer, so it is built once for the server and kept.
    """
    if runner(["docker", "image", "inspect", FETCH_IMAGE], 60, None, None)[0] == 0:
        return False
    with _build_lock:
        if runner(["docker", "image", "inspect", FETCH_IMAGE], 60, None, None)[0] == 0:
            return False  # built by another fetch while this one waited
        context.mkdir(parents=True, exist_ok=True)
        (context / "Dockerfile").write_text(FETCH_DOCKERFILE, encoding="utf-8")
        (context / "docker").write_text(STANDIN_DOCKER, encoding="utf-8")
        code, output = runner(
            ["docker", "build", "--quiet", "-t", FETCH_IMAGE, str(context)], MAX_SECONDS, None, log
        )
        if code != 0:
            raise LabError(
                "Could not build the image the lab runs installers in: "
                f"{str(output or '').strip()[-300:]}"
            )
        return True


# -- the run --------------------------------------------------------------------------


def run(
    runner: Runner,
    *,
    tree: Path,
    keys_dir: Path,
    project_id: str,
    request: Request,
    secrets: list[str],
    log: Path | None,
    limits: tuple[str, float],
    cancel: threading.Event | None = None,
) -> Outcome:
    """Run the installer in the throwaway container, and say how it went.

    ``secrets`` are the keys' contents: they are cut from everything the run
    prints, on its way back and in the log on disk.
    """
    for key, folder in request.copy:
        base = inside(tree, folder) if folder else tree
        if base is None:
            raise LabError(f"{key} would be copied to {folder!r}, which is outside the version.")
        target = base / key
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(keys_dir / key, target)
        target.chmod(0o600)
    name = f"strix-fetch-{project_id}"
    env_file = keys_dir / f".fetch-{token_hex(6)}"
    lines: list[str] = []
    for variable, key in request.env_from:
        value = (keys_dir / key).read_bytes().decode("utf-8", "replace").strip()
        if "\n" in value:
            raise LabError(
                f"{key} holds more than one line, so it cannot be an environment variable: "
                "feed it to the installer on its input (stdin_from), or copy it into the "
                "version instead."
            )
        lines.append(f"{variable}={value}")
    memory, cpus = limits
    argv = [
        "docker", "run", "--rm", "--init", "--name", name,
        "--memory", memory, "--memory-swap", memory, "--cpus", str(cpus),
        "--pids-limit", "1024", "--label", f"strix.lab.fetch={project_id}",
        "-v", f"{tree.resolve()}:/work",
        "-v", f"{keys_dir.resolve()}:/keys:ro",
        "-w", "/work",
    ]  # fmt: skip
    if lines:
        # Through a file, read by Docker: a command line is visible to whatever
        # else runs on the server, and this one holds a key.
        env_file.write_text("\n".join(lines), encoding="utf-8")
        env_file.chmod(0o600)
        argv += ["--env-file", str(env_file)]
    stdin = f"/keys/{request.stdin_from}" if request.stdin_from else "/dev/null"
    argv += [
        "-e", f"STRIX_STDIN={stdin}", "-e", "HOME=/root", "-e", "TERM=xterm", "-t",
        FETCH_IMAGE, "bash", "-c", WRAPPER, request.script, request.script, *request.args,
    ]  # fmt: skip
    started = time.monotonic()
    code = 125  # what Docker says for a command that never ran
    try:
        code, _ = runner(argv, request.seconds + 60, None, log, cancel)
    finally:
        with contextlib.suppress(OSError):
            env_file.unlink()
        if code in (124, 130, 137) or (cancel is not None and cancel.is_set()):
            # Ended from outside: the container may still be at it.
            runner(["docker", "rm", "-f", name], 60, None, None)
    output = ""
    if log is not None:
        output = _kept(log, secrets)
    return Outcome(code=int(code), seconds=int(time.monotonic() - started), output=output)


def _kept(log: Path, secrets: list[str]) -> str:
    """The run's log as text, with the keys cut out -- there too, on disk -- and its end kept."""
    try:
        raw = log.read_bytes()
    except OSError:
        return ""
    text = raw.decode("utf-8", errors="replace")
    if len(raw) > _LOG_KEEP_BYTES:
        text = "[... earlier output dropped]\n" + raw[-_LOG_KEEP_BYTES:].decode(
            "utf-8", errors="replace"
        )
    safe = redact(clean(text), secrets)
    with contextlib.suppress(OSError):
        log.write_text(safe, encoding="utf-8")
    return safe[-OUTPUT_CHARS:]


__all__ = [
    "DEFAULT_SECONDS",
    "FETCH_BASE",
    "FETCH_DOCKERFILE",
    "FETCH_IMAGE",
    "MAX_SECONDS",
    "OUTPUT_CHARS",
    "REDACTED",
    "STANDIN_DOCKER",
    "WRAPPER",
    "Outcome",
    "RefusedError",
    "Request",
    "clean",
    "ensure_image",
    "inside",
    "parse",
    "redact",
    "run",
]
