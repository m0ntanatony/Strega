"""Other machines the lab can deploy apps on, reached over SSH.

A lab host is any Linux machine with Docker that the lab can log in to with
its own key. Apps deployed there are reached through a relay container on the
local lab network (see :mod:`strix.interface.web.lab_deploy`), so scans see
the same private URL wherever the app runs.

Trust works like ``ssh`` itself: the host's keys are read once and shown to
the operator, who confirms the fingerprint; after that every connection
checks the pinned key (``StrictHostKeyChecking=yes``) and fails on a change.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import logging
import os
import re
import shlex
import subprocess
import tarfile
import tempfile
import threading
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any

from strix.interface.web.lab_projects import LabError, now_iso


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.interface.web.lab_deploy import Runner


logger = logging.getLogger(__name__)

_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}|[0-9A-Fa-f:]{2,45}")
_KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
              "ecdsa-sha2-nistp521", "ssh-rsa")  # fmt: skip
_SSH_TIMEOUT = 120
_SEND_TIMEOUT = 1800
# What a host reports about itself; run with the login shell on the host.
_CHECK_SCRIPT = r"""
echo "home=$HOME"
echo "arch=$(uname -m)"
echo "cpus=$(nproc 2>/dev/null)"
echo "mem_kb=$(awk '/MemTotal/{print $2}' /proc/meminfo 2>/dev/null)"
echo "docker=$(docker version --format '{{.Server.Version}}' 2>&1 | head -n 1)"
echo "compose=$(docker compose version --short 2>&1 | head -n 1)"
if [ -e /dev/kvm ]; then echo kvm=yes; else echo kvm=no; fi
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then echo kvm_access=yes; else echo kvm_access=no; fi
command -v tar >/dev/null 2>&1 && echo tar=yes || echo tar=no
mkdir -p "$HOME/strix-lab" && echo "free_kb=$(df -Pk "$HOME/strix-lab" | awk 'NR==2{print $4}')"
"""
_VERSION = re.compile(r"\d+\.\d+[\w.+-]*")
_SETUP_TIMEOUT = 1200
# Prints the password ssh asks for; the password itself is only ever in the
# environment of that one ssh process, never on disk.
_ASKPASS = '#!/bin/sh\nprintf \'%s\\n\' "$STRIX_LAB_SETUP_PASSWORD"\n'
# Run as root on a new host: what the manual instructions say, done for you.
_SETUP_SCRIPT = r"""
set -e
exec </dev/null
U=__USER__
say() { echo "STRIXLAB: $*"; }
id -u "$U" >/dev/null 2>&1 || { useradd -m -s /bin/bash "$U"; say "created the user $U"; }
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  if [ __INSTALL__ = yes ] && command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    say "installing Docker from the distribution's packages"
    apt-get update -q >/dev/null
    command -v docker >/dev/null 2>&1 || apt-get install -y -q docker.io >/dev/null
    for P in docker-compose-v2 docker-compose-plugin docker-compose; do
      docker compose version >/dev/null 2>&1 && break
      apt-get install -y -q "$P" >/dev/null 2>&1 || true
    done
    command -v systemctl >/dev/null 2>&1 && systemctl enable --now docker >/dev/null 2>&1 || true
  elif [ __INSTALL__ = yes ]; then
    say "ERROR: no apt-get here; install Docker and its compose plugin by hand, then check again"
    exit 3
  fi
fi
getent group docker >/dev/null 2>&1 || groupadd docker
usermod -aG docker "$U"
if getent group kvm >/dev/null 2>&1; then usermod -aG kvm "$U"; fi
H=$(getent passwd "$U" | cut -d: -f6)
G=$(id -gn "$U")
install -d -m 700 -o "$U" -g "$G" "$H/.ssh"
touch "$H/.ssh/authorized_keys"
K="$H/.ssh/authorized_keys"
add() { grep -qxF "$1" "$K" || printf '%s\n' "$1" >> "$K"; }
add '__MAIN__'
add 'command="/bin/false",restrict,port-forwarding __RELAY__'
chown "$U:$G" "$H/.ssh/authorized_keys"
chmod 600 "$H/.ssh/authorized_keys"
say "installed the lab's keys for $U"
F=$(sshd -T 2>/dev/null | awk 'tolower($1)=="allowtcpforwarding"{print $2}')
say "forwarding=${F:-unknown}"
say done
"""


def valid_host_name(name: str) -> bool:
    return bool(_NAME.fullmatch(name or ""))


def fingerprint(key_b64: str) -> str:
    """``SHA256:...`` exactly as ``ssh-keygen -l`` prints it."""
    digest = hashlib.sha256(base64.b64decode(key_b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def parse_keyscan(output: str) -> list[tuple[str, str]]:
    """``(type, base64)`` pairs from ``ssh-keyscan`` output."""
    keys: list[tuple[str, str]] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 3 or line.startswith("#") or parts[1] not in _KEY_TYPES:
            continue
        with contextlib.suppress(ValueError):
            base64.b64decode(parts[2], validate=True)
            keys.append((parts[1], parts[2]))
    return keys


def parse_check(output: str) -> dict[str, Any]:
    raw = dict(line.split("=", 1) for line in output.splitlines() if re.match(r"^[a-z_]+=", line))
    docker = raw.get("docker", "")
    compose = raw.get("compose", "")

    def number(key: str) -> int | None:
        value = raw.get(key, "").strip()
        return int(value) if value.isdigit() else None

    mem_kb, free_kb = number("mem_kb"), number("free_kb")
    return {
        "home": raw.get("home", "").strip() or None,
        "arch": raw.get("arch", "").strip() or None,
        "cpus": number("cpus"),
        "mem_gb": round(mem_kb / 1024 / 1024, 1) if mem_kb else None,
        "free_bytes": free_kb * 1024 if free_kb is not None else None,
        "docker": docker.strip() if _VERSION.fullmatch(docker.strip()) else None,
        "docker_error": None if _VERSION.fullmatch(docker.strip()) else docker.strip()[:300],
        "compose": compose.strip().lstrip("v") if _VERSION.search(compose) else None,
        "kvm": raw.get("kvm") == "yes" and raw.get("kvm_access") == "yes",
        "kvm_device": raw.get("kvm") == "yes",
        "tar": raw.get("tar") == "yes",
    }


class LabHosts:
    """Host records, the lab's SSH key, and commands run on the hosts."""

    def __init__(self, data_dir: Path, runner: Runner) -> None:
        self.run = runner
        self.hosts_dir = data_dir / ".web" / "lab" / "hosts"
        self.ssh_dir = data_dir / ".web" / "lab" / "ssh"
        self.hosts_dir.mkdir(parents=True, exist_ok=True)
        self.ssh_dir.mkdir(parents=True, exist_ok=True)
        self.ssh_dir.chmod(0o700)
        self._lock = threading.Lock()

    # -- the lab's key -----------------------------------------------------------------

    @property
    def key_path(self) -> Path:
        return self.ssh_dir / "id_ed25519"

    @property
    def known_hosts_path(self) -> Path:
        return self.ssh_dir / "known_hosts"

    @property
    def relay_key_path(self) -> Path:
        """The relays' key. Installed behind ``command="/bin/false",restrict,
        port-forwarding`` it opens tunnels and runs nothing (``restrict`` alone
        still lets a key run commands); the main key can run Docker, i.e. root."""
        return self.ssh_dir / "id_ed25519_relay"

    def _key(self, path: Path, comment: str) -> str:
        with self._lock:
            if not path.is_file():
                code, output = self.run(
                    ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment,
                     "-f", str(path)],
                    _SSH_TIMEOUT, None, None,
                )  # fmt: skip
                if code != 0:
                    raise LabError(f"Could not create the lab's SSH key: {output.strip()[-300:]}")
            path.chmod(0o600)
            pub = path.with_suffix(".pub")
            return pub.read_text(encoding="utf-8").strip() if pub.is_file() else ""

    def public_key(self) -> str:
        """The key to put in ``authorized_keys`` on a host; made on first use."""
        return self._key(self.key_path, "strix-lab")

    def relay_public_key(self) -> str:
        """The relays' key, for ``authorized_keys`` behind a forced command."""
        return self._key(self.relay_key_path, "strix-lab-relay")

    # -- records ----------------------------------------------------------------------

    def _path(self, name: str) -> Path:
        if not valid_host_name(name):
            raise LabError("Invalid host name.")
        return self.hosts_dir / f"{name}.json"

    def get(self, name: str) -> dict[str, Any] | None:
        try:
            data = json.loads(self._path(name).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def require(self, name: str) -> dict[str, Any]:
        host = self.get(name)
        if host is None:
            raise LabError(f"Unknown lab host {name!r}.")
        return host

    def require_trusted(self, name: str) -> dict[str, Any]:
        host = self.require(name)
        if not host.get("trusted"):
            raise LabError(f"Confirm the host key of {name!r} first (Lab → Hosts).")
        return host

    def all(self) -> list[dict[str, Any]]:
        hosts = [self.get(p.stem) for p in sorted(self.hosts_dir.glob("*.json"))]
        return [h for h in hosts if h]

    def _save(self, host: dict[str, Any]) -> None:
        path = self._path(host["name"])
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(host, indent=2), encoding="utf-8")
        tmp.replace(path)

    def add(self, body: dict[str, Any]) -> dict[str, Any]:
        """Record a host and read its keys; it is used only once they are confirmed."""
        name = str(body.get("name") or "").strip().lower()
        user = str(body.get("user") or "").strip()
        address = str(body.get("host") or "").strip()
        try:
            port = int(str(body.get("port") or 22))
        except ValueError as exc:
            raise LabError("Port must be a number.") from exc
        if not valid_host_name(name):
            raise LabError("Name: lowercase letters, digits and dashes, up to 32.")
        if not _USER.fullmatch(user):
            raise LabError("Invalid user name.")
        if not _HOST.fullmatch(address):
            raise LabError("Invalid host address.")
        if not 0 < port < 65536:
            raise LabError("Port must be between 1 and 65535.")
        if self.get(name) is not None:
            raise LabError(f"A host named {name!r} already exists.")
        keys = self._scan(address, port)
        host = {
            "name": name, "user": user, "host": address, "port": port,
            "keys": [f"{t} {k}" for t, k in keys],
            "fingerprints": [f"{t} {fingerprint(k)}" for t, k in keys],
            "trusted": False, "created": now_iso(), "checked_at": None, "caps": None,
            "error": None,
        }  # fmt: skip
        self._save(host)
        return host

    def _scan(self, address: str, port: int) -> list[tuple[str, str]]:
        code, output = self.run(
            ["ssh-keyscan", "-T", "10", "-p", str(port), "-t", "ed25519,ecdsa,rsa", address],
            _SSH_TIMEOUT, None, None,
        )  # fmt: skip
        keys = parse_keyscan(output) if code == 0 else []
        if not keys:
            raise LabError(f"Could not read SSH host keys from {address}:{port}.")
        return keys

    def trust(self, name: str) -> dict[str, Any]:
        """The operator confirmed the fingerprints shown when the host was added."""
        host = self.require(name)
        host["trusted"] = True
        self._save(host)
        self._write_known_hosts()
        return self.check(name)

    def set_up(self, name: str, body: dict[str, Any]) -> dict[str, Any]:
        """Prepare a new host with an admin password, the way the manual steps do.

        Logs in once as ``login`` (root, or a user with sudo) with the password
        the operator typed, against the host key they already confirmed, and
        creates the lab's user, puts it in the docker group, installs Docker
        when asked and missing, and installs both lab keys. The password is
        used for that one login and kept nowhere: not in the host record, not
        in a file, not in a log. Every login after this is the lab's key.
        """
        host = self.require_trusted(name)
        login = str(body.get("login") or "root").strip()
        password = str(body.get("password") or "")
        if not _USER.fullmatch(login):
            raise LabError("Invalid admin user name.")
        if not password:
            raise LabError("Give the admin password; it is used once and not kept.")
        if "\n" in password or "\r" in password:
            raise LabError("The password cannot contain a line break.")
        script = (
            _SETUP_SCRIPT.replace("__USER__", host["user"])
            .replace("__INSTALL__", "yes" if body.get("install_docker", True) else "no")
            .replace("__MAIN__", self.public_key())
            .replace("__RELAY__", self.relay_public_key())
        )
        encoded = base64.b64encode(script.encode()).decode()
        # The script goes in the command line (it holds public keys only); the
        # password goes on stdin, read by sudo when there is one to read it.
        remote = (
            f'F=$(mktemp) && printf %s {encoded} | base64 -d > "$F" && '
            'if [ "$(id -u)" = 0 ]; then sh "$F"; else sudo -S -p "" sh "$F"; fi; '
            'R=$?; rm -f "$F"; exit $R'
        )
        argv = [
            "ssh", "-F", "/dev/null",
            "-o", f"UserKnownHostsFile={self.known_hosts_path}",
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"HostKeyAlias={self.alias(name)}", "-o", "StrictHostKeyChecking=yes",
            "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "ConnectTimeout=15",
            "-p", str(host["port"]), "-l", login, "--", host["host"], remote,
        ]  # fmt: skip
        code, output = self.password_session(argv, password)
        output = output.replace(password, "***")
        said = [line[10:] for line in output.splitlines() if line.startswith("STRIXLAB: ")]
        if code != 0 or "done" not in said:
            failure = next((line for line in said if line.startswith("ERROR: ")), "")
            if failure:
                raise LabError(failure[7:])
            if "Permission denied" in output or "incorrect password" in output.lower():
                raise LabError(f"The host refused {login} with that password (or sudo did).")
            raise LabError(f"Setting up {name} failed: {_ssh_error(output)}")
        forwarding = next((x.split("=", 1)[1] for x in said if x.startswith("forwarding=")), "")
        host = self.check(name)
        if forwarding in {"no", "remote"} and not host.get("error"):
            host["error"] = (
                f"sshd on {name} has AllowTcpForwarding {forwarding}: apps there would be "
                "unreachable. Set it to yes (or local) and check again."
            )
            self._save(host)
        host["setup"] = [x for x in said if not x.startswith("forwarding=") and x != "done"]
        return host

    def password_session(self, argv: list[str], password: str) -> tuple[int, str]:
        """Run ssh logging in with ``password``, which also goes to its stdin."""
        with tempfile.TemporaryDirectory(prefix="strixlab-") as folder:
            askpass = Path(folder) / "askpass"
            askpass.write_text(_ASKPASS, encoding="utf-8")
            askpass.chmod(0o700)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),  # noqa: S108
                "SSH_ASKPASS": str(askpass),
                "SSH_ASKPASS_REQUIRE": "force",
                "DISPLAY": "strixlab:0",
                "STRIX_LAB_SETUP_PASSWORD": password,
            }
            try:
                result = subprocess.run(  # noqa: S603 - fixed binary, no shell
                    argv, input=password + "\n", capture_output=True, text=True, env=env,
                    timeout=_SETUP_TIMEOUT, check=False, start_new_session=True,
                )  # fmt: skip
            except subprocess.TimeoutExpired:
                return 124, "timed out"
            except FileNotFoundError:
                return 127, "ssh is not installed"
        return result.returncode, (result.stdout or "") + (result.stderr or "")

    def remove(self, name: str) -> None:
        self._path(name).unlink(missing_ok=True)
        self._write_known_hosts()

    def _write_known_hosts(self) -> None:
        lines = [
            f"{self.alias(h['name'])} {key}"
            for h in self.all()
            if h.get("trusted")
            for key in h.get("keys") or []
        ]
        tmp = self.known_hosts_path.with_suffix(".tmp")
        tmp.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        tmp.chmod(0o600)
        tmp.replace(self.known_hosts_path)

    def check(self, name: str) -> dict[str, Any]:
        """Log in and record what the host offers (Docker, KVM, CPUs, memory, disk)."""
        host = self.require_trusted(name)
        code, output = self.run(self.ssh_argv(name, _CHECK_SCRIPT), _SSH_TIMEOUT, None, None)
        host = self.require(name)
        host["checked_at"] = now_iso()
        if code != 0:
            host["error"] = _ssh_error(output)
        else:
            caps = parse_check(output)
            host["caps"] = caps
            if not caps["docker"]:
                host["error"] = (
                    f"Docker is not usable by {host['user']}: {caps['docker_error'] or 'missing'}"
                )
            elif not caps["compose"]:
                host["error"] = "docker compose is not installed on the host."
            elif not caps["tar"] or not caps["home"]:
                host["error"] = "The host needs tar and a home directory."
            else:
                host["error"] = None
        self._save(host)
        return host

    # -- talking to a host -------------------------------------------------------------

    @staticmethod
    def alias(name: str) -> str:
        return f"strixlab-{name}"

    def _options(self, name: str, key: str, known_hosts: str) -> list[str]:
        return [
            "-F", "/dev/null", "-i", key, "-o", "IdentitiesOnly=yes",
            "-o", f"UserKnownHostsFile={known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"HostKeyAlias={self.alias(name)}", "-o", "StrictHostKeyChecking=yes",
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=4",
        ]  # fmt: skip

    def ssh_argv(self, name: str, command: str) -> list[str]:
        """``ssh`` running ``command`` (a shell string) on the host, pinned key only."""
        host = self.require_trusted(name)
        return [
            "ssh", *self._options(name, str(self.key_path), str(self.known_hosts_path)),
            "-p", str(host["port"]), "-l", host["user"], "--", host["host"], command,
        ]  # fmt: skip

    def relay_args(self, name: str, forwards: list[str]) -> list[str]:
        """The ssh command a relay container runs (its key and known_hosts in /lab)."""
        host = self.require_trusted(name)
        return [
            "ssh", *self._options(name, "/lab/key", "/lab/known_hosts"), "-N",
            "-o", "ExitOnForwardFailure=yes", *[a for f in forwards for a in ("-L", f)],
            "-p", str(host["port"]), "-l", host["user"], "--", host["host"],
        ]  # fmt: skip

    def remote_root(self, name: str) -> str:
        """Where the lab keeps trees and compose files on the host."""
        host = self.require_trusted(name)
        home = (host.get("caps") or {}).get("home")
        if not home or not str(home).startswith("/"):
            raise LabError(f"Check the host {name!r} first (Lab → Hosts).")
        return f"{str(home).rstrip('/')}/strix-lab"

    def free_bytes(self, name: str) -> int | None:
        command = f"df -Pk {shlex.quote(self.remote_root(name))} | awk 'NR==2{{print $4}}'"
        code, output = self.run(self.ssh_argv(name, command), _SSH_TIMEOUT, None, None)
        value = output.strip()
        return int(value) * 1024 if code == 0 and value.isdigit() else None

    def send(self, name: str, command: str, write: Callable[[IO[bytes]], object]) -> None:
        """Run ``command`` on the host with ``write`` producing its stdin."""
        argv = self.ssh_argv(name, command)
        try:
            proc = subprocess.Popen(  # noqa: S603 - fixed binary, no shell
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )
        except FileNotFoundError as exc:
            raise LabError("ssh is not installed.") from exc
        assert proc.stdin is not None
        try:
            write(proc.stdin)
            proc.stdin.close()
            output, _ = proc.communicate(timeout=_SEND_TIMEOUT)
        except (BrokenPipeError, subprocess.TimeoutExpired) as exc:
            proc.kill()
            output = proc.communicate()[0] or b""
            raise LabError(
                f"Sending files to {name} failed: {_ssh_error(output.decode(errors='replace'))}"
            ) from exc
        if proc.returncode != 0:
            raise LabError(
                f"Sending files to {name} failed: {_ssh_error(output.decode(errors='replace'))}"
            )

    def upload_tree(self, name: str, tree: Path, remote: str) -> None:
        """Copy a checkout to ``remote`` on the host (replacing what was there)."""

        def write(stream: IO[bytes]) -> None:
            with tarfile.open(fileobj=stream, mode="w|") as archive:
                for child in sorted(tree.iterdir()):
                    if child.name != ".git":
                        archive.add(child, arcname=child.name)

        q = shlex.quote(remote)
        self.send(name, f"rm -rf {q} && mkdir -p {q} && tar -xf - -C {q}", write)

    def upload_file(self, name: str, data: bytes, remote: str) -> None:
        parent = shlex.quote(remote.rsplit("/", 1)[0] or "/")
        self.send(
            name, f"mkdir -p {parent} && cat > {shlex.quote(remote)}", lambda s: s.write(data)
        )


def _ssh_error(output: str) -> str:
    lines = [line for line in output.strip().splitlines() if line.strip()]
    text = " ".join(lines[-3:])[-400:]
    if "Permission denied" in text:
        return "SSH login was refused: add the lab's public key to the user's authorized_keys."
    if "REMOTE HOST IDENTIFICATION HAS CHANGED" in output or "Host key verification failed" in text:
        return "The host's SSH key does not match the confirmed one. Remove and re-add the host."
    return text or "SSH failed."


__all__ = ["LabHosts", "fingerprint", "parse_check", "parse_keyscan", "valid_host_name"]
