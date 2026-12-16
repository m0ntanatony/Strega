"""`strix web`: run the persistent, password-protected Strix web UI."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import re
import signal
import sys
import threading
from pathlib import Path

from rich.console import Console


logger = logging.getLogger(__name__)


def run_web(argv: list[str]) -> int:  # noqa: PLR0915
    parser = argparse.ArgumentParser(
        prog="strix web",
        description=(
            "Serve the Strix web UI: launch, watch, steer and stop scans, browse every "
            "run and edit settings from the browser. Protected by one operator password "
            "(STRIX_WEB_PASSWORD or STRIX_WEB_PASSWORD_HASH)."
        ),
    )
    parser.add_argument("--host", default=os.environ.get("STRIX_WEB_HOST", "127.0.0.1"),
                        help="Interface to bind (default 127.0.0.1; 0.0.0.0 for all).")  # fmt: skip
    parser.add_argument("--port", type=int, default=int(os.environ.get("STRIX_WEB_PORT", "8420")),
                        help="Port to serve on (default 8420).")  # fmt: skip
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("STRIX_WEB_DATA_DIR") or str(Path.cwd()),
        help="Directory holding strix_runs/ and web state (default: current directory).",
    )
    parser.add_argument("--username", default=os.environ.get("STRIX_WEB_USERNAME", "admin"))
    parser.add_argument(
        "--secure-cookies",
        action="store_true",
        default=os.environ.get("STRIX_WEB_SECURE_COOKIES", "").lower() in {"1", "true", "yes"},
        help="Mark the session cookie Secure (set when serving over HTTPS).",
    )
    parser.add_argument(
        "--trust-proxy",
        action="store_true",
        default=os.environ.get("STRIX_WEB_TRUST_PROXY", "").lower() in {"1", "true", "yes"},
        help="Trust X-Forwarded-* headers from a reverse proxy in front of this server.",
    )
    parser.add_argument(
        "--hash-password",
        action="store_true",
        help="Print a STRIX_WEB_PASSWORD_HASH value for a password read from stdin, then exit.",
    )
    args = parser.parse_args(argv)
    console = Console()

    from strix.interface.web.auth import WebAuth, hash_password, load_or_create_secret

    if args.hash_password:
        password = getpass.getpass("Password: ") if sys.stdin.isatty() else sys.stdin.readline()
        print(hash_password(password.rstrip("\n")))  # noqa: T201
        return 0

    password = os.environ.get("STRIX_WEB_PASSWORD") or None
    password_hash = os.environ.get("STRIX_WEB_PASSWORD_HASH") or None
    if not password and not password_hash:
        console.print(
            "[bold red]No password configured.[/] Set [cyan]STRIX_WEB_PASSWORD[/] "
            "(or [cyan]STRIX_WEB_PASSWORD_HASH[/] from [cyan]strix web --hash-password[/])."
        )
        return 1
    if password and len(password) < 8:
        console.print("[bold red]STRIX_WEB_PASSWORD must be at least 8 characters.[/]")
        return 1
    if not re.fullmatch(r"[A-Za-z0-9_@+-]{1,64}", args.username):
        console.print("[bold red]Username may contain letters, digits, _ @ + - only.[/]")
        return 1

    from strix.interface.viewer.server import bundle_is_built

    if not bundle_is_built():
        console.print(
            "[bold red]Web UI is not built.[/] Build it with: "
            "[cyan]cd strix/interface/viewer/frontend && npm ci && npm run build[/]"
        )
        return 1

    launch_cwd = Path.cwd()
    data_dir = Path(args.data_dir).expanduser().resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    # Scans resolve ./strix_runs against the working directory; keep the web
    # server's own view identical to theirs.
    os.chdir(data_dir)

    from strix.interface.web.jobs import JobManager
    from strix.interface.web.server import WebState, create_server

    auth = WebAuth(
        secret=load_or_create_secret(data_dir / ".web" / "session.key"),
        password=password,
        password_hash=password_hash,
        username=args.username,
    )
    # Kept in memory for an in-place restart after an update (checkout installs).
    restart_env = {
        k: os.environ[k]
        for k in ("STRIX_WEB_PASSWORD", "STRIX_WEB_PASSWORD_HASH")
        if k in os.environ
    }
    # The scan children inherit the environment; they must not see the password.
    os.environ.pop("STRIX_WEB_PASSWORD", None)
    os.environ.pop("STRIX_WEB_PASSWORD_HASH", None)

    jobs = JobManager(data_dir)
    state = WebState(
        data_dir=data_dir,
        auth=auth,
        jobs=jobs,
        secure_cookies=args.secure_cookies,
        trust_proxy=args.trust_proxy,
    )
    httpd = create_server(state, args.host, args.port)
    state.watcher.start()
    # Messages to the operator's own channels, when any are set up.
    state.notifier.start()
    # Auto-approval of suggestions, when the operator has turned it on.
    state.automation.start()
    # Scans that died of a model-server outage are picked back up.
    state.reviver.start()
    # Goals: review running scans and hand their agents the follow-up work.
    state.goals.watch()
    # The exploit feed refreshes on a timer; off with STRIX_WEB_FEEDS=0.
    state.feeds.start()
    # The CVE tracker's local copy of NVD: built once, then kept current.
    state.cves.start()
    # Hunts outlive the page that started them, and the server too.
    state.hunts.resume()
    # ... as do phased 0-day campaigns in the research lab.
    state.campaigns.resume()
    # What to hunt next, worked out in the background rather than from memory.
    state.scout.start()
    # Version checks (Settings -> Version) and the optional install-when-idle.
    state.versions.on_tick = state.updater.maybe_auto
    state.versions.start()

    stop = threading.Event()
    restart = threading.Event()

    def _shutdown(_signum: int, _frame: object) -> None:
        stop.set()

    def _restart() -> None:
        restart.set()
        stop.set()

    state.updater.restart = _restart

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    thread = threading.Thread(target=httpd.serve_forever, name="strix-web", daemon=True)
    thread.start()

    shown_host = "localhost" if args.host in {"0.0.0.0", "::"} else args.host
    console.print()
    console.print(f"Strix web UI at [#60a5fa]http://{shown_host}:{httpd.server_address[1]}[/]")
    console.print(f"[dim]Data directory: {data_dir}[/]")
    console.print(f"[dim]Sign in as [white]{args.username}[/]. Press Ctrl-C to stop.[/]")
    if args.host not in {"127.0.0.1", "localhost", "::1"} and not args.secure_cookies:
        console.print(
            "[yellow]Serving plain HTTP on a non-loopback interface. Put a TLS reverse proxy "
            "in front before exposing it to an untrusted network.[/]"
        )

    stop.wait()
    console.print("\n[dim]Stopping web UI; interrupting scans it started...[/]")
    state.watcher.stop()
    state.notifier.stop()
    state.automation.stop()
    state.reviver.stop()
    state.goals.stop()
    state.feeds.stop()
    state.cves.stop()
    state.scout.stop()
    state.versions.stop()
    jobs.shutdown()
    httpd.shutdown()
    httpd.server_close()
    if restart.is_set():
        # Updated in place: run the new code with the same command line.
        console.print("[dim]Restarting with the updated version...[/]")
        sys.stdout.flush()
        sys.stderr.flush()
        os.chdir(launch_cwd)
        argv = [sys.executable, *sys.orig_argv[1:]]
        os.execve(sys.executable, argv, {**os.environ, **restart_env})  # noqa: S606
    return 0


__all__ = ["run_web"]
