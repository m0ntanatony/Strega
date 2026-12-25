"""Fetching what a vendor's installer fetches, inside a throwaway container.

A vendor that ships only an installer and a key cannot be deployed from as it
is: the installer is written for a host, and the setup agent only reads files.
So the lab runs the installer for the agent, in a container with no Docker to
reach, and keeps what it downloads with the version.

The agent names what to run and which key goes where. It is never shown what a
key holds, and nothing it names is run through a shell.
"""

from __future__ import annotations

import stat
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import lab_fetch
from strix.interface.web.lab_fetch import (
    FETCH_IMAGE,
    RefusedError,
    ensure_image,
    parse,
    run,
)


if TYPE_CHECKING:
    from collections.abc import Callable


KEYS = frozenset({"apikey.txt", "licence.keys"})
#: A key's value. It must never appear in a command line or in what the agent reads.
KEY_VALUE = "0f3a9c-portal-key-0000000000"
LICENSE = "LICENCE-FILE-CONTENT\n"


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A version's folder holding the vendor's installer and not much else."""
    folder = tmp_path / "tree"
    folder.mkdir()
    (folder / "install.sh").write_text(
        '#!/usr/bin/env bash\nread -r key\ncurl -fsSL -H "X-Api-Key: $key" '
        "https://vendor.example/product | tar xz\n",
        encoding="utf-8",
    )
    (folder / "VERSION.txt").write_text("vendor build\n", encoding="utf-8")
    return folder


@pytest.fixture
def keys_dir(tmp_path: Path) -> Path:
    folder = tmp_path / "keys"
    folder.mkdir()
    (folder / "apikey.txt").write_text(KEY_VALUE + "\n", encoding="utf-8")
    (folder / "licence.keys").write_text(LICENSE, encoding="utf-8")
    return folder


def _after(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


def _runner(
    calls: list[list[str]],
    reply: str = "",
    code: int = 0,
    seen: dict[str, Any] | None = None,
) -> Callable[..., tuple[int, str]]:
    """Answers the docker CLI: records every call, and writes ``reply`` to the log."""

    def run_(argv: list[str], _timeout: int, _env: Any, log: Any, _cancel: Any = None) -> Any:
        calls.append(list(argv))
        if seen is not None:
            for flag in ("--env-file",):
                if flag in argv:
                    path = Path(_after(argv, flag))
                    seen[flag] = (str(path), path.read_text(), stat.S_IMODE(path.stat().st_mode))
        if log is not None and reply:
            with Path(log).open("a", encoding="utf-8") as handle:
                handle.write(reply)
        return code, ""

    return run_


# -- what the agent may ask for -------------------------------------------------------


def test_an_installer_its_input_its_variables_and_its_key_files(tree: Path) -> None:
    request = parse(
        {
            "action": "fetch",
            "script": "install.sh",
            "args": ["--silent", "4.1.0"],
            "stdin_from": "apikey.txt",
            "env_from": {"PORTAL_KEY": "apikey.txt", "LICENSE": "licence.keys"},
            "copy": {"licence.keys": "conf/keys"},
            "timeout_seconds": 300,
        },
        tree,
        KEYS,
    )

    assert request.script == "install.sh"
    assert request.args == ("--silent", "4.1.0")
    assert request.stdin_from == "apikey.txt"
    assert dict(request.env_from) == {"PORTAL_KEY": "apikey.txt", "LICENSE": "licence.keys"}
    assert dict(request.copy) == {"licence.keys": "conf/keys"}
    assert request.seconds == 300
    assert "apikey.txt" in request.describe() and KEY_VALUE not in request.describe()


def test_the_one_script_of_a_version_is_the_one_to_run(tree: Path) -> None:
    """Nothing named, and only one script in the version: that is the installer."""
    assert parse({"action": "fetch"}, tree, KEYS).script == "install.sh"


def test_with_several_to_choose_from_the_agent_has_to_choose(tree: Path) -> None:
    (tree / "update.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    with pytest.raises(RefusedError, match="Name the script"):
        parse({"action": "fetch"}, tree, KEYS)


def test_a_version_with_nothing_to_run_says_so(tmp_path: Path) -> None:
    (tmp_path / "readme.txt").write_text("a vendor build\n", encoding="utf-8")
    with pytest.raises(RefusedError, match="no installer"):
        parse({"action": "fetch"}, tmp_path, KEYS)


@pytest.mark.parametrize(
    ("what", "words"),
    [
        ({"script": "../elsewhere/install.sh"}, "not a file in this version"),
        ({"script": "/etc/passwd"}, "not a file in this version"),
        ({"script": "VERSION.txt", "args": "x"}, "cannot be run"),
        ({"script": "install.sh", "stdin_from": "VERSION.txt"}, "not one of the key files"),
        ({"script": "install.sh", "stdin_from": "no-such-key.txt"}, "not one of the key files"),
        ({"script": "install.sh", "env_from": {"PATH": "apikey.txt"}}, "PATH"),
        ({"script": "install.sh", "env_from": {"LD_PRELOAD": "apikey.txt"}}, "LD_PRELOAD"),
        ({"script": "install.sh", "env_from": {"STRIX_STDIN": "apikey.txt"}}, "STRIX_STDIN"),
        ({"script": "install.sh", "env_from": {"lower": "apikey.txt"}}, "lower"),
        ({"script": "install.sh", "env_from": {"PORTAL_KEY": "not-a-key.txt"}}, "not-a-key.txt"),
        ({"script": "install.sh", "copy": {"not-a-key.txt": "conf/keys"}}, "not-a-key.txt"),
        ({"script": "install.sh", "copy": {"licence.keys": "../out"}}, "inside the version"),
        ({"script": "install.sh", "copy": {"licence.keys": "/etc"}}, "inside the version"),
        ({"script": "install.sh", "args": ["a\nb"]}, "one short line"),
        ({"script": "install.sh", "args": ["x" * 300]}, "one short line"),
        ({"script": "install.sh", "args": [f"{number}" for number in range(40)]}, "fewer"),
    ],
)
def test_what_would_reach_past_the_container_is_refused(
    tree: Path, what: dict[str, Any], words: str
) -> None:
    with pytest.raises(RefusedError) as refused:
        parse({"action": "fetch", **what}, tree, KEYS)
    assert words in str(refused.value)


# -- the command the lab builds -------------------------------------------------------


def test_the_installer_runs_in_a_container_that_can_only_write_the_version(
    tree: Path, keys_dir: Path
) -> None:
    calls: list[list[str]] = []
    seen: dict[str, Any] = {}
    request = parse(
        {
            "script": "install.sh",
            "args": ["--silent"],
            "stdin_from": "apikey.txt",
            "env_from": {"PORTAL_KEY": "apikey.txt"},
        },
        tree,
        KEYS,
    )

    outcome = run(
        _runner(calls, "done\n", seen=seen),
        tree=tree,
        keys_dir=keys_dir,
        project_id="acme-1",
        request=request,
        secrets=[KEY_VALUE, LICENSE.strip()],
        log=None,
        limits=("2g", 2.0),
    )

    assert outcome.ok()
    argv = next(call for call in calls if call[:2] == ["docker", "run"])
    assert "--rm" in argv, "nothing is left behind"
    assert _after(argv, "--name") == "strix-fetch-acme-1"
    mounts = [argv[index + 1] for index, item in enumerate(argv) if item == "-v"]
    assert mounts == [f"{tree.resolve()}:/work", f"{keys_dir.resolve()}:/keys:ro"]
    assert _after(argv, "-w") == "/work"
    assert _after(argv, "--memory") == "2g" and _after(argv, "--cpus") == "2.0"
    assert "-t" in argv, "installers write to a terminal, and stop without one"
    assert "docker.sock" not in " ".join(argv) and "--privileged" not in argv


def test_the_key_is_taken_from_a_file_and_never_written_on_the_command_line(
    tree: Path, keys_dir: Path
) -> None:
    calls: list[list[str]] = []
    seen: dict[str, Any] = {}
    request = parse(
        {
            "script": "install.sh",
            "stdin_from": "apikey.txt",
            "env_from": {"PORTAL_KEY": "apikey.txt"},
        },
        tree,
        KEYS,
    )

    run(
        _runner(calls, seen=seen),
        tree=tree,
        keys_dir=keys_dir,
        project_id="acme-1",
        request=request,
        secrets=[KEY_VALUE],
        log=None,
        limits=("2g", 2.0),
    )

    argv = next(call for call in calls if call[:2] == ["docker", "run"])
    assert KEY_VALUE not in " ".join(argv), "a command line is visible to whatever else runs"
    assert _after(argv, "-e") == "STRIX_STDIN=/keys/apikey.txt"
    path, content, mode = seen["--env-file"]
    assert content == f"PORTAL_KEY={KEY_VALUE}"
    assert mode == 0o600
    assert not Path(path).exists(), "gone as soon as the run is over"


def test_nothing_the_agent_named_is_run_through_a_shell(tree: Path, keys_dir: Path) -> None:
    calls: list[list[str]] = []
    request = parse({"script": "install.sh", "args": ["--tag", "a;rm -rf /", "$(id)"]}, tree, KEYS)

    run(
        _runner(calls),
        tree=tree,
        keys_dir=keys_dir,
        project_id="acme-1",
        request=request,
        secrets=[],
        log=None,
        limits=("2g", 2.0),
    )

    argv = next(call for call in calls if call[:2] == ["docker", "run"])
    at = argv.index(FETCH_IMAGE)
    assert argv[at + 1 : at + 4] == ["bash", "-c", lab_fetch.WRAPPER]
    # The wrapper quotes both: the arguments arrive as they are, split on nothing.
    assert '"$0" "$@"' in lab_fetch.WRAPPER
    assert argv[at + 4 :] == ["install.sh", "install.sh", "--tag", "a;rm -rf /", "$(id)"]


def test_key_files_are_put_where_the_installer_expects_them(tree: Path, keys_dir: Path) -> None:
    request = parse({"script": "install.sh", "copy": {"licence.keys": "conf/keys"}}, tree, KEYS)

    run(
        _runner([]),
        tree=tree,
        keys_dir=keys_dir,
        project_id="acme-1",
        request=request,
        secrets=[LICENSE.strip()],
        log=None,
        limits=("2g", 2.0),
    )

    placed = tree / "conf" / "keys" / "licence.keys"
    assert placed.read_text(encoding="utf-8") == LICENSE
    assert stat.S_IMODE(placed.stat().st_mode) == 0o600


def test_a_key_that_cannot_be_one_environment_variable_is_said_to_be_so(
    tree: Path, keys_dir: Path
) -> None:
    (keys_dir / "pem.txt").write_text("-----BEGIN-----\nabc\n-----END-----\n", encoding="utf-8")
    keys = KEYS | {"pem.txt"}
    request = parse({"script": "install.sh", "env_from": {"TLS_CERT": "pem.txt"}}, tree, keys)

    with pytest.raises(lab_fetch.LabError, match="more than one line"):
        run(
            _runner([]),
            tree=tree,
            keys_dir=keys_dir,
            project_id="acme-1",
            request=request,
            secrets=[],
            log=None,
            limits=("2g", 2.0),
        )


# -- what comes back -----------------------------------------------------------------


def test_what_the_installer_printed_is_given_back_without_the_key(
    tree: Path, keys_dir: Path, tmp_path: Path
) -> None:
    log = tmp_path / "fetch.log"
    noisy = (
        f"Valid Portal API key entered: {KEY_VALUE}\r\n\x1b[32mFiles downloaded\x1b(B\r\n"
        "docker (not run): compose up -d\n"
        + "x" * 9000
        + f"\n{LICENSE.strip()}\n=== INSTALLED ===\n"
    )
    request = parse({"script": "install.sh", "stdin_from": "apikey.txt"}, tree, KEYS)

    outcome = run(
        _runner([], noisy),
        tree=tree,
        keys_dir=keys_dir,
        project_id="acme-1",
        request=request,
        secrets=[KEY_VALUE, LICENSE.strip()],
        log=log,
        limits=("2g", 2.0),
    )

    assert outcome.ok() and outcome.seconds >= 0
    assert KEY_VALUE not in outcome.output and LICENSE.strip() not in outcome.output
    assert "[key material]" in outcome.output
    assert "=== INSTALLED ===" in outcome.output, "the end is what says how it went"
    assert (
        "\r" not in outcome.output and "\x1b" not in outcome.output and "(B" not in outcome.output
    )
    assert len(outcome.output) <= lab_fetch.OUTPUT_CHARS + len("[key material]")
    # The log on disk is cleaned the same way: the page shows it.
    assert KEY_VALUE not in log.read_text(encoding="utf-8")


def test_a_container_that_did_not_finish_is_taken_away(tree: Path, keys_dir: Path) -> None:
    calls: list[list[str]] = []
    request = parse({"script": "install.sh"}, tree, KEYS)

    outcome = run(
        _runner(calls, "", code=124),
        tree=tree,
        keys_dir=keys_dir,
        project_id="acme-1",
        request=request,
        secrets=[],
        log=None,
        limits=("2g", 2.0),
    )

    assert not outcome.ok() and outcome.code == 124
    assert ["docker", "rm", "-f", "strix-fetch-acme-1"] in calls


def test_a_container_is_left_to_leave_on_its_own_when_it_ran_to_the_end(
    tree: Path, keys_dir: Path
) -> None:
    calls: list[list[str]] = []
    request = parse({"script": "install.sh"}, tree, KEYS)

    run(
        _runner(calls, "", code=1),
        tree=tree,
        keys_dir=keys_dir,
        project_id="acme-1",
        request=request,
        secrets=[],
        log=None,
        limits=("2g", 2.0),
    )

    assert not [call for call in calls if call[:2] == ["docker", "rm"]]


# -- the image ------------------------------------------------------------------------


def test_the_image_is_built_once_from_a_pinned_base(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(argv: list[str], _timeout: int, _env: Any, _log: Any, _cancel: Any = None) -> Any:
        calls.append(list(argv))
        if argv[:3] == ["docker", "image", "inspect"] and not (tmp_path / "built").exists():
            return 1, ""
        if argv[:2] == ["docker", "build"]:
            (tmp_path / "built").touch()
        return 0, ""

    context = tmp_path / "fetch"

    assert ensure_image(runner, context) is True
    assert ensure_image(runner, context) is False

    build = next(call for call in calls if call[:2] == ["docker", "build"])
    assert build[-1] == str(context) and FETCH_IMAGE in build
    dockerfile = (context / "Dockerfile").read_text(encoding="utf-8")
    assert dockerfile.startswith(f"FROM {lab_fetch.FETCH_BASE}")
    assert "@sha256:" in lab_fetch.FETCH_BASE, (
        "pinned: a vendor's installer does not change under it"
    )
    for tool in ("curl", "unzip", "jq", "openssl", "sudo"):
        assert tool in dockerfile
    stand_in = (context / "docker").read_text(encoding="utf-8")
    assert stand_in.startswith("#!/bin/sh")
    assert "nothing was run here" in stand_in


def test_the_image_failing_to_build_is_said_not_thrown_away(tmp_path: Path) -> None:
    def runner(argv: list[str], _timeout: int, _env: Any, _log: Any, _cancel: Any = None) -> Any:
        return (1, "") if argv[:3] == ["docker", "image", "inspect"] else (1, "no space left")

    with pytest.raises(lab_fetch.LabError, match="no space left"):
        ensure_image(runner, tmp_path / "fetch")


def test_two_fetches_at_once_do_not_build_it_twice(tmp_path: Path) -> None:
    calls: list[list[str]] = []
    gate = threading.Event()
    built = 0

    def runner(argv: list[str], _timeout: int, _env: Any, _log: Any, _cancel: Any = None) -> Any:
        nonlocal built
        calls.append(list(argv))
        if argv[:2] == ["docker", "build"]:
            gate.wait(5)
            built += 1
        return (0, "") if built or argv[:2] == ["docker", "build"] else (1, "")

    threads = [
        threading.Thread(target=ensure_image, args=(runner, tmp_path / "fetch")) for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    gate.set()
    for thread in threads:
        thread.join(10)

    assert built == 1
