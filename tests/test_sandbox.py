"""Files and shells inside a scan's sandbox: the parts that keep it contained.

Docker is not available in CI, so what runs here is everything that decides
*whether* a command is allowed and *what* it would be -- path confinement, run
name validation, binary detection, scrollback accounting. The commands
themselves are exercised against a real container by hand.
"""

from __future__ import annotations

import fcntl
import os
import struct
import termios
import threading
from typing import Any

import pytest

from strix.interface.web import sandbox


# -- path confinement ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("", "/workspace"),
        ("/workspace", "/workspace"),
        ("/workspace/notes", "/workspace/notes"),
        ("notes/x.log", "/workspace/notes/x.log"),
        ("/workspace/a/../b", "/workspace/b"),
        ("/workspace/./deep/./file", "/workspace/deep/file"),
    ],
)
def test_paths_inside_the_workspace_resolve(given: str, expected: str) -> None:
    assert sandbox.safe_path(given) == expected


@pytest.mark.parametrize(
    "given",
    [
        "/etc/passwd",
        "/workspace/../etc/shadow",
        "../../root/.ssh/id_rsa",
        "/workspacex/sneaky",
        "/",
        "/workspace/../../",
    ],
)
def test_paths_outside_the_workspace_are_refused(given: str) -> None:
    """A prefix check alone would let /workspacex through; this normalises first."""
    with pytest.raises(ValueError, match="outside the workspace"):
        sandbox.safe_path(given)


# -- which container, if any ---------------------------------------------------------


@pytest.mark.parametrize(
    "run",
    ["../../etc", "scan; rm -rf /", "scan name", "", "-rf", "a" * 200, "scan\nother"],
)
def test_a_run_name_that_is_not_a_run_name_never_reaches_docker(
    run: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(*_a: Any, **_k: Any) -> bytes:
        raise AssertionError("docker must not be invoked for a bad run name")

    monkeypatch.setattr(sandbox, "_run", never)
    with pytest.raises(sandbox.SandboxUnavailableError, match="unknown run"):
        sandbox.container_for(run)


def test_a_run_with_no_container_says_so_rather_than_guessing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox, "docker_available", lambda: True)
    monkeypatch.setattr(sandbox, "_run", lambda *_a, **_k: b"\n")
    with pytest.raises(sandbox.SandboxUnavailableError, match="no sandbox running"):
        sandbox.container_for("scan-1")


def test_the_run_is_passed_to_docker_as_a_label_filter_not_as_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def fake(argv: list[str], **_k: Any) -> bytes:
        seen["argv"] = argv
        return b"abc123\n"

    monkeypatch.setattr(sandbox, "docker_available", lambda: True)
    monkeypatch.setattr(sandbox, "_run", fake)
    assert sandbox.container_for("scan-7") == "abc123"

    argv = seen["argv"]
    assert argv[:2] == ["docker", "ps"]
    assert f"label={sandbox.LABEL}=scan-7" in argv
    # Only running containers, and never a shell.
    assert "status=running" in argv
    assert not any(part in {"sh", "-c"} for part in argv)


def test_docker_missing_is_reported_not_crashed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox, "docker_available", lambda: False)
    with pytest.raises(sandbox.SandboxUnavailableError, match="Docker is not available"):
        sandbox.container_for("scan-1")


# -- reading files -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "binary"),
    [
        (b"", False),
        (b"hello\n", False),
        ("héllo wörld — fine\n".encode(), False),
        (b"ab\x00cd", True),
        (b"\x89PNG\r\n\x1a\n", True),
        (b"\x1f\x8b\x08\x00", True),
        (bytes([0xFF, 0xFE, 0x9A, 0x07]), True),
    ],
)
def test_binary_is_recognised_before_it_is_rendered(raw: bytes, binary: bool) -> None:
    """Mojibake in a file reader is worse than saying 'this one is binary'."""
    assert sandbox._is_binary(raw, truncated=False) is binary


def test_a_character_cut_in_half_by_the_size_cap_is_not_called_binary() -> None:
    cut = ("x" * 20 + "é").encode()[:-1]
    assert sandbox._is_binary(cut, truncated=True) is False
    # The same bytes from a file that was NOT truncated really are malformed.
    assert sandbox._is_binary(cut, truncated=False) is True


def test_the_listing_argv_asks_for_one_level_and_a_portable_format(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def fake(argv: list[str], **_k: Any) -> bytes:
        seen["argv"] = argv
        return b"directory|4096|1700000000|/workspace/notes\n"

    monkeypatch.setattr(sandbox, "container_for", lambda _run: "c1")
    monkeypatch.setattr(sandbox, "_run", fake)
    listing = sandbox.list_files("scan-1", "/workspace")

    assert "-maxdepth" in seen["argv"] and "1" in seen["argv"]
    # `stat -c` is read by both GNU coreutils and busybox; `find -printf` is not.
    assert "stat" in seen["argv"]
    assert "-printf" not in seen["argv"]
    assert listing["entries"] == [
        {
            "name": "notes",
            "path": "/workspace/notes",
            "dir": True,
            "size": 4096,
            "mtime": 1700000000.0,
        }
    ]
    assert listing["parent"] is None


def test_a_filename_containing_the_separator_still_parses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sandbox, "container_for", lambda _run: "c1")
    monkeypatch.setattr(
        sandbox,
        "_run",
        lambda *_a, **_k: b"regular file|12|1700000000|/workspace/od|d|name.txt\n",
    )
    entries = sandbox.list_files("scan-1")["entries"]
    assert entries[0]["name"] == "od|d|name.txt"
    assert entries[0]["dir"] is False


def test_folders_are_listed_before_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox, "container_for", lambda _run: "c1")
    monkeypatch.setattr(
        sandbox,
        "_run",
        lambda *_a, **_k: (
            b"regular file|1|1|/workspace/zeta.txt\n"
            b"directory|1|1|/workspace/Middle\n"
            b"regular file|1|1|/workspace/alpha.txt\n"
        ),
    )
    names = [e["name"] for e in sandbox.list_files("scan-1")["entries"]]
    assert names == ["Middle", "alpha.txt", "zeta.txt"]


def test_a_subfolder_knows_its_parent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox, "container_for", lambda _run: "c1")
    monkeypatch.setattr(sandbox, "_run", lambda *_a, **_k: b"")
    assert sandbox.list_files("scan-1", "/workspace/a/b")["parent"] == "/workspace/a"


# -- scrollback ----------------------------------------------------------------------


class _FakeShell(sandbox.Shell):
    """A Shell without a container behind it, to test the buffer arithmetic."""

    def __init__(self) -> None:
        # Deliberately does not call super().__init__: there is no container.
        self.id = "s1"
        self.buffer = bytearray()
        self.dropped = 0
        self.touched = 0.0
        self._lock = threading.Lock()

    def alive(self) -> bool:
        return True

    def feed(self, data: bytes) -> None:
        self.buffer.extend(data)
        if len(self.buffer) > sandbox.SCROLLBACK_BYTES:
            cut = len(self.buffer) - sandbox.SCROLLBACK_BYTES
            del self.buffer[:cut]
            self.dropped += cut


def test_a_reader_only_gets_what_it_has_not_seen() -> None:
    shell = _FakeShell()
    shell.feed(b"hello ")
    first = shell.read(0)
    assert first["data"] == "hello "
    assert first["offset"] == 6

    shell.feed(b"world")
    second = shell.read(first["offset"])
    assert second["data"] == "world"
    assert second["offset"] == 11

    # Asking again from the same place returns nothing, not a repeat.
    assert shell.read(second["offset"])["data"] == ""


def test_offsets_keep_rising_once_the_scrollback_has_wrapped() -> None:
    """A long-running command must not make the client re-read from zero."""
    shell = _FakeShell()
    shell.feed(b"a" * (sandbox.SCROLLBACK_BYTES + 5_000))
    chunk = shell.read(0)
    assert shell.dropped == 5_000
    assert chunk["offset"] == sandbox.SCROLLBACK_BYTES + 5_000
    # The oldest bytes are gone, so the client gets the window that is left
    # rather than an error or a wrong slice.
    assert len(chunk["data"]) == sandbox.SCROLLBACK_BYTES

    shell.feed(b"tail")
    assert shell.read(chunk["offset"])["data"] == "tail"


def test_the_pty_is_told_the_window_size() -> None:
    """A shell that thinks it is 80x24 wraps everything in the wrong place."""
    shell = sandbox.Shell.__new__(sandbox.Shell)
    master, slave = os.openpty()
    shell._master = master
    shell.touched = 0.0
    try:
        shell.resize(48, 203)
        packed = fcntl.ioctl(slave, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
        rows, cols, _, _ = struct.unpack("HHHH", packed)
        assert (rows, cols) == (48, 203)
    finally:
        os.close(master)
        os.close(slave)


@pytest.mark.parametrize(
    ("asked", "expected"),
    [
        ((0, 0), (1, 1)),  # a window with no size is still a window
        ((-5, -5), (1, 1)),
        ((9999, 9999), (sandbox.MAX_ROWS, sandbox.MAX_COLS)),
    ],
)
def test_a_window_size_that_is_a_bad_number_is_clamped(
    asked: tuple[int, int], expected: tuple[int, int]
) -> None:
    shell = sandbox.Shell.__new__(sandbox.Shell)
    master, slave = os.openpty()
    shell._master = master
    shell.touched = 0.0
    try:
        shell.resize(*asked)
        packed = fcntl.ioctl(slave, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
        rows, cols, _, _ = struct.unpack("HHHH", packed)
        assert (rows, cols) == expected
    finally:
        os.close(master)
        os.close(slave)
