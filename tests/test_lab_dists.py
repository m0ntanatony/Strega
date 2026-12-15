"""Unpacking a vendor's distribution, which is an untrusted file."""

from __future__ import annotations

import io
import tarfile
import zipfile
from typing import TYPE_CHECKING

import pytest

from strix.interface.web.lab_dists import (
    DistError,
    archive_kind,
    digest,
    safe_name,
    unpack,
)


if TYPE_CHECKING:
    from pathlib import Path


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


def _tar(path: Path, members: dict[str, bytes], mode: str = "w:gz") -> Path:
    with tarfile.open(path, mode) as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


# -- what the lab will take ----------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("confluence-8.5.4.tar.gz", "tar"),
        ("app.tgz", "tar"),
        ("app.tar.bz2", "tar"),
        ("app.tar.xz", "tar"),
        ("app.tar", "tar"),
        ("nexus-3.zip", "zip"),
        ("ROOT.war", "zip"),
        ("tool.jar", "zip"),
    ],
)
def test_the_formats_a_vendor_actually_ships(name: str, kind: str) -> None:
    assert archive_kind(name) == kind


@pytest.mark.parametrize("name", ["app.rar", "app.7z", "setup.exe", "app.tar.gz.part", "readme"])
def test_anything_else_is_refused(name: str) -> None:
    with pytest.raises(DistError):
        archive_kind(name)


def test_a_name_is_only_a_name() -> None:
    """A file name arrives from the browser and is not to be trusted."""
    assert safe_name("../../etc/passwd.zip") == "passwd.zip"
    assert safe_name("C:\\Users\\me\\app.zip") == "app.zip"
    with pytest.raises(DistError):
        safe_name("")
    with pytest.raises(DistError):
        safe_name(".hidden")


def test_the_same_file_is_the_same_version(tmp_path: Path) -> None:
    one = _zip(tmp_path / "a.zip", {"app/run.sh": b"echo hi"})
    two = _zip(tmp_path / "b.zip", {"app/run.sh": b"echo hi"})
    other = _zip(tmp_path / "c.zip", {"app/run.sh": b"echo bye"})

    assert digest(one) == digest(two)
    assert digest(one) != digest(other)
    assert len(digest(one)) == 40, "it stands in for a commit id"


# -- unpacking -----------------------------------------------------------------------


def test_a_tarball_becomes_the_slot_contents(tmp_path: Path) -> None:
    archive = _tar(
        tmp_path / "confluence-8.5.4.tar.gz",
        {"confluence-8.5.4/bin/start.sh": b"#!/bin/sh\n", "confluence-8.5.4/README": b"hi\n"},
    )
    into = tmp_path / "slot"

    unpack(archive, into)

    # The version folder every vendor wraps things in is gone: the compose
    # file and the AI setup should not have to know its name.
    assert (into / "bin" / "start.sh").read_bytes() == b"#!/bin/sh\n"
    assert (into / "README").exists()


def test_a_zip_with_several_roots_is_left_as_it_is(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "nexus.zip", {"bin/run": b"x", "docs/readme": b"y"})
    into = tmp_path / "slot"

    unpack(archive, into)

    assert (into / "bin" / "run").exists()
    assert (into / "docs" / "readme").exists()


def test_unpacking_twice_does_not_pile_up(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "a.zip", {"app/run": b"x"})
    into = tmp_path / "slot"

    unpack(archive, into)
    (into / "left-over").write_text("from last time")
    unpack(archive, into)

    assert not (into / "left-over").exists()


# -- hostile archives ----------------------------------------------------------------


def test_a_zip_that_writes_outside_its_folder_is_refused(tmp_path: Path) -> None:
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../../escaped.txt", b"owned")
    into = tmp_path / "slot"

    with pytest.raises(DistError, match="outside"):
        unpack(archive, into)

    assert not (tmp_path.parent / "escaped.txt").exists()
    assert not into.exists(), "a refused archive leaves nothing behind"


def test_an_absolute_path_in_a_zip_is_refused(tmp_path: Path) -> None:
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("/etc/cron.d/owned", b"* * * * * root sh")

    with pytest.raises(DistError, match="outside"):
        unpack(archive, tmp_path / "slot")


def test_a_symlink_in_a_zip_is_refused(tmp_path: Path) -> None:
    """A link to /etc and a later write through it is the classic one."""
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        info = zipfile.ZipInfo("etc")
        info.external_attr = (0o120777 << 16) | 0o600
        zf.writestr(info, b"/etc")

    with pytest.raises(DistError, match="symlink"):
        unpack(archive, tmp_path / "slot")


def test_a_tar_that_escapes_is_refused(tmp_path: Path) -> None:
    archive = tmp_path / "evil.tar"
    with tarfile.open(archive, "w") as tf:
        info = tarfile.TarInfo("../escaped.txt")
        info.size = 5
        tf.addfile(info, io.BytesIO(b"owned"))

    with pytest.raises((DistError, tarfile.TarError, OSError)):
        unpack(archive, tmp_path / "slot")

    assert not (tmp_path.parent / "escaped.txt").exists()


def test_a_tar_symlink_out_of_the_tree_is_refused(tmp_path: Path) -> None:
    archive = tmp_path / "evil.tar"
    with tarfile.open(archive, "w") as tf:
        info = tarfile.TarInfo("passwd")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)

    with pytest.raises((DistError, tarfile.TarError, OSError)):
        unpack(archive, tmp_path / "slot")


def test_an_archive_that_unpacks_to_far_too_much_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The small file that becomes a full disk."""
    monkeypatch.setattr("strix.interface.web.lab_dists.MAX_UNPACKED_BYTES", 1000)
    archive = _zip(tmp_path / "bomb.zip", {"big": b"\0" * 5000})

    with pytest.raises(DistError, match="more than the lab allows"):
        unpack(archive, tmp_path / "slot")


def test_an_archive_with_far_too_many_files_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("strix.interface.web.lab_dists.MAX_MEMBERS", 3)
    archive = _zip(tmp_path / "many.zip", {f"f{i}": b"x" for i in range(10)})

    with pytest.raises(DistError, match="more than"):
        unpack(archive, tmp_path / "slot")


def test_the_same_limits_apply_to_tarballs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("strix.interface.web.lab_dists.MAX_UNPACKED_BYTES", 1000)
    archive = _tar(tmp_path / "bomb.tar.gz", {"big": b"\0" * 5000})

    with pytest.raises(DistError, match="more than the lab allows"):
        unpack(archive, tmp_path / "slot")
