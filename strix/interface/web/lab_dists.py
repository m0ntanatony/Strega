"""Vendor distributions: the software as it is actually shipped.

A vendor build does not always come as an image. Far more often it is a file
on a download page -- a ``.tar.gz`` of an application server, a ``.zip`` with
an installer and a WAR inside, the thing you are licensed to run and not to
read -- or only an installer script and a key for the vendor's own repository.
This module takes the archives among them and turns one into a lab version:
unpacked into the slot's directory, where the deploy machinery and the AI setup
both already know how to work. Any other file is put into the slot as it is
(:meth:`strix.interface.web.lab_projects.Projects._product_tree`).

Archives here are untrusted input. They are vendor files, but a vendor file
is still a file: unpacking one carelessly writes wherever the archive says,
and the lab unpacks it as the service user. Everything below is written on
the assumption that the archive is hostile.
"""

from __future__ import annotations

import hashlib
import shutil
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Iterator


class DistError(Exception):
    """An archive the lab will not unpack."""


#: What a distribution may arrive as. ``.jar`` and ``.war`` are zip files and
#: are common for the Java software this is mostly aimed at.
SUFFIXES = (
    ".zip",
    ".jar",
    ".war",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
)

#: A decompression bomb is a small file that unpacks to a very large one, so
#: the limit that matters is on what comes out, not on what arrived.
MAX_UNPACKED_BYTES = 24 * 1024 * 1024 * 1024
MAX_MEMBERS = 400_000
#: Read and hash in chunks: these files run to gigabytes.
_CHUNK = 1024 * 1024


def is_archive(name: str) -> bool:
    """Whether this file unpacks into a tree, as opposed to being one file of it."""
    return name.lower().endswith(SUFFIXES)


def archive_kind(name: str) -> str:
    """``zip`` or ``tar`` for a name the lab can unpack; raises otherwise."""
    if not is_archive(name):
        raise DistError(
            "The lab unpacks .zip, .jar, .war, .tar and .tar.gz/.bz2/.xz archives."
        )
    return "zip" if name.lower().endswith((".zip", ".jar", ".war")) else "tar"


def safe_name(raw: str) -> str:
    """The archive's own file name, with any path the sender put in it gone."""
    name = PurePosixPath(str(raw or "").replace("\\", "/")).name.strip()
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '/:*?"<>|')
    if not name or name.startswith("."):
        raise DistError("Give the file a name, such as confluence-8.5.4.tar.gz.")
    return name[:120]


def digest(path: Path) -> str:
    """A version id for the file's contents.

    Content-addressed on purpose: the same distribution uploaded twice is the
    same version, and a file that was swapped under the same name is not.
    """
    sha = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            sha.update(chunk)
    # Everything downstream wants something commit-shaped.
    return sha.hexdigest()[:40]


def _within(root: Path, target: Path) -> bool:
    try:
        target.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def _zip_members(archive: zipfile.ZipFile) -> Iterator[zipfile.ZipInfo]:
    total = 0
    for index, info in enumerate(archive.infolist()):
        if index >= MAX_MEMBERS:
            raise DistError(f"The archive holds more than {MAX_MEMBERS} files.")
        name = info.filename.replace("\\", "/")
        if name.startswith("/") or ".." in Path(name).parts or ":" in name[:2]:
            raise DistError(f"The archive writes outside its own folder ({name!r}).")
        # The high half of external_attr is st_mode on unix-made zips.
        mode = info.external_attr >> 16
        if mode and (mode & 0o170000) == 0o120000:
            raise DistError(f"The archive holds a symlink ({name!r}); the lab will not unpack it.")
        total += info.file_size
        if total > MAX_UNPACKED_BYTES:
            raise DistError("The archive unpacks to more than the lab allows.")
        yield info


def _unpack_zip(archive: Path, into: Path) -> None:
    with zipfile.ZipFile(archive) as zf:
        for info in _zip_members(zf):
            target = into / info.filename
            if not _within(into, target):
                raise DistError(f"The archive writes outside its own folder ({info.filename!r}).")
            zf.extract(info, into)


def _unpack_tar(archive: Path, into: Path) -> None:
    with tarfile.open(archive) as tf:
        total = 0
        for count, member in enumerate(tf, start=1):
            if count > MAX_MEMBERS:
                raise DistError(f"The archive holds more than {MAX_MEMBERS} files.")
            total += member.size
            if total > MAX_UNPACKED_BYTES:
                raise DistError("The archive unpacks to more than the lab allows.")
        tf.extraction_filter = tarfile.data_filter
        with tarfile.open(archive) as again:
            # ``data`` refuses absolute paths, parent escapes, links pointing
            # out of the tree, devices and setuid bits -- the whole family.
            again.extractall(into, filter="data")


def _strip_single_root(into: Path) -> None:
    """``tar xf confluence-8.5.4.tar.gz`` makes one folder; drop it.

    Nearly every vendor archive wraps everything in a directory named after
    the version. Keeping it would mean every compose file and every path the
    AI setup writes has to know that name.
    """
    entries = list(into.iterdir())
    if len(entries) != 1 or not entries[0].is_dir():
        return
    inner = entries[0]
    holding = into.parent / (into.name + ".lift")
    inner.rename(holding)
    into.rmdir()
    holding.rename(into)


def unpack(archive: Path, into: Path) -> None:
    """Unpack ``archive`` into an empty ``into``, or leave nothing behind."""
    kind = archive_kind(archive.name)
    if into.exists():
        shutil.rmtree(into)
    into.mkdir(parents=True)
    try:
        if kind == "zip":
            _unpack_zip(archive, into)
        else:
            _unpack_tar(archive, into)
        _strip_single_root(into)
    except Exception:
        shutil.rmtree(into, ignore_errors=True)
        raise
