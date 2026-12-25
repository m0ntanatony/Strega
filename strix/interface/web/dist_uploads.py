"""Getting a large vendor distribution onto the server.

Archives run to many gigabytes, so the browser sends them in pieces, several
at once, in any order:

- ``begin`` agrees the upload before a byte is sent: the project takes this
  kind of archive, it fits under the size cap, and the disk has room. The
  room is then reserved (``posix_fallocate``), so a long upload cannot run
  the disk out half-way.
- Each piece is written at its own offset, so pieces travel in parallel and a
  piece sent twice simply overwrites itself. The pieces received are kept in
  a small record beside the file, which is also what lets an upload resume
  after a dropped connection, a reload, or a server restart: the browser asks
  which pieces are there and sends only the rest.
- When the last piece lands, the file is checked and taken in as a version
  in the background (hashing tens of gigabytes takes a while); the browser
  polls ``status`` until it is done.

Files copied onto the server another way (``scp``, ``rsync --partial``) go
into ``<data>/inbox/`` and are imported from there, which is the fastest way
for the largest archives: no browser in the path at all.
"""

from __future__ import annotations

import contextlib
import errno
import json
import logging
import os
import re
import secrets
import threading
import time
from typing import TYPE_CHECKING, Any

from strix.interface.web.lab_projects import LabError, disk_free, min_free_bytes


if TYPE_CHECKING:
    from io import BufferedIOBase
    from pathlib import Path

    from strix.interface.web.lab_projects import Projects

logger = logging.getLogger(__name__)

PIECE_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_GB = 64
#: An upload nobody touched for this long is removed with its reserved space.
STALE_SECONDS = 3 * 24 * 3600
#: A finished upload's record is kept this long for the browser to read.
DONE_SECONDS = 3600
_TOKEN = re.compile(r"^[0-9a-f]{16}$")
_INBOX_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$")
_READ_BYTES = 4 * 1024 * 1024


class UploadError(Exception):
    """An upload step refused, with the HTTP status that says how."""

    def __init__(self, message: str, status: int = 409) -> None:
        super().__init__(message)
        self.status = status


def max_bytes() -> int:
    try:
        gigabytes = float(os.environ.get("STRIX_LAB_MAX_DIST_GB", DEFAULT_MAX_GB))
    except ValueError:
        gigabytes = DEFAULT_MAX_GB
    return int(max(gigabytes, 1) * 1024**3)


class Uploads:
    def __init__(self, projects: Projects, data_dir: Path) -> None:
        self.projects = projects
        self.inbox_dir = data_dir / "inbox"
        self._lock = threading.Lock()

    # -- files ---------------------------------------------------------------------

    def _paths(self, project_id: str, token: str) -> tuple[Path, Path]:
        if not _TOKEN.match(token):
            raise UploadError("Not an upload.", 400)
        folder = self.projects.dists_dir(project_id)
        return folder / f".incoming-{token}", folder / f".upload-{token}.json"

    def _read(self, record_path: Path) -> dict[str, Any]:
        try:
            data = json.loads(record_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise UploadError("This upload expired or was cancelled; start it again.", 410) from exc
        if not isinstance(data, dict):
            raise UploadError("This upload's record is damaged; start it again.", 410)
        return data

    @staticmethod
    def _write(record_path: Path, record: dict[str, Any]) -> None:
        temp = record_path.with_suffix(".tmp")
        temp.write_text(json.dumps(record), encoding="utf-8")
        temp.replace(record_path)

    def sweep(self, folder: Path) -> None:
        """Remove uploads nobody finished, and old records of finished ones."""
        now = time.time()
        for record_path in folder.glob(".upload-*.json"):
            with contextlib.suppress(OSError, ValueError):
                age = now - record_path.stat().st_mtime
                state = json.loads(record_path.read_text(encoding="utf-8")).get("state")
                finished = state in {"done", "failed"}
                if age > STALE_SECONDS or (finished and age > DONE_SECONDS):
                    token = record_path.name[len(".upload-") : -len(".json")]
                    (folder / f".incoming-{token}").unlink(missing_ok=True)
                    record_path.unlink()
        for orphan in folder.glob(".incoming-*"):
            token = orphan.name[len(".incoming-") :]
            with contextlib.suppress(OSError):
                if (
                    not (folder / f".upload-{token}.json").exists()
                    and now - orphan.stat().st_mtime > STALE_SECONDS
                ):
                    orphan.unlink()

    # -- the browser's upload ------------------------------------------------------

    def begin(
        self, project_id: str, name: str, size: Any, *, version: str = "", note: str = ""
    ) -> dict[str, Any]:
        cap = max_bytes()
        if not isinstance(size, int) or size <= 0 or size > cap:
            raise UploadError(
                f"The file must be between 1 byte and {cap // 1024**3} GB "
                "(STRIX_LAB_MAX_DIST_GB raises the cap).",
                400,
            )
        try:
            clean = self.projects.check_dist(project_id, name, size)
        except LabError as exc:
            raise UploadError(str(exc)) from exc
        try:
            what = self.projects.described(version, note)
        except LabError as exc:
            # Refused before a byte is sent, as a request to fix rather than a conflict.
            raise UploadError(str(exc), 400) from exc
        folder = self.projects.dists_dir(project_id)
        self.sweep(folder)
        token = secrets.token_hex(8)
        incoming, record_path = self._paths(project_id, token)
        _reserve(incoming, size)
        record = {
            "project": project_id,
            "name": clean,
            "size": size,
            "piece": PIECE_BYTES,
            "pieces": -(-size // PIECE_BYTES),
            "have": [],
            "state": "receiving",
            "error": "",
            "started": time.time(),
            **what,
        }
        self._write(record_path, record)
        return {"ok": True, "upload": token, **_public(record)}

    def status(self, project_id: str, token: str) -> dict[str, Any]:
        _, record_path = self._paths(project_id, token)
        return {"ok": True, "upload": token, **_public(self._read(record_path))}

    def write_piece(
        self, project_id: str, token: str, index: int, length: int, source: BufferedIOBase
    ) -> dict[str, Any]:
        """Write piece ``index`` from ``source``; the last one starts the check."""
        incoming, record_path = self._paths(project_id, token)
        record = self._read(record_path)
        if record.get("state") != "receiving":
            return {"ok": True, "upload": token, **_public(record)}
        size, piece, pieces = int(record["size"]), int(record["piece"]), int(record["pieces"])
        if not 0 <= index < pieces:
            raise UploadError("No such piece.", 400)
        start = index * piece
        expected = min(piece, size - start)
        if length != expected:
            raise UploadError(f"Piece {index} must be {expected} bytes, not {length}.", 400)
        written = _copy_into(incoming, start, expected, source)
        if written != expected:
            raise UploadError("The piece was cut short.", 400)
        with self._lock:
            record = self._read(record_path)
            have = set(record.get("have") or [])
            have.add(index)
            record["have"] = sorted(have)
            complete = len(have) == pieces and record.get("state") == "receiving"
            if complete:
                record["state"] = "checking"
            self._write(record_path, record)
        if complete:
            self._finish_later(project_id, token, incoming, record_path)
        return {"ok": True, "upload": token, **_public(record)}

    def _finish_later(
        self, project_id: str, token: str, incoming: Path, record_path: Path
    ) -> None:
        def finish() -> None:
            record = self._read(record_path)
            try:
                dist = self.projects.adopt_dist(
                    project_id,
                    str(record["name"]),
                    incoming,
                    version=str(record.get("version") or ""),
                    note=str(record.get("note") or ""),
                )
            except Exception as exc:  # noqa: BLE001 - the browser is waiting to hear
                logger.warning("lab: upload %s could not be taken in: %s", token, exc)
                record.update(state="failed", error=str(exc)[:400])
            else:
                record.update(state="done", dist=dist)
            with self._lock:
                self._write(record_path, record)

        threading.Thread(target=finish, name=f"dist-{token}", daemon=True).start()

    # -- files copied onto the server -----------------------------------------------

    def inbox(self) -> dict[str, Any]:
        self.inbox_dir.mkdir(parents=True, exist_ok=True)
        files = []
        for path in sorted(self.inbox_dir.iterdir()):
            if path.is_file() and _INBOX_NAME.match(path.name) and not path.name.startswith("."):
                with contextlib.suppress(OSError):
                    stat = path.stat()
                    files.append({"name": path.name, "size": stat.st_size,
                                  "modified": stat.st_mtime})  # fmt: skip
        return {"dir": str(self.inbox_dir), "files": files}

    def import_file(
        self, project_id: str, file_name: str, *, version: str = "", note: str = ""
    ) -> dict[str, Any]:
        """Take a file from the inbox in as a version; checked in the background."""
        if not _INBOX_NAME.match(file_name) or file_name.startswith("."):
            raise UploadError("Pick a file from the inbox.", 400)
        source = self.inbox_dir / file_name
        if not source.is_file():
            raise UploadError(f"{file_name} is not in {self.inbox_dir} any more.", 404)
        try:
            clean = self.projects.check_dist(project_id, file_name)
            what = self.projects.described(version, note)
        except LabError as exc:
            raise UploadError(str(exc), 400) from exc
        folder = self.projects.dists_dir(project_id)
        self.sweep(folder)
        token = secrets.token_hex(8)
        incoming, record_path = self._paths(project_id, token)
        size = source.stat().st_size
        try:
            source.replace(incoming)  # same volume: instant, whatever the size
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise UploadError(f"Could not take {file_name} from the inbox: {exc}") from exc
            raise UploadError(
                "The inbox is on a different disk from the lab's data; "
                "copy the file into the data folder's inbox/ instead."
            ) from exc
        record = {
            "project": project_id,
            "name": clean,
            "size": size,
            "piece": size,
            "pieces": 1,
            "have": [0],
            "state": "checking",
            "error": "",
            "started": time.time(),
            **what,
        }
        self._write(record_path, record)
        self._finish_later(project_id, token, incoming, record_path)
        return {"ok": True, "upload": token, **_public(record)}


def _public(record: dict[str, Any]) -> dict[str, Any]:
    keys = ("name", "size", "piece", "pieces", "have", "state", "error", "dist", "version", "note")
    return {key: record[key] for key in keys if key in record}


def _reserve(path: Path, size: int) -> None:
    """Create the file at its full size, with the disk space set aside."""
    try:
        with path.open("wb") as handle:
            try:
                os.posix_fallocate(handle.fileno(), 0, size)
            except OSError as exc:
                if exc.errno == errno.ENOSPC:
                    raise
                handle.truncate(size)  # a filesystem without fallocate: sparse
    except OSError as exc:
        path.unlink(missing_ok=True)
        if exc.errno == errno.ENOSPC:
            free = disk_free(path.parent) / 1024**3
            raise UploadError(
                f"Not enough disk to hold the file ({free:.1f} GB free, "
                f"{size / 1024**3:.1f} GB needed plus {min_free_bytes() / 1024**3:.0f} GB "
                "kept free).",
                507,
            ) from exc
        raise UploadError(f"Could not set aside space for the upload: {exc}") from exc


def _copy_into(path: Path, start: int, length: int, source: BufferedIOBase) -> int:
    """Copy ``length`` bytes from ``source`` into ``path`` at ``start``."""
    buffer = bytearray(min(_READ_BYTES, length))
    view = memoryview(buffer)
    written = 0
    try:
        with path.open("r+b") as handle:
            handle.seek(start)
            while written < length:
                count = source.readinto(view[: min(len(buffer), length - written)])
                if not count:
                    break
                handle.write(view[:count])
                written += count
    except FileNotFoundError as exc:
        raise UploadError("This upload expired or was cancelled; start it again.", 410) from exc
    return written


__all__ = ["PIECE_BYTES", "UploadError", "Uploads", "max_bytes"]
