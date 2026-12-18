"""A run's ``/workspace`` kept in a Docker volume of its own.

A scan that stops and is resumed runs in a new process, which brings up a new
sandbox container; the old one is deleted when its process exits. Without a
volume everything the agents wrote in ``/workspace`` goes with it. With
``STRIX_SANDBOX_KEEP_WORKSPACE=1`` and a run id (``STRIX_RUN_ID``) the
workspace is a named volume instead, so the next container of the same run
mounts the same files. The volume stays until the run is deleted.
"""

from __future__ import annotations

import os
import re


KEEP_ENV = "STRIX_SANDBOX_KEEP_WORKSPACE"
LABEL = "strix-workspace-of"


def volume_name(run_id: str) -> str:
    """The volume holding ``run_id``'s workspace (Docker's name rules applied)."""
    return "strix-workspace-" + re.sub(r"[^A-Za-z0-9_.-]", "-", run_id)


def kept_volume() -> str | None:
    """This scan's workspace volume, or None when the workspace is not kept."""
    run_id = os.environ.get("STRIX_RUN_ID", "").strip()
    if os.environ.get(KEEP_ENV, "").strip() != "1" or not run_id:
        return None
    return volume_name(run_id)


def is_kept() -> bool:
    return kept_volume() is not None
