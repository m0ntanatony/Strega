"""Deployments that nobody is using, taken down again.

A deployment is a running copy of somebody else's software: a container or
two, a database beside it, a few gigabytes of checkout, and on this machine
every one of those is taken from the next scan. :meth:`Lab.on_scan_exit`
already frees what a finished run held, which covers the ordinary case.

What it cannot cover is everything else: a run that died without running its
exit hook, a server restarted mid-scan, a project whose ``auto_teardown`` the
operator turned off a month ago, an app deployed by hand from Setup and then
forgotten. Those sit there indefinitely, and an instance that mostly runs
while nobody is watching accumulates them.

So this sweeps. The rules it works by:

* **An app a run is using is never touched**, whatever its age.
* **An app the operator pinned is never touched** -- that is what pinning is
  for, and it is the only way to say "I am in the middle of looking at this".
* Anything else goes once it has been idle for :data:`IDLE_HOURS`.
* When the disk is nearly full the grace drops to :data:`PRESSED_MINUTES`,
  because at that point the choice is not between keeping an app and tidying
  up, it is between keeping an app and the next scan being able to run at all.

Nothing is ever started here. The lab brings up what a run needs when the run
is prepared, and bringing an app up on a guess would mean running somebody
else's code for no reason, which is the opposite of the point.
"""

from __future__ import annotations

import contextlib
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from strix.interface.web.lab_projects import LabError, disk_free, min_free_bytes, now_iso


if TYPE_CHECKING:
    from strix.interface.web.lab import Lab

logger = logging.getLogger(__name__)

#: How long an unused deployment is left alone. Long enough to come back from
#: lunch and find the app you were poking at still up.
IDLE_HOURS = 3.0
#: The grace when the disk is nearly full.
PRESSED_MINUTES = 15.0
#: The lab is pressed for room when free space is within this much of the
#: floor it already refuses to work below (``STRIX_LAB_MIN_FREE_GB``).
PRESSED_MARGIN = 1.5
#: A deployment stuck mid-deploy for longer than this never finished: the
#: process that was doing it is gone.
STUCK_HOURS = 1.0


@dataclass(frozen=True)
class Swept:
    """One deployment taken down, and why."""

    project: str
    project_name: str
    slot: str
    reason: str


@dataclass
class Sweep:
    """What one pass did, for the log and for the Overview."""

    at: str = field(default_factory=now_iso)
    taken_down: list[Swept] = field(default_factory=list)
    kept: int = 0
    failed: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "at": self.at,
            "taken_down": [
                {"project": s.project, "name": s.project_name, "slot": s.slot, "reason": s.reason}
                for s in self.taken_down
            ],
            "kept": self.kept,
            "failed": self.failed,
        }


def _parse(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    with contextlib.suppress(ValueError):
        moment = datetime.fromisoformat(raw)
        return moment if moment.tzinfo else moment.replace(tzinfo=UTC)
    return None


class Reaper:
    """Takes down lab deployments nobody is using any more."""

    def __init__(self, lab: Lab) -> None:
        self.lab = lab

    def sweep(self, *, now: datetime | None = None) -> Sweep:
        moment = now or datetime.now(UTC)
        pressed = self._pressed()
        grace = (
            timedelta(minutes=PRESSED_MINUTES) if pressed else timedelta(hours=IDLE_HOURS)
        )
        result = Sweep(at=moment.isoformat(timespec="seconds"))
        for project in self.lab.projects.all():
            self._sweep_project(project, moment, grace, result)
        if result.taken_down:
            logger.info(
                "lab reaper took down %d idle deployment(s)%s",
                len(result.taken_down),
                " (disk pressed)" if pressed else "",
            )
        return result

    def _sweep_project(
        self, project: dict[str, Any], now: datetime, grace: timedelta, result: Sweep
    ) -> None:
        project_id = str(project.get("id") or "")
        name = str(project.get("name") or project_id)
        for slot, deployment in (project.get("deployments") or {}).items():
            if not isinstance(deployment, dict):
                continue
            reason = self._verdict(project_id, str(slot), deployment, now, grace)
            if reason is None:
                result.kept += 1
                continue
            try:
                self.lab.deployer.teardown(project_id, str(slot))
            except (LabError, OSError) as exc:
                result.failed.append(f"{name}/{slot}: {exc}")
                logger.warning("lab reaper could not take down %s/%s: %s", name, slot, exc)
                continue
            result.taken_down.append(Swept(project_id, name, str(slot), reason))

    def _verdict(
        self,
        project_id: str,
        slot: str,
        deployment: dict[str, Any],
        now: datetime,
        grace: timedelta,
    ) -> str | None:
        """Why this deployment should go, or ``None`` to leave it alone."""
        state = str(deployment.get("state") or "")
        if state in {"", "down"}:
            return None
        # Whoever is using it decides, not the clock.
        if self.lab.slot_users(project_id, slot):
            return None
        if deployment.get("keep"):
            return None
        idle_for = self._idle_for(deployment, now)
        if state == "deploying":
            # Still being brought up is not idleness -- unless it has been
            # "still being brought up" for an hour, in which case whatever was
            # doing it is gone and the half-built thing is just occupying room.
            if idle_for < timedelta(hours=STUCK_HOURS):
                return None
            return "the deploy never finished"
        if idle_for < grace:
            return None
        hours = idle_for.total_seconds() / 3600
        if hours < 1:
            return f"idle for {int(idle_for.total_seconds() // 60)} minutes, and the disk is full"
        return f"idle for {hours:.0f}h with no run using it"

    @staticmethod
    def _idle_for(deployment: dict[str, Any], now: datetime) -> timedelta:
        """Since the last run that wanted it finished, or since it came up."""
        last = _parse(deployment.get("used_at")) or _parse(deployment.get("started_at"))
        if last is None:
            # No timestamp at all: a record from before this was written, or a
            # hand-edited one. Treat it as old rather than immortal.
            return timedelta(days=365)
        return max(timedelta(), now - last)

    def _pressed(self) -> bool:
        """Is the disk close enough to the floor that idleness is expensive?"""
        try:
            free = disk_free(self.lab.projects.trees_dir)
        except OSError:
            return False
        return free < min_free_bytes() * PRESSED_MARGIN
