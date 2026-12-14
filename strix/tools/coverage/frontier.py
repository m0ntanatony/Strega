"""The coverage frontier — the denominator a scan cannot choose for itself.

The ledger in :mod:`strix.tools.coverage.tools` records what an agent says it
reviewed. That answers "what did you look at", and the finish gate used to
check only that every row an agent wrote was closed. An agent could satisfy
it by writing few rows and closing them: closing a row costs one tool call,
testing a surface costs hundreds of requests, and the gradient pointed the
wrong way. A scan could then report an estate as clean having never held a
session cookie.

The frontier fixes the direction. Before the agents start, the runtime seeds
one cell per **surface x risk class x actor x vector** from the scan's own
targets and the accounts it was given. Cells begin ``untested``. Recording
coverage closes the matching cell; nothing else does. Skipping one requires a
waiver with a reason and an author, which is published with the report. So
the question at the end is not "did you close your rows" but "which of the
cells that exist are still untested", and the agent does not get to shrink
the list.

The ``actor`` dimension is the one that catches the common failure: testing
only what is reachable without logging in leaves every authenticated cell
sitting at ``untested``, where both the gate and the report can see it.

This is a reimplementation of the idea behind ARTEX's ``coverage_frontier``
table, written for this codebase's flat-file state.
"""

from __future__ import annotations

import hashlib
import json
import logging
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

#: Cell states. ``running`` is set when an agent claims a cell and is cleared
#: back to ``untested`` if it finishes without recording anything, so giving up
#: quietly returns the work to the pile instead of burying it.
UNTESTED = "untested"
RUNNING = "running"
TESTED = "tested"
WAIVED = "waived"
STATES: tuple[str, ...] = (UNTESTED, RUNNING, TESTED, WAIVED)

#: The classes worth a server-side hunt: remote code execution and the paths
#: that reach it. A scan may seed others, but this is the default because it
#: is what high-severity server-side work actually consists of.
SERVER_SIDE_CLASSES: tuple[str, ...] = (
    "rce",
    "sqli",
    "ssrf",
    "ssrf2rce",
    "lfi",
    "lfi2rce",
    "pt2rce",
    "deserialization",
)

#: The actor every target has, whether or not credentials were supplied.
ANONYMOUS = "anonymous"

#: Where a cell came from. ``seeded`` cells are the denominator the runtime
#: built from the scan's targets and accounts -- the scan owes these and a
#: blanket justification cannot clear them. ``observed`` cells appeared
#: because an agent tested ground nobody had predicted; those are the agent's
#: own account of its work and follow the ledger's rules.
SEEDED = "seeded"
OBSERVED = "observed"

#: Outcomes that close a cell as examined, and the one that waives it.
_CLOSING = frozenset({"reported", "no_issue_found", "ruled_out"})
_WAIVING = frozenset({"not_applicable"})

_lock = threading.RLock()
_cells: dict[str, dict[str, Any]] = {}
_path: Path | None = None


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def cell_id(surface: str, risk_area: str, actor: str, vector: str) -> str:
    """A stable id for a cell, so two agents naming it the same way collide."""
    key = "\x1f".join(
        part.strip().lower() for part in (surface, risk_area, actor or ANONYMOUS, vector)
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:10]


def hydrate_frontier_from_disk(state_dir: Path) -> None:
    global _path  # noqa: PLW0603
    _path = state_dir / "frontier.json"
    with _lock:
        _cells.clear()
        if not _path.exists():
            return
        try:
            data = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception("frontier.json at %s is unreadable; starting empty", _path)
            return
        if isinstance(data, dict):
            _cells.update(
                {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, dict)}
            )
            logger.info("frontier hydrated from %s (%d cell(s))", _path, len(_cells))


def _persist_locked() -> None:
    """Mirror to disk inside the lock, for the reason the ledger does."""
    path = _path
    if path is None:
        return
    try:
        payload = json.dumps(_cells, ensure_ascii=False, default=str)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(payload)
            tmp_path = Path(tmp.name)
        tmp_path.replace(path)
    except Exception:
        logger.exception("frontier persist to %s failed", path)


def surfaces_from_targets(targets: list[Any]) -> list[str]:
    """The reachable things a scan was pointed at.

    Only hosts and URLs: a repository is read, not attacked from an identity,
    so seeding cells for it would invent work nobody can close. A pure code
    audit therefore seeds nothing and the gate behaves as it did before.
    """
    found = []
    for target in targets or []:
        if not isinstance(target, dict):
            continue
        details = target.get("details") or {}
        value = ""
        if target.get("type") == "web_application":
            value = str(details.get("target_url") or "")
        elif target.get("type") == "ip_address":
            value = str(details.get("target_ip") or "")
        if value.strip():
            found.append(value.strip())
    return found


def seed(
    surfaces: list[str],
    *,
    actors: list[str] | None = None,
    risk_areas: tuple[str, ...] | list[str] = SERVER_SIDE_CLASSES,
    vector: str = "",
) -> int:
    """Create the cells a scan starts owing, without disturbing existing ones.

    Called once with the scan's targets, and again whenever the surface grows
    (a newly found host, a newly provisioned account). Seeding is additive by
    construction: an existing cell keeps its state, so re-seeding after a
    resume never erases work.
    """
    people = [a.strip() for a in (actors or [ANONYMOUS]) if a and a.strip()] or [ANONYMOUS]
    added = 0
    with _lock:
        for surface in [s.strip() for s in surfaces if s and s.strip()]:
            for risk_area in risk_areas:
                for actor in people:
                    identifier = cell_id(surface, risk_area, actor, vector)
                    if identifier in _cells:
                        continue
                    _cells[identifier] = {
                        "surface": surface,
                        "risk_area": risk_area,
                        "actor": actor,
                        "vector": vector,
                        "state": UNTESTED,
                        "evidence": "",
                        "waiver_reason": "",
                        "waived_by": "",
                        "entry_id": "",
                        "agent": "",
                        "origin": SEEDED,
                        "updated_at": _now(),
                    }
                    added += 1
        if added:
            _persist_locked()
    logger.info("frontier seeded with %d new cell(s)", added)
    return added


def claim(surface: str, risk_area: str, actor: str = ANONYMOUS, vector: str = "", *,
          agent: str = "") -> str:  # fmt: skip
    """Mark a cell as being worked on, so an abandoned claim is visible."""
    identifier = cell_id(surface, risk_area, actor, vector)
    with _lock:
        cell = _cells.get(identifier)
        if cell is None or cell["state"] in {TESTED, WAIVED}:
            return ""
        cell.update(state=RUNNING, agent=agent, updated_at=_now())
        _persist_locked()
    return identifier


def release(agent: str) -> int:
    """Return this agent's unrecorded claims to the pile.

    An agent that stops without recording what it found has not covered the
    cell, whatever it believes. Finishing is not the same as covering, so the
    cell goes back to ``untested`` and somebody else can pick it up. Without
    this, quitting quietly is indistinguishable from completing.
    """
    reopened = 0
    with _lock:
        for cell in _cells.values():
            if cell["state"] == RUNNING and cell.get("agent") == agent:
                cell.update(state=UNTESTED, agent="", updated_at=_now())
                reopened += 1
        if reopened:
            _persist_locked()
    if reopened:
        logger.info("frontier: %d cell(s) reopened after %s finished without them", reopened, agent)
    return reopened


def cover(
    surface: str,
    risk_area: str,
    *,
    actor: str = ANONYMOUS,
    vector: str = "",
    outcome: str,
    evidence: str = "",
    entry_id: str = "",
    agent: str = "",
) -> str:
    """Close the cell a coverage row speaks for, adding it if it is new ground.

    A surface nobody predicted is still covered once it has been tested, so an
    unknown cell is created closed rather than ignored -- the frontier should
    grow with what the scan learns, not only with what it was handed.
    """
    identifier = cell_id(surface, risk_area, actor, vector)
    if outcome in _WAIVING:
        state = WAIVED
    elif outcome in _CLOSING:
        state = TESTED
    else:  # needs_follow_up and anything unknown: the work is not done
        state = UNTESTED
    with _lock:
        cell = _cells.get(identifier)
        if cell is None:
            cell = {
                "surface": surface.strip(),
                "risk_area": risk_area.strip(),
                "actor": (actor or ANONYMOUS).strip(),
                "vector": vector.strip(),
                "waiver_reason": "",
                "waived_by": "",
                "origin": OBSERVED,
            }
            _cells[identifier] = cell
        cell.update(
            state=state,
            evidence=evidence.strip()[:500],
            entry_id=entry_id,
            agent=agent,
            updated_at=_now(),
        )
        if state == WAIVED and not cell.get("waiver_reason"):
            cell["waiver_reason"] = evidence.strip()[:500]
            cell["waived_by"] = agent
        _persist_locked()
    return identifier


def waive(identifier: str, reason: str, by: str) -> dict[str, Any]:
    """Set a cell aside on the record.

    A waiver is not a way to be quiet: it names a reason and an author, both of
    which are published with the report, so skipping ground is a decision
    somebody made rather than an absence nobody notices.
    """
    if not reason.strip():
        return {"success": False, "error": "A waiver needs a reason; it is published."}
    with _lock:
        cell = _cells.get(identifier)
        if cell is None:
            return {"success": False, "error": f"No frontier cell {identifier!r}."}
        cell.update(
            state=WAIVED,
            waiver_reason=reason.strip()[:1000],
            waived_by=by or "unattributed",
            updated_at=_now(),
        )
        _persist_locked()
        return {"success": True, "cell": dict(cell), "cell_id": identifier}


def cells(state: str = "") -> list[dict[str, Any]]:
    with _lock:
        found = [
            {**cell, "cell_id": identifier}
            for identifier, cell in _cells.items()
            if not state or cell.get("state") == state
        ]
    found.sort(key=lambda c: (c.get("actor", ""), c.get("surface", ""), c.get("risk_area", "")))
    return found


def open_cells(origin: str = "") -> list[dict[str, Any]]:
    """Everything still owed: never started, or claimed and abandoned.

    Pass ``origin=SEEDED`` for the part the scan was handed rather than the
    part it discovered -- that is the set the finish gate holds it to.
    """
    return [
        c
        for c in cells()
        if c.get("state") in {UNTESTED, RUNNING} and (not origin or c.get("origin") == origin)
    ]


def summary() -> dict[str, Any]:
    """Counts the report and the finish gate both quote."""
    with _lock:
        all_cells = list(_cells.values())
    counts = dict.fromkeys(STATES, 0)
    by_actor: dict[str, dict[str, int]] = {}
    for cell in all_cells:
        state = str(cell.get("state") or UNTESTED)
        counts[state] = counts.get(state, 0) + 1
        actor = str(cell.get("actor") or ANONYMOUS)
        bucket = by_actor.setdefault(actor, {"total": 0, "open": 0})
        bucket["total"] += 1
        if state in {UNTESTED, RUNNING}:
            bucket["open"] += 1
    return {
        "total": len(all_cells),
        "states": counts,
        "by_actor": by_actor,
        "open": counts.get(UNTESTED, 0) + counts.get(RUNNING, 0),
    }


def untested_actors() -> list[str]:
    """Actors with nothing tested at all -- usually "we never logged in"."""
    seeded: dict[str, dict[str, int]] = {}
    for cell in cells():
        if cell.get("origin") != SEEDED:
            continue
        bucket = seeded.setdefault(str(cell.get("actor") or ANONYMOUS), {"total": 0, "open": 0})
        bucket["total"] += 1
        if cell.get("state") in {UNTESTED, RUNNING}:
            bucket["open"] += 1
    return [a for a, b in sorted(seeded.items()) if b["total"] and b["open"] == b["total"]]


__all__ = [
    "ANONYMOUS",
    "OBSERVED",
    "RUNNING",
    "SEEDED",
    "SERVER_SIDE_CLASSES",
    "STATES",
    "TESTED",
    "UNTESTED",
    "WAIVED",
    "cell_id",
    "cells",
    "claim",
    "cover",
    "hydrate_frontier_from_disk",
    "open_cells",
    "release",
    "seed",
    "summary",
    "surfaces_from_targets",
    "untested_actors",
    "waive",
]
