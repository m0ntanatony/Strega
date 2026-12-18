"""Whether a known vulnerability can be tested on a live target without taking it down.

The operator's rule: a known exploit runs against the target only if it cannot
crash the app. This is the gate every CVE result passes through before an
agent sees it, computed from the record already stored -- the weakness
classes, the CVSS vector and the description.

A CVE is *not* safe to test when any of these holds:

* its weakness class is one that brings an app down: resource exhaustion and
  loops, crashes, memory corruption;
* its CVSS vector is availability-only (no confidentiality or integrity
  impact, some availability impact): the only thing it does is hurt uptime;
* its description says denial of service, crash, hang, exhaust or infinite
  loop.

Old NVD records often have no CWE and no vector, only a description; those are
judged by the description alone, so an old SQL injection is still testable.

This labels tool output; it does not enforce anything. The agents have a
shell. Action approvals are the hard stop for an operator who wants one.
"""

from __future__ import annotations

import re
from typing import Any


#: Weakness classes whose exploitation tends to take the app down.
CRASH_CWES: frozenset[str] = frozenset(
    f"CWE-{number}"
    for number in (
        # resource exhaustion and loops
        400, 674, 770, 789, 834, 835, 1333,
        # crashes
        476, 617, 369,
        # memory corruption
        119, 120, 121, 122, 125, 126, 131, 190, 191, 415, 416, 787,
    )
)  # fmt: skip

#: Words in a description that say the bug's effect is the app going down.
#: Whole words (with their inflections), so "changes" is not a hang.
_CRASH_WORDS = re.compile(
    r"\b(?:denial[\s-]+of[\s-]+service|crash\w*|hang(?:s|ed|ing)?|exhaust\w*"
    r"|infinite[\s-]+loops?)\b",
    re.IGNORECASE,
)
#: NVD's own shorthand, case-sensitive so the word "dos" in a path is not it.
_DOS = re.compile(r"\bDoS\b")

#: CVSS impact values meaning "none", and those meaning "some", across v2 and v3.
_NONE = {"N"}
_SOME = {"L", "H", "P", "C"}


def _vector(raw: Any) -> dict[str, str]:
    """``CVSS:3.1/AV:N/.../A:H`` as ``{"AV": "N", ..., "A": "H"}``."""
    metrics: dict[str, str] = {}
    for part in str(raw or "").split("/"):
        name, sep, value = part.partition(":")
        if sep and name and name != "CVSS":
            metrics[name.strip()] = value.strip().upper()
    return metrics


def safe_to_test(record: dict[str, Any]) -> tuple[bool, str]:
    """``(True, "")`` if triggering this CVE cannot plausibly crash the app, else ``(False, why)``.

    ``record`` is a tracker CVE record: ``weaknesses`` (a list of CWE ids),
    ``vector`` (a CVSS vector string) and ``description``. Any may be missing.
    """
    for raw in record.get("weaknesses") or []:
        cwe = str(raw or "").strip().upper()
        if cwe in CRASH_CWES:
            return False, (
                f"its weakness class {cwe} (resource exhaustion, crash or memory corruption) "
                "can take the app down"
            )

    metrics = _vector(record.get("vector"))
    if metrics.get("C") in _NONE and metrics.get("I") in _NONE and metrics.get("A") in _SOME:
        return False, (
            "its CVSS vector has an availability impact only: the one thing it does is hurt uptime"
        )

    description = str(record.get("description") or "")
    said = _CRASH_WORDS.search(description) or _DOS.search(description)
    if said:
        return False, f'its description says "{said.group(0)}"'
    return True, ""


def verdict(record: dict[str, Any]) -> dict[str, Any]:
    """The two keys a tool result carries: ``safe_to_test``, and ``not_safe_because`` when false."""
    ok, why = safe_to_test(record)
    return {"safe_to_test": True} if ok else {"safe_to_test": False, "not_safe_because": why}
