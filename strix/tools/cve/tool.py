"""Vulnerability intelligence for the scan agents.

An agent that fingerprints a target as "Apache Struts 2.5.30" should be able
to ask what is already known to be wrong with it, rather than guessing from
training data that has a cutoff. These two tools answer that from the same
sources the CVE tracker uses: the National Vulnerability Database, CISA's
known-exploited catalogue, FIRST's EPSS scores, OSV, and whether
projectdiscovery ships a nuclei template.

Searches are answered from the instance's local copy of NVD, so they cost
nothing, take milliseconds, and work when NVD is down. Only the fixing-commit
lookup asks OSV, once per CVE. The agents never see a fabricated CVE: if
nothing is known, the answer says so.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from agents import function_tool

from strix.interface.web import cves
from strix.tools.cve.safety import verdict


logger = logging.getLogger(__name__)

MAX_RESULTS = 25
_tracker: cves.CveTracker | None = None


def data_dir() -> Path:
    """Where the web UI keeps its database, if this run came from one."""
    raw = os.environ.get("STRIX_WEB_DATA", "").strip()
    return Path(raw) if raw else Path.cwd()


def tracker() -> cves.CveTracker:
    global _tracker  # noqa: PLW0603 - one database per process
    if _tracker is None:
        _tracker = cves.CveTracker(data_dir())
    return _tracker


def _brief(row: dict[str, Any]) -> dict[str, Any]:
    """One result, trimmed to what is worth spending an agent's context on.

    Search rows lack the weakness classes and the vector, so the safety
    verdict is taken from the full stored record.
    """
    epss = row.get("epss") or {}
    brief = {
        "cve": row.get("cve"),
        "published": row.get("published"),
        "severity": row.get("severity"),
        "cvss": row.get("score"),
        "summary": str(row.get("description") or "")[:300],
    }
    if row.get("kev"):
        brief["known_exploited"] = True
    if row.get("nuclei"):
        brief["nuclei_template"] = True
    if epss.get("score"):
        brief["epss"] = round(float(epss["score"]), 4)
    full = tracker().db.get(str(row.get("cve") or "")) or row
    brief.update(verdict(full))
    return brief


@function_tool(timeout=120)
async def cve_search(
    query: str = "",
    product: str = "",
    vendor: str = "",
    version: str = "",
    severity: str = "",
    cwe: str = "",
    known_exploited: bool = False,
    days: int = 0,
    limit: int = 10,
) -> str:
    """Find published CVEs affecting a product, vendor, or matching a description.

    Use this the moment you have fingerprinted something — a server banner, a
    framework version, a dependency in a lockfile, a product name on a login
    page. Known vulnerabilities in that exact version are the cheapest
    findings available, and confirming one beats speculating about a novel bug.

    The result is a list of CVEs with severity, CVSS, EPSS (the probability of
    exploitation in the next 30 days), whether CISA lists it as actively
    exploited, and whether a nuclei template exists to test it with. Follow up
    with ``cve_lookup`` for the full record of any that look relevant.

    Every result says ``safe_to_test``. One marked ``safe_to_test: false``
    (with ``not_safe_because``) could crash the app: never trigger it against
    the target; record it as "not tested: could take the app down".

    Searching by ``product`` matches NVD's own CPE catalogue, which is far more
    precise than a keyword: ``product="struts"`` finds vulnerabilities *in*
    Struts, not every CVE that mentions it.

    Args:
        query: Free text to match against descriptions, e.g. "deserialization
            in the admin console". Ignored if shorter than 3 characters.
        product: Product name as the vendor writes it, e.g. "struts",
            "fortios", "log4j". The most precise filter available.
        vendor: Vendor name, e.g. "apache", "fortinet". Narrows ``product``.
        version: A specific version, e.g. "2.5.30". Only CVEs whose affected
            range covers it. Requires ``product``.
        severity: One of critical, high, medium, low.
        cwe: A weakness class, e.g. "CWE-89" for SQL injection.
        known_exploited: Only CVEs in CISA's known-exploited catalogue. These
            are confirmed to be used in real attacks, and this search is
            answered from the local database, so it is instant and always
            works.
        days: Only CVEs published in the last N days (at most 120).
        limit: How many to return, up to 25.
    """
    return search_for(
        query,
        product=product,
        vendor=vendor,
        version=version,
        severity=severity,
        cwe=cwe,
        known_exploited=known_exploited,
        days=days,
        limit=limit,
    )


def search_for(
    query: str = "",
    *,
    product: str = "",
    vendor: str = "",
    version: str = "",
    severity: str = "",
    cwe: str = "",
    known_exploited: bool = False,
    days: int = 0,
    limit: int = 10,
) -> str:
    """The body of ``cve_search``, callable without the agent runtime."""
    wanted = cves.Query(
        query,
        vendor=vendor,
        product=product,
        version=version,
        severity=severity,
        cwe=cwe,
        days=days,
        kev=known_exploited,
    )
    if not wanted.filtered:
        return json.dumps(
            {
                "error": "Give at least one of query, product, vendor, cwe, known_exploited "
                "or days — an unfiltered search would return every CVE ever published."
            }
        )
    try:
        found = tracker().search(wanted, size=max(1, min(int(limit or 10), MAX_RESULTS)))
    except (OSError, ValueError) as exc:
        return json.dumps({"error": f"The CVE database could not be searched: {exc}"})

    answer: dict[str, Any] = {
        "total": found["total"],
        "showing": len(found["rows"]),
        "results": [_brief(row) for row in found["rows"]],
    }
    if not found["rows"]:
        answer["note"] = "No published CVE matches those filters."
    if not tracker().db.marked("built_at"):
        # Say so rather than let "no results" read as "no vulnerabilities".
        answer["warning"] = (
            "The local CVE database is still being built, newest years first, so older "
            "CVEs may be missing from these results."
        )
    return json.dumps(answer, indent=2)


@function_tool(timeout=120)
async def cve_lookup(cve: str) -> str:
    """Everything published about one CVE, including how to reproduce it.

    Returns the full description, CVSS vector, weakness classes, the exact
    affected version ranges, EPSS, CISA known-exploited status with its
    federal remediation deadline, whether a nuclei template exists, and the
    references — which is usually where the advisory and any public
    proof-of-concept live.

    For open-source software it also returns ``fix_commit``: the repository
    and the commit that fixed the bug, from OSV. That is the single most
    useful thing for building a working exploit — the diff shows exactly what
    the vulnerable code did, and the parent commit is a reproducible
    vulnerable build.

    ``safe_to_test: false`` (with ``not_safe_because``) means triggering it
    could crash the app: send nothing that could trigger it against the target.

    Args:
        cve: A CVE id, e.g. "CVE-2021-44228".
    """
    return lookup(cve)


def lookup(cve: str) -> str:
    """The body of ``cve_lookup``, callable without the agent runtime."""
    try:
        found = tracker().detail(cve, with_osv=True)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})
    except cves.NotFoundError as exc:
        return json.dumps({"error": str(exc)})
    except (OSError, LookupError) as exc:
        return json.dumps({"error": f"The vulnerability databases are unreachable: {exc}"})

    epss = found.get("epss") or {}
    kev = found.get("kev") or {}
    one_day = found.get("one_day") or {}
    record: dict[str, Any] = {
        "cve": found["cve"],
        "published": found.get("published"),
        "severity": found.get("severity"),
        "cvss": found.get("score"),
        "cvss_vector": found.get("vector"),
        "description": found.get("description"),
        "weaknesses": found.get("weaknesses"),
        "affected": found.get("affected", [])[:25],
        "references": [ref["url"] for ref in found.get("references", [])][:20],
        **verdict(found),
    }
    if epss.get("score"):
        record["epss"] = {
            "probability_of_exploitation_in_30_days": round(float(epss["score"]), 5),
            "percentile": round(float(epss.get("percentile") or 0), 5),
        }
    if kev:
        record["known_exploited"] = {
            "added_by_cisa": kev.get("added"),
            "us_federal_remediation_due": kev.get("due"),
            "used_in_ransomware": bool(kev.get("ransomware")),
        }
    if found.get("nuclei"):
        record["nuclei_template"] = "projectdiscovery ships a template for this CVE"
    if one_day:
        record["fix_commit"] = {
            "repo": one_day["repo"],
            "commit": one_day["fix"],
            "note": "The parent of this commit is a vulnerable build; the diff is the patch.",
        }
    return json.dumps(record, indent=2)
