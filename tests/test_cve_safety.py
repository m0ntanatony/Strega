"""The safety gate: a known CVE is tested on a live target only if it cannot crash the app."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from strix.interface.web import cves
from strix.tools.cve import tool
from strix.tools.cve.safety import CRASH_CWES, safe_to_test


if TYPE_CHECKING:
    from pathlib import Path

FULL_IMPACT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_a_crash_class_weakness_is_not_safe() -> None:
    ok, why = safe_to_test(
        {"weaknesses": ["CWE-787"], "vector": FULL_IMPACT, "description": "Heap overflow"}
    )
    assert ok is False
    assert "CWE-787" in why


def test_an_availability_only_vector_is_not_safe() -> None:
    ok, why = safe_to_test(
        {
            "weaknesses": ["CWE-20"],
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            "description": "Improper input validation",
        }
    )
    assert ok is False
    assert "availability" in why


def test_denial_of_service_in_the_description_is_not_safe() -> None:
    ok, _ = safe_to_test(
        {
            "weaknesses": [],
            "vector": "",
            "description": "allows remote attackers to cause a denial of service (hang)",
        }
    )
    assert ok is False


@pytest.mark.parametrize(
    "text",
    [
        "A crafted request crashes the server",
        "leads to memory exhaustion",
        "the parser enters an infinite loop",
        "the worker hangs until restarted",
        "Denial-of-Service via deep nesting",
    ],
)
def test_every_crash_word_in_the_description_counts(text: str) -> None:
    assert safe_to_test({"weaknesses": [], "vector": "", "description": text})[0] is False


@pytest.mark.parametrize(
    "text",
    [
        "Changes to the admin password are not audited",  # "hang" inside a word
        "Cross-site scripting in the search page",
    ],
)
def test_a_crash_word_inside_another_word_does_not_count(text: str) -> None:
    assert safe_to_test({"weaknesses": [], "vector": "", "description": text}) == (True, "")


def test_an_auth_bypass_is_safe() -> None:
    ok, why = safe_to_test(
        {
            "weaknesses": ["CWE-22"],
            "vector": FULL_IMPACT,
            "description": "Path traversal in the setup console allows an authentication bypass",
        }
    )
    assert (ok, why) == (True, "")


def test_an_old_record_with_nothing_but_a_description_is_judged_by_it() -> None:
    """Review focus 1: no CWE, no vector -- the description decides."""
    assert safe_to_test(
        {"weaknesses": [], "vector": "", "description": "SQL injection in login.php"}
    ) == (
        True,
        "",
    )
    assert safe_to_test({"description": "SQL injection in login.php"}) == (True, "")
    assert safe_to_test({"weaknesses": None, "vector": None, "description": None}) == (True, "")


def test_an_availability_impact_alongside_confidentiality_is_safe() -> None:
    """Only availability-only vectors are refused; an RCE has A:H too."""
    ok, _ = safe_to_test(
        {"weaknesses": ["CWE-94"], "vector": FULL_IMPACT, "description": "Code injection"}
    )
    assert ok is True


def test_the_crash_classes_are_the_agreed_list() -> None:
    assert {"CWE-400", "CWE-835", "CWE-1333", "CWE-476", "CWE-787", "CWE-416"} <= CRASH_CWES
    assert "CWE-22" not in CRASH_CWES
    assert len(CRASH_CWES) == 22


# -- the CVE tools carry the verdict ---------------------------------------------------


@pytest.fixture
def seeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> cves.CveTracker:
    monkeypatch.setenv("STRIX_WEB_DATA", str(tmp_path))
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")  # no OSV, no NVD
    tracker = cves.CveTracker(tmp_path)
    monkeypatch.setattr(tool, "_tracker", tracker)
    tracker.db.store(
        [
            {
                "cve": "CVE-2026-1000",
                "published": "2026-06-01",
                "severity": "high",
                "score": 7.5,
                "description": "Uncontrolled resource consumption in the widget parser",
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "weaknesses": ["CWE-400"],
                "affected": [{"vendor": "acme", "product": "widget", "versions": "*"}],
                "references": [],
                "osv": {"id": "CVE-2026-1000", "fixes": []},
            },
            {
                "cve": "CVE-2026-1001",
                "published": "2026-05-01",
                "severity": "critical",
                "score": 9.8,
                "description": "Code injection in the widget template engine",
                "vector": FULL_IMPACT,
                "weaknesses": ["CWE-94"],
                "affected": [{"vendor": "acme", "product": "widget", "versions": "*"}],
                "references": [],
                "osv": {"id": "CVE-2026-1001", "fixes": []},
            },
        ]
    )
    return tracker


@pytest.mark.usefixtures("seeded")
def test_search_and_lookup_carry_the_verdict() -> None:
    found = json.loads(tool.search_for(product="widget"))
    verdicts = {r["cve"]: r["safe_to_test"] for r in found["results"]}
    assert verdicts == {"CVE-2026-1000": False, "CVE-2026-1001": True}
    unsafe = next(r for r in found["results"] if r["cve"] == "CVE-2026-1000")
    assert "CWE-400" in unsafe["not_safe_because"]
    safe = next(r for r in found["results"] if r["cve"] == "CVE-2026-1001")
    assert "not_safe_because" not in safe

    record = json.loads(tool.lookup("CVE-2026-1000"))
    assert record["safe_to_test"] is False
    assert record["not_safe_because"]
    assert json.loads(tool.lookup("CVE-2026-1001"))["safe_to_test"] is True
