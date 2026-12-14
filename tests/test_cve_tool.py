"""The agents' CVE tools: what a scan agent gets back, and what it never gets."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import cves
from strix.tools.cve import tool as cve_tool


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _local_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> cves.CveTracker:
    """A tracker over a throwaway database, with no network behind it."""
    tracker = cves.CveTracker(tmp_path)
    monkeypatch.setattr(cve_tool, "_tracker", tracker)
    return tracker


def _seed(tracker: cves.CveTracker) -> None:
    tracker.db.store(
        [
            {
                "cve": "CVE-2026-0001",
                "published": "2026-06-01",
                "severity": "critical",
                "score": 9.8,
                "description": "Remote code execution in Apache Struts",
                "vector": "CVSS:3.1/AV:N",
                "weaknesses": ["CWE-502"],
                "affected": [{"vendor": "apache", "product": "struts", "versions": "< 2.5.31"}],
                "references": [{"url": "https://example.test/advisory", "tags": []}],
                "osv": {
                    "id": "CVE-2026-0001",
                    "fixes": [{"repo": "https://github.com/apache/struts", "fix": "abc1234"}],
                },
            },
            {
                "cve": "CVE-2026-0002",
                "published": "2026-05-01",
                "severity": "low",
                "score": 3.1,
                "description": "Open redirect in the portal",
                "affected": [{"vendor": "acme", "product": "portal", "versions": "*"}],
                "references": [],
                "osv": None,
            },
        ]
    )
    tracker.db.store_kev(
        [{"cve": "CVE-2026-0001", "added": "2026-06-02", "due": "2026-06-16", "ransomware": True}]
    )
    tracker.db.store_nuclei(["CVE-2026-0001"])
    tracker.db.store_epss({"CVE-2026-0001": {"score": 0.94, "percentile": 0.99}})


# -- search ---------------------------------------------------------------------------


def test_an_unfiltered_search_is_refused(_local_db: cves.CveTracker) -> None:
    """Without a filter this is a third of a million rows and no information."""
    answer = json.loads(cve_tool.search_for())
    assert "at least one of" in answer["error"]


def test_a_known_exploited_search_is_answered_locally(
    _local_db: cves.CveTracker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The point of the local corpus: this must work with NVD unreachable."""
    _seed(_local_db)

    def unreachable(*_a: Any, **_k: Any) -> Any:
        raise OSError("name or service not known")

    monkeypatch.setattr(cves, "nvd", unreachable)
    monkeypatch.setattr(cves, "fetch_epss", unreachable)

    answer = json.loads(cve_tool.search_for(known_exploited=True))
    assert answer["served_from"] == "local"
    assert [row["cve"] for row in answer["results"]] == ["CVE-2026-0001"]


def test_a_result_carries_what_an_agent_acts_on(_local_db: cves.CveTracker) -> None:
    _seed(_local_db)
    row = json.loads(cve_tool.search_for(known_exploited=True))["results"][0]
    assert row["severity"] == "critical"
    assert row["cvss"] == 9.8
    assert row["epss"] == 0.94
    assert row["known_exploited"] is True
    assert row["nuclei_template"] is True


def test_a_search_that_matches_nothing_says_so_plainly(_local_db: cves.CveTracker) -> None:
    """An agent must never be handed an empty list it could read as an error."""
    _seed(_local_db)
    answer = json.loads(cve_tool.search_for(known_exploited=True, severity="low"))
    assert answer["total"] == 0
    assert answer["results"] == []
    assert "No published CVE" in answer["note"]


def test_the_result_count_is_capped(_local_db: cves.CveTracker) -> None:
    """An agent asking for a thousand would burn its context on CVE text."""
    _local_db.db.store(
        [
            {"cve": f"CVE-2026-{i:04d}", "published": "2026-06-01", "severity": "high"}
            for i in range(60)
        ]
    )
    _local_db.db.store_kev([{"cve": f"CVE-2026-{i:04d}"} for i in range(60)])
    answer = json.loads(cve_tool.search_for(known_exploited=True, limit=1000))
    assert answer["showing"] == cve_tool.MAX_RESULTS
    assert answer["total"] == 60


def test_a_live_search_reports_an_outage_rather_than_nothing(
    _local_db: cves.CveTracker, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreachable(*_a: Any, **_k: Any) -> Any:
        raise OSError("connection refused")

    monkeypatch.setattr(cves, "nvd", unreachable)
    answer = json.loads(cve_tool.search_for(product="struts"))
    assert "unreachable" in answer["error"]


def test_a_product_search_goes_to_nvd_and_keeps_what_it_learns(
    _local_db: cves.CveTracker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The local corpus is only complete for KEV, so this must not be faked."""
    monkeypatch.setattr(
        cves,
        "search_nvd",
        lambda *_a, **_k: {
            "total": 1,
            "rows": [
                {
                    "cve": "CVE-2026-7777",
                    "published": "2026-08-01",
                    "severity": "high",
                    "score": 7.5,
                }
            ],
        },
    )
    monkeypatch.setattr(cves, "fetch_epss", lambda _ids: {})
    answer = json.loads(cve_tool.search_for(product="struts"))
    assert answer["served_from"] == "nvd"
    assert answer["results"][0]["cve"] == "CVE-2026-7777"
    # Next time it is already here.
    assert _local_db.db.get("CVE-2026-7777") is not None


# -- lookup ---------------------------------------------------------------------------


def test_a_lookup_returns_the_fix_commit_for_open_source(_local_db: cves.CveTracker) -> None:
    """The single most useful field: where the patch is."""
    _seed(_local_db)
    record = json.loads(cve_tool.lookup("CVE-2026-0001"))
    assert record["fix_commit"]["repo"] == "https://github.com/apache/struts"
    assert record["fix_commit"]["commit"] == "abc1234"
    assert "parent" in record["fix_commit"]["note"]


def test_a_lookup_with_no_fix_commit_omits_the_field(_local_db: cves.CveTracker) -> None:
    _seed(_local_db)
    record = json.loads(cve_tool.lookup("CVE-2026-0002"))
    assert "fix_commit" not in record
    assert record["severity"] == "low"


def test_a_lookup_carries_the_exploitation_evidence(_local_db: cves.CveTracker) -> None:
    _seed(_local_db)
    record = json.loads(cve_tool.lookup("CVE-2026-0001"))
    assert record["known_exploited"]["us_federal_remediation_due"] is not None
    assert record["known_exploited"]["used_in_ransomware"] is True
    assert record["epss"]["probability_of_exploitation_in_30_days"] == 0.94
    assert record["affected"][0]["versions"] == "< 2.5.31"
    assert record["references"] == ["https://example.test/advisory"]


@pytest.mark.parametrize("bad", ["", "not-a-cve", "CVE-21-1", "../../etc/passwd"])
def test_a_malformed_id_is_refused_without_a_request(
    _local_db: cves.CveTracker, monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    def unreachable(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("should not have been called")

    monkeypatch.setattr(cves, "nvd", unreachable)
    assert "not a CVE id" in json.loads(cve_tool.lookup(bad))["error"]


def test_a_cve_that_does_not_exist_says_so_rather_than_inventing_one(
    _local_db: cves.CveTracker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The failure mode that matters: an agent reporting a hallucinated CVE."""
    monkeypatch.setattr(cves, "fetch_nvd", lambda _cve: None)
    answer = json.loads(cve_tool.lookup("CVE-2026-999999"))
    assert "not in the National Vulnerability Database" in answer["error"]
    assert "cve" not in answer


def test_the_database_location_comes_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("STRIX_WEB_DATA", str(tmp_path / "web"))
    assert cve_tool.data_dir() == tmp_path / "web"
    monkeypatch.delenv("STRIX_WEB_DATA")
    assert cve_tool.data_dir().is_absolute()
