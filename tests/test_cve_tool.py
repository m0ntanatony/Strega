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
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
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
    """Without a filter this is every CVE ever published and no information."""
    answer = json.loads(cve_tool.search_for())
    assert "at least one of" in answer["error"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"known_exploited": True},
        {"product": "struts"},
        {"vendor": "apache"},
        {"query": "remote code execution"},
        {"cwe": "CWE-502"},
        {"product": "struts", "version": "2.5.30"},
    ],
)
def test_every_search_is_answered_without_the_network(
    _local_db: cves.CveTracker, monkeypatch: pytest.MonkeyPatch, kwargs: dict[str, Any]
) -> None:
    """The point of the local copy: this must work with NVD unreachable."""
    _seed(_local_db)
    _local_db.db.mark("built_at", "2026-12-14T00:00:00+00:00")

    def unreachable(*_a: Any, **_k: Any) -> Any:
        raise OSError("name or service not known")

    monkeypatch.setattr(cves, "nvd", unreachable)
    monkeypatch.setattr(cves, "_get_json", unreachable)

    answer = json.loads(cve_tool.search_for(**kwargs))
    assert [row["cve"] for row in answer["results"]] == ["CVE-2026-0001"]
    assert "warning" not in answer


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


def test_a_version_outside_the_range_is_not_reported(_local_db: cves.CveTracker) -> None:
    _seed(_local_db)
    answer = json.loads(cve_tool.search_for(product="struts", version="2.5.31"))
    assert answer["total"] == 0


def test_a_database_still_being_built_says_results_may_be_missing(
    _local_db: cves.CveTracker,
) -> None:
    """ "No results" must not read as "no vulnerabilities" while years are missing."""
    _seed(_local_db)
    answer = json.loads(cve_tool.search_for(product="nothing-like-this"))
    assert answer["total"] == 0
    assert "still being built" in answer["warning"]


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
    monkeypatch.setenv("STRIX_WEB_FEEDS", "1")  # the NVD call is stubbed just above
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
