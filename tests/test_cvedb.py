"""The local CVE database: what it stores, and what it can answer alone."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import cves
from strix.interface.web.cvedb import CveDb, Where


if TYPE_CHECKING:
    from pathlib import Path


def _record(cve: str, **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "cve": cve,
        "published": "2026-06-01",
        "modified": "2026-06-02",
        "status": "Analyzed",
        "description": f"A problem in {cve}",
        "score": 9.8,
        "severity": "critical",
        "vector": "CVSS:3.1/AV:N",
        "vendor": "apache",
        "weaknesses": ["CWE-89"],
        "affected": [{"vendor": "apache", "product": "struts", "versions": "< 2"}],
        "references": [{"url": "https://example.test/", "tags": []}],
        "osv": None,
    }
    return {**base, **over}


def test_a_record_survives_the_round_trip(tmp_path: Path) -> None:
    db = CveDb(tmp_path)
    db.store([_record("CVE-2026-0001")])
    back = db.get("CVE-2026-0001")
    assert back is not None
    assert back["severity"] == "critical"
    assert back["score"] == 9.8
    # The JSON columns come back as the structures they went in as.
    assert back["weaknesses"] == ["CWE-89"]
    assert back["affected"] == [{"vendor": "apache", "product": "struts", "versions": "< 2"}]
    assert back["references"][0]["url"] == "https://example.test/"


def test_storing_a_record_twice_updates_rather_than_duplicates(tmp_path: Path) -> None:
    db = CveDb(tmp_path)
    db.store([_record("CVE-2026-0001", severity="low")])
    db.store([_record("CVE-2026-0001", severity="critical")])
    assert db.counts()["cves"] == 1
    assert db.get("CVE-2026-0001")["severity"] == "critical"  # type: ignore[index]


def test_a_bulk_refresh_does_not_wipe_the_osv_data(tmp_path: Path) -> None:
    """The KEV pull carries no OSV; losing the 1-day pair to it would be a bug."""
    db = CveDb(tmp_path)
    db.store([_record("CVE-2026-0001", osv={"id": "x", "fixes": [{"repo": "r", "fix": "s"}]})])
    db.store([_record("CVE-2026-0001")])  # no "osv" value
    back = db.get("CVE-2026-0001")
    assert back is not None
    assert back["osv"]["fixes"] == [{"repo": "r", "fix": "s"}]


def test_reindexing_a_record_drops_its_old_products(tmp_path: Path) -> None:
    db = CveDb(tmp_path)
    db.store([_record("CVE-2026-0001")])
    db.store(
        [
            _record(
                "CVE-2026-0001",
                affected=[{"vendor": "apache", "product": "tomcat", "versions": "1"}],
            )
        ]
    )
    assert db.search(Where(product="struts"))["total"] == 0
    assert db.search(Where(product="tomcat"))["total"] == 1


def test_storing_nothing_is_not_an_error(tmp_path: Path) -> None:
    db = CveDb(tmp_path)
    assert db.store([]) == 0
    assert db.store([{"no": "id"}]) == 0
    assert db.counts()["cves"] == 0


# -- searching -----------------------------------------------------------------------


def _loaded(tmp_path: Path) -> CveDb:
    db = CveDb(tmp_path)
    db.store(
        [
            _record(
                "CVE-2026-0001",
                published="2026-06-01",
                severity="critical",
                score=9.8,
                description="Remote code execution in Struts",
                affected=[{"vendor": "apache", "product": "struts", "versions": "*"}],
                weaknesses=["CWE-502"],
            ),
            _record(
                "CVE-2026-0002",
                published="2026-07-01",
                severity="high",
                score=8.1,
                description="SQL injection in the admin panel",
                affected=[{"vendor": "acme", "product": "portal", "versions": "*"}],
                weaknesses=["CWE-89"],
            ),
            _record(
                "CVE-2024-0003",
                published="2024-01-01",
                severity="medium",
                score=5.0,
                description="Information leak in Struts",
                affected=[{"vendor": "apache", "product": "struts", "versions": "*"}],
                weaknesses=["CWE-200"],
            ),
        ]
    )
    db.store_kev(
        [
            {"cve": "CVE-2026-0001", "added": "2026-06-02", "vendor": "A", "ransomware": True},
            {"cve": "CVE-2024-0003", "added": "2024-01-02", "vendor": "A", "ransomware": False},
        ]
    )
    db.store_nuclei(["CVE-2026-0002"])
    db.store_epss(
        {
            "CVE-2026-0001": {"score": 0.94, "percentile": 0.99},
            "CVE-2026-0002": {"score": 0.01, "percentile": 0.3},
        }
    )
    return db


def test_results_come_back_newest_first(tmp_path: Path) -> None:
    found = _loaded(tmp_path).search(Where())
    assert [row["cve"] for row in found["rows"]] == [
        "CVE-2026-0002",
        "CVE-2026-0001",
        "CVE-2024-0003",
    ]
    assert found["total"] == 3


@pytest.mark.parametrize(
    ("where", "expected"),
    [
        (Where(product="struts"), ["CVE-2026-0001", "CVE-2024-0003"]),
        (Where(vendor="acme"), ["CVE-2026-0002"]),
        (Where(severity="critical"), ["CVE-2026-0001"]),
        (Where(cwe="CWE-89"), ["CVE-2026-0002"]),
        (Where(kev=True), ["CVE-2026-0001", "CVE-2024-0003"]),
        (Where(ransomware=True), ["CVE-2026-0001"]),
        (Where(nuclei=True), ["CVE-2026-0002"]),
        (Where(since="2026-01-01"), ["CVE-2026-0002", "CVE-2026-0001"]),
        (Where(min_score=9.0), ["CVE-2026-0001"]),
        (Where(min_epss=0.5), ["CVE-2026-0001"]),
        (Where("SQL injection"), ["CVE-2026-0002"]),
        (Where("CVE-2024-0003"), ["CVE-2024-0003"]),
    ],
)
def test_each_filter_narrows_to_what_it_says(
    tmp_path: Path, where: Where, expected: list[str]
) -> None:
    found = _loaded(tmp_path).search(where)
    assert [row["cve"] for row in found["rows"]] == expected
    assert found["total"] == len(expected)


def test_filters_compose(tmp_path: Path) -> None:
    """The point of holding a local copy: ask several things at once.

    NVD's REST API cannot answer "known exploited, used in ransomware, in
    this vendor's product, above this CVSS" in one request. SQL can.
    """
    found = _loaded(tmp_path).search(
        Where(vendor="apache", product="struts", kev=True, ransomware=True, min_score=9.0)
    )
    assert [row["cve"] for row in found["rows"]] == ["CVE-2026-0001"]


def test_a_cve_matching_two_products_is_listed_once(tmp_path: Path) -> None:
    db = CveDb(tmp_path)
    db.store(
        [
            _record(
                "CVE-2026-0009",
                affected=[
                    {"vendor": "apache", "product": "struts", "versions": "1"},
                    {"vendor": "apache", "product": "struts2", "versions": "2"},
                ],
            )
        ]
    )
    found = db.search(Where(vendor="apache"))
    assert [row["cve"] for row in found["rows"]] == ["CVE-2026-0009"]
    assert found["total"] == 1


def test_paging_does_not_repeat_or_skip(tmp_path: Path) -> None:
    db = CveDb(tmp_path)
    db.store([_record(f"CVE-2026-{i:04d}", published="2026-06-01") for i in range(10)])
    first = db.search(Where(), start=0, size=4)["rows"]
    second = db.search(Where(), start=4, size=4)["rows"]
    third = db.search(Where(), start=8, size=4)["rows"]
    seen = [row["cve"] for row in first + second + third]
    assert len(seen) == 10
    assert len(set(seen)) == 10


def test_a_filter_that_matches_nothing_says_so(tmp_path: Path) -> None:
    assert _loaded(tmp_path).search(Where(product="nothing-like-this")) == {"total": 0, "rows": []}


def test_a_quote_in_a_search_term_is_a_search_term(tmp_path: Path) -> None:
    """Everything the caller supplies is bound, never interpolated."""
    db = _loaded(tmp_path)
    assert db.search(Where("'; DROP TABLE cves; --"))["total"] == 0
    assert db.search(Where(product="x' OR '1'='1"))["total"] == 0
    # The table is still there.
    assert db.counts()["cves"] == 3


# -- what can be answered locally ----------------------------------------------------


def test_only_kev_confined_searches_are_answered_locally() -> None:
    """The database is complete for KEV and nothing else.

    Serving a partial answer as if it were whole would be worse than being
    slow, so anything wider goes to NVD.
    """
    assert cves.Query(kev=True).local is True
    assert cves.Query(ransomware=True).local is True
    assert cves.Query("struts", kev=True, severity="critical").local is True
    assert cves.Query("struts").local is False
    assert cves.Query(product="struts").local is False
    assert cves.Query(nuclei=True).local is False
    assert cves.Query().local is False
    # An exact id is one record, which the detail path handles.
    assert cves.Query("CVE-2021-44228", kev=True).local is False


def test_the_query_hands_every_filter_to_the_database() -> None:
    where = cves.Query(
        "text",
        vendor="apache",
        product="struts",
        severity="critical",
        cwe="CWE-89",
        kev=True,
        ransomware=True,
        nuclei=True,
        since="2026-01-01",
        min_score=9.0,
        min_epss=0.5,
    ).where()
    sql, args = where.build()
    for fragment in ("JOIN kev", "JOIN nuclei", "JOIN epss", "JOIN products", "JOIN weaknesses"):
        assert fragment in sql
    assert "apache" in str(args) and "CWE-89" in args


def test_epss_is_read_in_one_go(tmp_path: Path) -> None:
    db = _loaded(tmp_path)
    scores = db.epss_for(["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-9999"])
    assert scores["CVE-2026-0001"]["score"] == 0.94
    assert "CVE-2026-9999" not in scores
    assert db.epss_for([]) == {}


def test_the_kev_table_is_replaced_not_appended(tmp_path: Path) -> None:
    """CISA removes entries; a stale row would claim something still exploited."""
    db = CveDb(tmp_path)
    db.store_kev([{"cve": "CVE-1"}, {"cve": "CVE-2"}])
    db.store_kev([{"cve": "CVE-1"}])
    assert db.counts()["kev"] == 1
    assert db.kev_entry("CVE-2") is None


def test_ransomware_comes_back_as_a_boolean(tmp_path: Path) -> None:
    db = CveDb(tmp_path)
    db.store_kev([{"cve": "CVE-1", "ransomware": True}, {"cve": "CVE-2", "ransomware": False}])
    assert db.kev_entry("CVE-1")["ransomware"] is True  # type: ignore[index]
    assert db.kev_entry("CVE-2")["ransomware"] is False  # type: ignore[index]


def test_a_mark_survives_a_reopen(tmp_path: Path) -> None:
    CveDb(tmp_path).mark("kev_version", "2026.12.14")
    assert CveDb(tmp_path).marked("kev_version") == "2026.12.14"
    assert CveDb(tmp_path).marked("never-set") == ""
