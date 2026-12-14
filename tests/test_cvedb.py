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


# -- the query, and the rest of the search ------------------------------------------


def test_an_empty_query_is_unfiltered_and_lists_everything(tmp_path: Path) -> None:
    """The tracker opens on every CVE, newest first; no filter is implied."""
    assert cves.Query().filtered is False
    assert cves.Query(kev=True).filtered is True
    assert _loaded(tmp_path).search(cves.Query().where())["total"] == 3


def test_the_query_hands_every_filter_to_the_database() -> None:
    where = cves.Query(
        "text",
        vendor="apache",
        product="struts",
        version="2.5",
        severity="critical",
        cwe="CWE-89",
        kev=True,
        nuclei=True,
        since="2026-01-01",
        min_score=9.0,
        min_epss=0.5,
    ).where()
    sql, args = where.build()
    for fragment in ("cve_fts", "FROM kev", "FROM nuclei", "FROM epss", "products", "weaknesses"):
        assert fragment in sql
    assert "%apache%" in args and "CWE-89" in args and "critical" in args
    assert where.version == "2.5"


def test_days_becomes_a_published_since_date() -> None:
    where = cves.Query(days=30).where()
    assert where.since  # an ISO date thirty days back
    assert where.since > "2000-01-01"
    # The later of an explicit date and the window wins.
    assert cves.Query(days=30, since="2999-01-01").where().since == "2999-01-01"


def test_a_bad_severity_or_cwe_is_ignored_rather_than_matching_nothing() -> None:
    assert cves.Query(severity="extreme").severity == ""
    assert cves.Query(cwe="sql injection").cwe == ""
    assert cves.Query(cwe="cwe-79").cwe == "CWE-79"


def test_a_partial_cve_id_lists_what_it_could_be(tmp_path: Path) -> None:
    db = _loaded(tmp_path)
    assert [r["cve"] for r in db.search(Where("CVE-2026-000"))["rows"]] == [
        "CVE-2026-0002",
        "CVE-2026-0001",
    ]
    assert db.search(Where("cve-2024"))["total"] == 1
    assert db.search(Where("CVE-2026-0001"))["total"] == 1


def test_the_last_word_matches_as_you_type(tmp_path: Path) -> None:
    db = _loaded(tmp_path)
    assert db.search(Where("injec"))["total"] == 1
    assert db.search(Where("remote code exec"))["total"] == 1
    # Earlier words are whole words: "inj" is not "injection" unless typed last.
    assert db.search(Where("inj panel"))["total"] == 0
    assert db.search(Where("panel inj"))["total"] == 1


def test_the_text_index_follows_a_changed_description(tmp_path: Path) -> None:
    db = _loaded(tmp_path)
    db.store([_record("CVE-2026-0002", description="Path traversal in uploads")])
    assert db.search(Where("SQL injection"))["total"] == 0
    assert db.search(Where("traversal"))["total"] == 1


def test_a_rejected_cve_is_forgotten(tmp_path: Path) -> None:
    db = _loaded(tmp_path)
    db.forget(["CVE-2026-0001"])
    assert db.get("CVE-2026-0001") is None
    assert db.search(Where("struts"))["total"] == 1
    assert db.search(Where(product="struts"))["total"] == 1
    # Nothing of it is left behind in the filter tables either.
    with db._reader() as conn:
        for table in ("products", "weaknesses"):
            sql = f"SELECT COUNT(*) FROM {table} WHERE cve = ?"  # noqa: S608 - fixed names
            assert conn.execute(sql, ("CVE-2026-0001",)).fetchone()[0] == 0, table


def test_a_product_beyond_the_affected_cap_is_still_searchable(tmp_path: Path) -> None:
    """``affected`` is capped for display; ``products`` is what search indexes."""
    db = CveDb(tmp_path)
    db.store(
        [
            _record(
                "CVE-2026-0042",
                affected=[{"vendor": "cisco", "product": "ios", "versions": "*"}],
                products=[("cisco", "ios"), ("cisco", "ios_xe"), ("cisco", "nx-os")],
            )
        ]
    )
    assert db.search(Where(product="nx-os"))["total"] == 1
    assert db.search(Where(product="ios xe"))["total"] == 1


def test_ids_order_numerically_within_a_day(tmp_path: Path) -> None:
    """CVE-2026-10000 is newer than CVE-2026-9999, though it sorts before it as text."""
    db = CveDb(tmp_path)
    db.store([_record(c, published="2026-06-01") for c in ("CVE-2026-9999", "CVE-2026-10000")])
    assert [r["cve"] for r in db.search(Where())["rows"]] == ["CVE-2026-10000", "CVE-2026-9999"]


def _many(tmp_path: Path, n: int = 300) -> CveDb:
    db = CveDb(tmp_path)
    db.store(
        [
            _record(
                f"CVE-2026-{i:05d}",
                published=f"2026-{1 + i % 12:02d}-{1 + i % 28:02d}",
                weaknesses=["CWE-79"] if i % 3 else ["CWE-89"],
                description=f"common words plus {'rare' if i % 50 == 0 else 'usual'} bits",
            )
            for i in range(n)
        ]
    )
    return db


@pytest.mark.parametrize(
    "where",
    [Where(), Where(cwe="CWE-79"), Where(cwe="CWE-89"), Where("rare"), Where("common")],
    ids=["all", "dense", "medium", "sparse", "dense-text"],
)
def test_every_plan_pages_through_the_same_newest_first_order(tmp_path: Path, where: Where) -> None:
    """Dense filters walk the index, sparse ones sort, deep pages read backwards.

    Whichever is chosen, paging from the front must give exactly the order a
    single unpaged read gives, with nothing repeated or skipped.
    """
    db = _many(tmp_path)
    whole = db.search(where, start=0, size=1000)
    expected = [r["cve"] for r in whole["rows"]]
    assert len(expected) == whole["total"] > 0
    keys = [(db.get(c)["published"], int(c.rsplit("-", 1)[1])) for c in expected]  # type: ignore[index]
    assert keys == sorted(keys, reverse=True)
    paged = []
    for start in range(0, whole["total"], 7):
        page = db.search(where, start=start, size=7)
        assert page["total"] == whole["total"]
        paged += [r["cve"] for r in page["rows"]]
    assert paged == expected
    assert db.search(where, start=whole["total"], size=7)["rows"] == []


def test_a_count_is_not_served_stale_after_a_write(tmp_path: Path) -> None:
    db = _loaded(tmp_path)
    assert db.search(Where(product="struts"))["total"] == 2
    db.store([_record("CVE-2026-0077", affected=[{"vendor": "apache", "product": "struts",
                                                 "versions": "*"}])])  # fmt: skip
    assert db.search(Where(product="struts"))["total"] == 3
    assert db.counts()["cves"] == 4


# -- versions ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "bounds", "inside"),
    [
        ("2.14.1", ">= 2.0 < 2.15.0", True),
        ("2.15.0", ">= 2.0 < 2.15.0", False),
        ("2.10", "< 2.9", False),  # numeric, not text, comparison
        ("2.9", "< 2.10", True),
        ("1.0", "<= 1.0", True),
        ("1.0", "> 1.0", False),
        ("2.0-beta9", "< 2.0", True),  # a pre-release comes before the release
        ("5.10.1", "all versions", True),
        ("5.10.1", "5.10.1", True),
        ("5.10.2", "5.10.1", False),
        ("1.0", "-", False),
        ("", "< 2", False),
    ],
)
def test_version_ranges(version: str, bounds: str, inside: bool) -> None:
    from strix.interface.web.cvedb import version_in  # noqa: PLC0415

    assert version_in(version, bounds) is inside


def test_the_version_filter_keeps_only_covering_ranges(tmp_path: Path) -> None:
    db = CveDb(tmp_path)

    def log4j(versions: str) -> dict[str, str]:
        return {"vendor": "apache", "product": "log4j", "versions": versions}

    db.store(
        [
            _record("CVE-2021-0001", published="2021-12-10", affected=[log4j(">= 2.0 < 2.15.0")]),
            _record("CVE-2021-0002", published="2021-12-14", affected=[log4j(">= 2.15.0 < 2.16")]),
            _record(
                "CVE-2021-0003",
                published="2021-12-18",
                affected=[
                    {"vendor": "other", "product": "thing", "versions": "all versions"},
                    log4j("< 2.3"),
                ],
            ),
        ]
    )
    found = db.search(Where(product="log4j", version="2.14.1"))
    assert [r["cve"] for r in found["rows"]] == ["CVE-2021-0001"]
    assert found["total"] == 1
    # Another product's "all versions" on the same CVE does not count.
    assert db.search(Where(product="log4j", version="2.5"))["total"] == 1
    assert db.search(Where(product="log4j", version="2.15.0"))["total"] == 1


def test_an_older_database_is_upgraded_in_place(tmp_path: Path) -> None:
    """The previous release kept a KEV-only database without the text index."""
    import sqlite3  # noqa: PLC0415

    path = tmp_path / ".web" / "cves" / "cves.db"
    path.parent.mkdir(parents=True)
    old = sqlite3.connect(path)
    old.executescript(
        """CREATE TABLE cves (cve TEXT PRIMARY KEY, published TEXT, modified TEXT, status TEXT,
           description TEXT, score REAL, severity TEXT, vector TEXT, vendor TEXT,
           weaknesses TEXT, affected TEXT, refs TEXT, osv TEXT, fetched_at TEXT);
           CREATE TABLE products (cve TEXT, vendor TEXT, product TEXT,
           PRIMARY KEY (cve, vendor, product));
           CREATE TABLE epss (cve TEXT PRIMARY KEY, score REAL, percentile REAL, fetched_at TEXT);
           INSERT INTO cves (cve, published, description, severity, weaknesses, affected, refs)
           VALUES ('CVE-2021-44228', '2021-12-10', 'Log4Shell lookup injection', 'critical',
                   '[]', '[]', '[]');
           INSERT INTO products VALUES ('CVE-2021-44228', 'apache', 'log4j');"""
    )
    old.commit()
    old.close()
    db = CveDb(tmp_path)
    assert db.search(Where("log4shell"))["total"] == 1
    assert db.search(Where(product="log4j"))["total"] == 1
    assert db.get("CVE-2021-44228")["severity"] == "critical"  # type: ignore[index]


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
