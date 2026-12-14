"""The CVE tracker: lookups, enrichment, and turning a CVE into a 1-day."""

from __future__ import annotations

import urllib.error
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import cve_lab, cves, vendors
from strix.interface.web.lab_projects import LabError


if TYPE_CHECKING:
    from pathlib import Path


# -- where vendors are ---------------------------------------------------------------


def test_known_vendors_are_placed() -> None:
    hit = vendors.locate("Microsoft")
    assert hit == {"place": "Redmond, US", "lat": 47.67, "lon": -122.12}


def test_corporate_furniture_is_ignored() -> None:
    """"Cisco Systems, Inc." and "Cisco" are the same company."""
    assert vendors.locate("Cisco Systems, Inc.") == vendors.locate("Cisco")
    assert vendors.locate("JetBrains s.r.o.") == vendors.locate("JetBrains")


def test_a_name_ending_in_networks_still_resolves() -> None:
    """The noise-stripper eats "Networks", so both sides must be normalised."""
    assert vendors.locate("Palo Alto Networks") is not None
    assert vendors.locate("Juniper Networks") == vendors.locate("Juniper")


def test_a_vendor_field_carrying_the_product_too() -> None:
    assert vendors.locate("Fortinet FortiOS") == vendors.locate("Fortinet")


def test_an_unknown_vendor_gets_no_dot() -> None:
    """The point of the table: no position is better than an invented one."""
    assert vendors.locate("Some Obscure Router Co") is None
    assert vendors.locate("") is None
    assert vendors.locate("   ") is None


def test_every_coordinate_is_on_earth() -> None:
    for name, (place, lat, lon) in vendors.HQ.items():
        assert -90 <= lat <= 90, name
        assert -180 <= lon <= 180, name
        assert ", " in place, f"{name} should read 'City, CC'"


# -- reading an NVD record -----------------------------------------------------------

_RECORD: dict[str, Any] = {
    "id": "CVE-2021-44228",
    "published": "2021-12-10T10:15:09.143",
    "lastModified": "2025-04-03T01:03:51.193",
    "vulnStatus": "Analyzed",
    "descriptions": [
        {"lang": "es", "value": "No."},
        {"lang": "en", "value": "Apache Log4j2 JNDI features do not protect against…"},
    ],
    "metrics": {
        "cvssMetricV31": [
            {
                "cvssData": {
                    "baseScore": 10.0,
                    "baseSeverity": "CRITICAL",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                }
            }
        ],
        "cvssMetricV2": [{"cvssData": {"baseScore": 9.3, "vectorString": "AV:N/AC:M"}}],
    },
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-917"}]}],
    "configurations": [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "2.0",
                            "versionEndExcluding": "2.3.1",
                        },
                        {"criteria": "cpe:2.3:a:apache:log4j:2.15.0:*:*:*:*:*:*:*"},
                    ]
                }
            ]
        }
    ],
    "references": [{"url": "https://logging.apache.org/", "tags": ["Vendor Advisory"]}],
}


def test_the_record_is_read_into_something_the_ui_can_show() -> None:
    row = cves._row(_RECORD)
    assert row["cve"] == "CVE-2021-44228"
    assert row["published"] == "2021-12-10"
    assert row["score"] == 10.0
    assert row["severity"] == "critical"
    assert row["vector"].startswith("CVSS:3.1/")
    assert row["description"].startswith("Apache Log4j2")
    assert row["weaknesses"] == ["CWE-917"]


def test_version_ranges_are_readable() -> None:
    row = cves._row(_RECORD)
    assert {"vendor": "apache", "product": "log4j", "versions": ">= 2.0 < 2.3.1"} in row["affected"]
    assert {"vendor": "apache", "product": "log4j", "versions": "2.15.0"} in row["affected"]


def test_a_record_with_only_cvss_v2_still_gets_a_severity() -> None:
    """Old CVEs have no v3 metrics and no baseSeverity; band the score."""
    v2 = {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}]}
    record = {"id": "CVE-2014-0160", "metrics": v2}
    row = cves._row(record)
    assert row["score"] == 5.0
    assert row["severity"] == "medium"


def test_a_record_with_no_metrics_says_unknown_rather_than_zero() -> None:
    row = cves._row({"id": "CVE-2026-1", "metrics": {}})
    assert row["score"] is None
    assert row["severity"] == "unknown"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("cve-2021-44228", "CVE-2021-44228"), (" CVE-2026-1234 ", "CVE-2026-1234")],
)
def test_ids_are_accepted_however_they_are_typed(raw: str, expected: str) -> None:
    assert cves.clean_cve(raw) == expected


@pytest.mark.parametrize("raw", ["", "nope", "CVE-21-44228", "CVE-2021-4", "../../etc/passwd"])
def test_anything_that_is_not_a_cve_id_is_refused(raw: str) -> None:
    """The id becomes a cache filename, so it must be exactly a CVE id."""
    with pytest.raises(ValueError, match="not a CVE id"):
        cves.clean_cve(raw)


# -- OSV, and the 1-day pair ---------------------------------------------------------

_OSV = {
    "id": "CVE-2021-44228",
    "aliases": ["GHSA-jfh8-c2jp-5v3q"],
    "summary": "Remote code execution in Log4j",
    "affected": [
        {
            "package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
            "ranges": [
                {
                    "type": "GIT",
                    "repo": "https://github.com/apache/logging-log4j2",
                    "events": [{"introduced": "6b788fac"}, {"fixed": "38513a7d57343881f7bf58"}],
                },
                {"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.15.0"}]},
            ],
        }
    ],
}


def test_the_fixing_commit_is_read_out_of_the_git_range(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cves, "_get_json", lambda *_a, **_k: _OSV)
    osv = cves.fetch_osv("CVE-2021-44228")
    assert osv is not None
    assert osv["fixes"] == [
        {"repo": "https://github.com/apache/logging-log4j2", "fix": "38513a7d57343881f7bf58"}
    ]
    assert osv["packages"][0]["ecosystem"] == "Maven"


def test_a_version_range_is_not_mistaken_for_a_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only GIT ranges carry SHAs; "2.15.0" is not something to check out."""
    only_versions = {
        "id": "CVE-2026-1",
        "affected": [
            {"ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.15.0"}]}]},
        ],
    }
    monkeypatch.setattr(cves, "_get_json", lambda *_a, **_k: only_versions)
    osv = cves.fetch_osv("CVE-2026-1")
    assert osv is not None
    assert osv["fixes"] == []


def test_a_git_range_pointing_somewhere_unclonable_is_dropped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    odd = {
        "id": "CVE-2026-2",
        "affected": [
            {
                "ranges": [
                    {
                        "type": "GIT",
                        "repo": "file:///etc",
                        "events": [{"fixed": "a" * 40}],
                    }
                ]
            }
        ],
    }
    monkeypatch.setattr(cves, "_get_json", lambda *_a, **_k: odd)
    osv = cves.fetch_osv("CVE-2026-2")
    assert osv is not None
    assert osv["fixes"] == []


def test_osv_being_down_is_not_fatal(monkeypatch: pytest.MonkeyPatch) -> None:
    """A CVE is still worth reading without its 1-day pair."""

    def boom(*_a: Any, **_k: Any) -> Any:
        raise OSError("no route to host")

    monkeypatch.setattr(cves, "_get_json", boom)
    assert cves.fetch_osv("CVE-2021-44228") is None


def test_no_fixing_commit_means_no_one_day() -> None:
    assert cves.CveTracker.one_day_plan({"cve": "CVE-2026-1", "osv": None}) is None
    assert cves.CveTracker.one_day_plan({"cve": "CVE-2026-1", "osv": {"fixes": []}}) is None


def test_the_one_day_plan_is_a_repo_and_a_sha() -> None:
    plan = cves.CveTracker.one_day_plan(
        {
            "cve": "CVE-2021-44228",
            "osv": {
                "id": "CVE-2021-44228",
                "fixes": [
                    {"repo": "https://github.com/apache/logging-log4j2", "fix": "38513a7d"},
                    {"repo": "https://github.com/apache/logging-log4j2", "fix": "deadbeef"},
                ],
            },
        }
    )
    assert plan == {
        "repo": "https://github.com/apache/logging-log4j2",
        "fix": "38513a7d",
        "advisory": "CVE-2021-44228",
        "alternatives": [{"repo": "https://github.com/apache/logging-log4j2", "fix": "deadbeef"}],
    }


# -- enrichment from the feed's indexes ----------------------------------------------


def _tracker(
    tmp_path: Path,
    *,
    kev: list[dict[str, Any]] | None = None,
    nuclei: list[str] | None = None,
) -> cves.CveTracker:
    tracker = cves.CveTracker(tmp_path)
    tracker.db.store_kev(kev or [])
    tracker.db.store_nuclei(nuclei or [])
    return tracker


def test_kev_and_nuclei_come_from_the_local_database(tmp_path: Path) -> None:
    tracker = _tracker(
        tmp_path,
        kev=[{"cve": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
              "vendor": "Apache"}],
        nuclei=["CVE-2021-44228"],
    )
    enriched = tracker._enrich({"cve": "CVE-2021-44228", "vendor": "siemens"})
    assert enriched["kev"]["due"] == "2021-12-24"
    assert enriched["nuclei"] is True
    # KEV names the vendor who owns the bug; CPE often lists someone else first.
    assert enriched["where"]["place"] == "Wilmington, US"


def test_a_cve_in_neither_index_says_so(tmp_path: Path) -> None:
    tracker = _tracker(tmp_path)
    enriched = tracker._enrich({"cve": "CVE-2026-9999", "vendor": ""})
    assert enriched["kev"] is None
    assert enriched["nuclei"] is False
    assert enriched["where"] is None


def test_an_empty_database_is_not_fatal(tmp_path: Path) -> None:
    """The tracker works before the feed has ever run."""
    tracker = cves.CveTracker(tmp_path)
    assert tracker.db.counts() == {"cves": 0, "kev": 0, "nuclei": 0, "epss": 0}
    assert tracker._enrich({"cve": "CVE-2026-1"})["kev"] is None


def test_the_list_view_marks_kev_rows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tracker = _tracker(tmp_path, kev=[{"cve": "CVE-1"}], nuclei=["CVE-2"])
    monkeypatch.setattr(
        cves, "fetch_epss", lambda _ids: {"CVE-1": {"score": 0.9, "percentile": 1.0}}
    )
    rows = tracker.enrich_rows([{"cve": "CVE-1"}, {"cve": "CVE-2"}])
    assert [r["kev"] for r in rows] == [True, False]
    assert [r["nuclei"] for r in rows] == [False, True]
    assert rows[0]["epss"] == {"score": 0.9, "percentile": 1.0}
    assert rows[1]["epss"] is None


def test_epss_being_down_does_not_lose_the_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tracker = _tracker(tmp_path, kev=[{"cve": "CVE-1"}])

    def boom(_ids: Any) -> Any:
        raise OSError("timed out")

    monkeypatch.setattr(cves, "fetch_epss", boom)
    rows = tracker.enrich_rows([{"cve": "CVE-1"}])
    assert rows[0]["kev"] is True
    assert rows[0]["epss"] is None


def test_the_sync_fills_the_database_from_the_feeds_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The feed already fetched KEV and nuclei; the tracker must not re-fetch."""
    tracker = cves.CveTracker(tmp_path)
    monkeypatch.setattr(
        cves,
        "_page",
        lambda _p: {"total": 1, "rows": [{"cve": "CVE-1", "severity": "critical"}]},
    )
    monkeypatch.setattr(cves, "fetch_epss_many", lambda _ids: {})
    kev = {
        "version": "2026.12.14",
        "entries": [
            {"cve": "CVE-1", "added": "2026-01-01", "due": "2026-01-15", "ransomware": True}
        ],
    }
    done = tracker.sync(kev=kev, nuclei={"CVE-1", "CVE-2"})
    assert done == {"kev": 1, "nuclei": 2, "cves": 1}
    assert tracker.db.counts() == {"cves": 1, "kev": 1, "nuclei": 2, "epss": 0}

    # The catalogue has not moved, so the heavy NVD pull is skipped.
    again = tracker.sync(kev=kev, nuclei={"CVE-1", "CVE-2"})
    assert again["cves"] == 0


# -- caching -------------------------------------------------------------------------


def test_a_cve_is_fetched_once_and_then_read_from_the_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CVE records barely change; re-fetching one per page view is waste."""
    calls: list[str] = []

    def fetch(cve: str) -> dict[str, Any]:
        calls.append(cve)
        return {"cve": cve, "vendor": "Microsoft", "description": "x"}

    monkeypatch.setattr(cves, "fetch_nvd", fetch)
    monkeypatch.setattr(cves, "fetch_epss", lambda _ids: {})
    monkeypatch.setattr(cves, "fetch_osv", lambda _cve: {"id": "x", "fixes": []})
    tracker = _tracker(tmp_path)

    first = tracker.detail("CVE-2026-1234")
    second = tracker.detail("CVE-2026-1234")
    assert calls == ["CVE-2026-1234"]
    assert first["cve"] == second["cve"] == "CVE-2026-1234"


def test_refresh_goes_back_to_the_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(
        cves, "fetch_nvd", lambda cve: (calls.append(cve), {"cve": cve, "vendor": ""})[1]
    )
    monkeypatch.setattr(cves, "fetch_epss", lambda _ids: {})
    monkeypatch.setattr(cves, "fetch_osv", lambda _cve: {"id": "x", "fixes": []})
    tracker = _tracker(tmp_path)
    tracker.detail("CVE-2026-1111")
    tracker.detail("CVE-2026-1111", refresh=True)
    assert len(calls) == 2


def test_a_cve_nvd_has_never_heard_of_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cves, "fetch_nvd", lambda _cve: None)
    with pytest.raises(cves.NotFoundError, match="not in the National Vulnerability Database"):
        _tracker(tmp_path).detail("CVE-2026-9999")


# -- the lab hand-off ----------------------------------------------------------------


class _Projects:
    def __init__(self, existing: list[dict[str, Any]] | None = None) -> None:
        self.items = list(existing or [])
        self.created: list[dict[str, Any]] = []

    def all(self) -> list[dict[str, Any]]:
        return self.items

    def create(self, body: dict[str, Any]) -> dict[str, Any]:
        self.created.append(body)
        project = {"id": "p1", "state": "cloning", **body}
        self.items.append(project)
        return project


class _Lab:
    def __init__(self, projects: _Projects) -> None:
        self.projects = projects
        self.launched: list[tuple[str, dict[str, Any]]] = []

    def launch_one_day(self, project_id: str, body: dict[str, Any]) -> str:
        self.launched.append((project_id, body))
        return "run-1"


class _Tracker:
    def __init__(self, detail: dict[str, Any]) -> None:
        self._detail = detail

    def detail(self, _cve: Any, **_k: Any) -> dict[str, Any]:
        return self._detail


_READY = {
    "cve": "CVE-2021-44228",
    "description": "Log4Shell",
    "severity": "critical",
    "one_day": {
        "repo": "https://github.com/apache/logging-log4j2",
        "fix": "38513a7d",
        "advisory": "CVE-2021-44228",
        "alternatives": [],
    },
}


def test_a_cve_with_no_fix_cannot_become_a_one_day() -> None:
    tracker = _Tracker(
        {"cve": "CVE-2026-1", "one_day": None, "description": "", "severity": "high"}
    )
    with pytest.raises(cves.NotFoundError, match="no public fixing commit"):
        cve_lab.plan(tracker, "CVE-2026-1")  # type: ignore[arg-type]


def test_preparing_creates_the_project_for_the_cves_repository() -> None:
    projects = _Projects()
    lab = _Lab(projects)
    prepared = cve_lab.prepare(lab, _Tracker(_READY), "CVE-2021-44228")  # type: ignore[arg-type]
    assert projects.created == [
        {"repo_url": "https://github.com/apache/logging-log4j2", "name": "logging-log4j2"}
    ]
    assert prepared["created"] is True
    assert prepared["ready"] is False
    assert prepared["fix"] == "38513a7d"


def test_an_existing_project_for_that_repository_is_reused() -> None:
    projects = _Projects(
        [
            {
                "id": "old",
                "repo_url": "git@github.com:apache/logging-log4j2.git",
                "state": "ready",
                "name": "log4j2",
            }
        ]
    )
    lab = _Lab(projects)
    prepared = cve_lab.prepare(lab, _Tracker(_READY), "CVE-2021-44228")  # type: ignore[arg-type]
    assert projects.created == []
    assert prepared["project_id"] == "old"
    assert prepared["ready"] is True


def test_launching_waits_for_the_clone() -> None:
    lab = _Lab(_Projects())
    with pytest.raises(LabError, match="still cloning"):
        cve_lab.launch(lab, _Tracker(_READY), "CVE-2021-44228")  # type: ignore[arg-type]
    assert lab.launched == []


def test_launching_hands_the_lab_the_commit_and_the_advisory() -> None:
    projects = _Projects(
        [{"id": "p9", "repo_url": "https://github.com/apache/logging-log4j2", "state": "ready"}]
    )
    lab = _Lab(projects)
    run = cve_lab.launch(lab, _Tracker(_READY), "CVE-2021-44228")  # type: ignore[arg-type]
    assert run == "run-1"
    project_id, body = lab.launched[0]
    assert project_id == "p9"
    assert body["fix"] == "38513a7d"
    assert body["advisory"]["id"] == "CVE-2021-44228"


# -- search ordering -----------------------------------------------------------------


def test_search_opens_on_the_newest_not_on_1988(monkeypatch: pytest.MonkeyPatch) -> None:
    """NVD indexes oldest-first with no sort parameter, so page in from the end."""
    asked: list[str] = []

    def fake(url: str, **_k: Any) -> dict[str, Any]:
        asked.append(url)
        if "resultsPerPage=1&" in url or url.endswith("resultsPerPage=1"):
            return {"totalResults": 1000, "vulnerabilities": []}
        return {
            "totalResults": 1000,
            # NVD hands back the window ascending; the newest is last.
            "vulnerabilities": [
                {"cve": {"id": "CVE-2026-0001", "published": "2026-01-01T00:00:00"}},
                {"cve": {"id": "CVE-2026-0002", "published": "2026-02-01T00:00:00"}},
            ],
        }

    monkeypatch.setattr(cves, "nvd", fake)
    found = cves.search_nvd(cves.Query("strapi"), size=2)
    assert [row["cve"] for row in found["rows"]] == ["CVE-2026-0002", "CVE-2026-0001"]
    assert found["total"] == 1000
    # The second request asks for the last two of the thousand.
    assert "startIndex=998" in asked[1]


def test_paging_walks_backwards_from_the_newest(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def fake(url: str, **_k: Any) -> dict[str, Any]:
        asked.append(url)
        return {"totalResults": 100, "vulnerabilities": []}

    monkeypatch.setattr(cves, "nvd", fake)
    cves.search_nvd(cves.Query("x"), start=40, size=40)
    assert "startIndex=20" in asked[1]


def test_an_exact_cve_id_skips_the_ordering_dance(monkeypatch: pytest.MonkeyPatch) -> None:
    """One result needs no total and no second request."""
    asked: list[str] = []

    def fake(url: str, **_k: Any) -> dict[str, Any]:
        asked.append(url)
        return {"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2021-44228"}}]}

    monkeypatch.setattr(cves, "nvd", fake)
    found = cves.search_nvd(cves.Query("cve-2021-44228"))
    assert len(asked) == 1
    assert "cveId=CVE-2021-44228" in asked[0]
    assert [row["cve"] for row in found["rows"]] == ["CVE-2021-44228"]


def test_a_search_that_matches_nothing_asks_for_nothing_more(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[str] = []

    def fake(url: str, **_k: Any) -> dict[str, Any]:
        asked.append(url)
        return {"totalResults": 0, "vulnerabilities": []}

    monkeypatch.setattr(cves, "nvd", fake)
    assert cves.search_nvd(cves.Query("zzzzzzzz")) == {"total": 0, "rows": []}
    assert len(asked) == 1


def test_a_short_query_is_not_sent_as_a_keyword(monkeypatch: pytest.MonkeyPatch) -> None:
    """NVD rejects a one-letter keyword; treat it as no filter at all."""
    asked: list[str] = []
    monkeypatch.setattr(
        cves,
        "nvd",
        lambda url, **_k: (asked.append(url), {"totalResults": 5, "vulnerabilities": []})[1],
    )
    cves.search_nvd(cves.Query("ab", severity="critical"))
    assert "keywordSearch" not in asked[0]
    assert "cvssV3Severity=CRITICAL" in asked[0]


def test_the_advisorys_own_vendor_leads_the_affected_list(tmp_path: Path) -> None:
    """Log4Shell's CPE list opens with Siemens appliances; Apache belongs first."""
    tracker = _tracker(tmp_path, kev=[{"cve": "CVE-2021-44228", "vendor": "Apache"}])
    enriched = tracker._enrich(
        {
            "cve": "CVE-2021-44228",
            "vendor": "siemens",
            "affected": [
                {"vendor": "siemens", "product": "comos", "versions": "< 10.4.2"},
                {"vendor": "apache", "product": "log4j", "versions": ">= 2.0 < 2.3.1"},
                {"vendor": "siemens", "product": "capital", "versions": "2019.1"},
            ],
        }
    )
    assert [row["vendor"] for row in enriched["affected"]] == ["apache", "siemens", "siemens"]
    # Nothing is dropped in the reshuffle.
    assert len(enriched["affected"]) == 3


def test_an_affected_list_with_no_match_is_left_alone(tmp_path: Path) -> None:
    tracker = _tracker(tmp_path)
    rows = [
        {"vendor": "a", "product": "x", "versions": "1"},
        {"vendor": "b", "product": "y", "versions": "2"},
    ]
    enriched = tracker._enrich({"cve": "CVE-2026-1", "vendor": "nobody", "affected": rows})
    assert enriched["affected"] == rows


# -- the NVD rate limiter ------------------------------------------------------------


def test_a_burst_goes_straight_through(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first search of the day must not wait out an artificial gap."""
    cves._recent.clear()
    slept: list[float] = []
    monkeypatch.setattr(cves.time, "sleep", slept.append)
    for _ in range(cves._NO_KEY_BUDGET):
        cves._take_a_slot(cves._NO_KEY_BUDGET)
    assert slept == []


def test_the_window_holds_once_the_budget_is_spent(monkeypatch: pytest.MonkeyPatch) -> None:
    cves._recent.clear()
    clock = [1000.0]
    slept: list[float] = []
    monkeypatch.setattr(cves.time, "monotonic", lambda: clock[0])

    def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(cves.time, "sleep", fake_sleep)
    for _ in range(cves._NO_KEY_BUDGET + 1):
        cves._take_a_slot(cves._NO_KEY_BUDGET)
    # The sixth waits out the oldest call, and no longer.
    assert slept and sum(slept) == pytest.approx(cves._WINDOW, abs=0.05)


def test_old_calls_leave_the_window(monkeypatch: pytest.MonkeyPatch) -> None:
    cves._recent.clear()
    clock = [1000.0]
    monkeypatch.setattr(cves.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(cves.time, "sleep", lambda _s: pytest.fail("should not have waited"))
    for _ in range(cves._NO_KEY_BUDGET):
        cves._take_a_slot(cves._NO_KEY_BUDGET)
    clock[0] += cves._WINDOW + 1
    cves._take_a_slot(cves._NO_KEY_BUDGET)
    assert len(cves._recent) == 1


def test_a_key_raises_the_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NVD_API_KEY", "  secret  ")
    assert cves.api_key() == "secret"
    monkeypatch.delenv("NVD_API_KEY")
    assert cves.api_key() == ""
    assert cves._KEYED_BUDGET > cves._NO_KEY_BUDGET


def test_a_refusal_is_retried_then_given_up_on(monkeypatch: pytest.MonkeyPatch) -> None:
    cves._recent.clear()
    monkeypatch.setattr(cves.time, "sleep", lambda _s: None)
    calls: list[int] = []

    def refuse(*_a: Any, **_k: Any) -> Any:
        calls.append(1)
        raise urllib.error.HTTPError("u", 403, "Forbidden", {}, None)  # type: ignore[arg-type]

    monkeypatch.setattr(cves, "_get_json", refuse)
    with pytest.raises(urllib.error.HTTPError):
        cves.nvd("https://example.test/")
    assert len(calls) == cves._NVD_ATTEMPTS


def test_a_real_error_is_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 404 means the query was wrong; asking twice more will not help."""
    cves._recent.clear()
    monkeypatch.setattr(cves.time, "sleep", lambda _s: None)
    calls: list[int] = []

    def missing(*_a: Any, **_k: Any) -> Any:
        calls.append(1)
        raise urllib.error.HTTPError("u", 404, "Not Found", {}, None)  # type: ignore[arg-type]

    monkeypatch.setattr(cves, "_get_json", missing)
    with pytest.raises(urllib.error.HTTPError):
        cves.nvd("https://example.test/")
    assert len(calls) == 1
