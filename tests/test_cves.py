"""The CVE tracker: lookups, enrichment, and turning a CVE into a 1-day."""

from __future__ import annotations

import hashlib
import json
import threading
import time
import urllib.error
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import cve_lab, cves, vendors
from strix.interface.web.lab_projects import LabError


if TYPE_CHECKING:
    from collections.abc import Sequence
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


def test_osv_being_down_raises_so_it_is_asked_again_later(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An outage is not an answer: storing it would hide the 1-day for good."""

    def boom(*_a: Any, **_k: Any) -> Any:
        raise OSError("no route to host")

    monkeypatch.setattr(cves, "_get_json", boom)
    with pytest.raises(OSError):
        cves.fetch_osv("CVE-2021-44228")


def test_osv_not_knowing_a_cve_is_an_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(*_a: Any, **_k: Any) -> Any:
        raise urllib.error.HTTPError("u", 404, "Not Found", {}, None)  # type: ignore[arg-type]

    monkeypatch.setattr(cves, "_get_json", missing)
    found = cves.fetch_osv("CVE-2026-0001")
    assert found["missing"] is True
    assert found["fixes"] == []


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


def _record(cve: str, **over: Any) -> dict[str, Any]:
    return {
        "cve": cve,
        "published": "2026-06-01",
        "description": f"Something in {cve}",
        "severity": "high",
        "score": 8.0,
        "vendor": "microsoft",
        "weaknesses": [],
        "affected": [],
        "references": [],
        **over,
    }


def test_the_list_carries_kev_nuclei_and_epss(tmp_path: Path) -> None:
    tracker = _tracker(tmp_path, kev=[{"cve": "CVE-2026-0001"}], nuclei=["CVE-2026-0002"])
    tracker.db.store([_record("CVE-2026-0001"), _record("CVE-2026-0002")])
    tracker.db.store_epss({"CVE-2026-0001": {"score": 0.9, "percentile": 1.0}})
    rows = {r["cve"]: r for r in tracker.search(cves.Query())["rows"]}
    assert rows["CVE-2026-0001"]["kev"] is True
    assert rows["CVE-2026-0001"]["nuclei"] is False
    assert rows["CVE-2026-0001"]["epss"] == {"score": 0.9, "percentile": 1.0}
    assert rows["CVE-2026-0002"]["nuclei"] is True
    assert rows["CVE-2026-0002"]["epss"] is None


def test_searching_never_touches_the_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("a search went to the network")

    monkeypatch.setattr(cves, "_get_json", boom)
    monkeypatch.setattr(cves, "nvd", boom)
    tracker = _tracker(tmp_path)
    tracker.db.store([_record("CVE-2026-0001", description="heap overflow in the parser")])
    assert tracker.search(cves.Query("overflow"))["total"] == 1
    assert tracker.search(cves.Query(vendor="nobody"))["total"] == 0


def test_a_page_never_exceeds_the_cap(tmp_path: Path) -> None:
    tracker = _tracker(tmp_path)
    tracker.db.store([_record(f"CVE-2026-{i:04d}") for i in range(150)])
    found = tracker.search(cves.Query(), size=10_000)
    assert len(found["rows"]) == cves.MAX_PAGE_SIZE
    assert found["total"] == 150


def test_the_feeds_handover_stores_kev_and_nuclei(tmp_path: Path) -> None:
    """The feed already fetched KEV and nuclei; the tracker only files them."""
    tracker = cves.CveTracker(tmp_path)
    kev = {"entries": [{"cve": "CVE-1", "added": "2026-01-01", "ransomware": True}]}
    assert tracker.sync(kev=kev, nuclei={"CVE-1", "CVE-2"}) == {"kev": 1, "nuclei": 2}
    assert tracker.db.counts()["kev"] == 1
    assert tracker.db.kev_entry("CVE-1")["ransomware"] is True  # type: ignore[index]


# -- one CVE -------------------------------------------------------------------------


def test_a_stored_cve_is_served_without_the_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("went to the network")

    monkeypatch.setattr(cves, "fetch_nvd", boom)
    monkeypatch.setattr(cves, "fetch_osv", boom)
    tracker = _tracker(tmp_path)
    tracker.db.store([_record("CVE-2026-1234")])
    found = tracker.detail("CVE-2026-1234")
    assert found["cve"] == "CVE-2026-1234"
    # OSV has not been asked yet, and the page knows to ask.
    assert found["osv_checked"] is False
    assert found["one_day"] is None


def test_a_cve_newer_than_the_last_sync_is_fetched_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def fetch(cve: str) -> dict[str, Any]:
        calls.append(cve)
        return _record(cve)

    monkeypatch.setattr(cves, "fetch_nvd", fetch)
    tracker = _tracker(tmp_path)
    tracker.detail("CVE-2026-1234")
    tracker.detail("CVE-2026-1234")
    assert calls == ["CVE-2026-1234"]
    assert tracker.search(cves.Query("CVE-2026-1234"))["total"] == 1


def test_a_cve_nvd_has_never_heard_of_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cves, "fetch_nvd", lambda _cve: None)
    with pytest.raises(cves.NotFoundError, match="not in the National Vulnerability Database"):
        _tracker(tmp_path).detail("CVE-2026-9999")


def test_nvd_down_for_an_unknown_cve_is_a_not_found_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(_cve: str) -> Any:
        raise OSError("timed out")

    monkeypatch.setattr(cves, "fetch_nvd", boom)
    with pytest.raises(cves.NotFoundError, match="could not be asked"):
        _tracker(tmp_path).detail("CVE-2026-9999")


def test_osv_is_asked_once_and_remembered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def osv(cve: str) -> dict[str, Any]:
        calls.append(cve)
        return {"id": cve, "fixes": [{"repo": "https://github.com/a/b", "fix": "abcdef1"}]}

    monkeypatch.setattr(cves, "fetch_osv", osv)
    tracker = _tracker(tmp_path)
    tracker.db.store([_record("CVE-2026-1234")])
    first = tracker.one_day("CVE-2026-1234")
    again = tracker.one_day("CVE-2026-1234")
    assert calls == ["CVE-2026-1234"]
    assert first == again
    assert first["one_day"]["fix"] == "abcdef1"
    assert tracker.detail("CVE-2026-1234")["osv_checked"] is True


def test_with_feeds_off_nothing_reaches_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """STRIX_WEB_FEEDS=0 means no outbound request, from any path."""
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")

    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("went to the network with feeds off")

    monkeypatch.setattr(cves, "fetch_nvd", boom)
    monkeypatch.setattr(cves, "fetch_osv", boom)
    tracker = _tracker(tmp_path)
    tracker.db.store([_record("CVE-2026-1234")])
    # What is stored is still served in full.
    assert tracker.detail("CVE-2026-1234")["cve"] == "CVE-2026-1234"
    assert tracker.one_day("CVE-2026-1234")["checked"] is False
    with pytest.raises(cves.NotFoundError, match="outbound feeds are off"):
        tracker.detail("CVE-2026-9999")


def test_an_osv_outage_is_not_remembered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(_cve: str) -> Any:
        raise OSError("down")

    monkeypatch.setattr(cves, "fetch_osv", boom)
    tracker = _tracker(tmp_path)
    tracker.db.store([_record("CVE-2026-1234")])
    assert tracker.one_day("CVE-2026-1234") == {
        "cve": "CVE-2026-1234", "checked": False, "one_day": None,
    }  # fmt: skip
    assert tracker.detail("CVE-2026-1234")["osv_checked"] is False


# -- keeping the copy current --------------------------------------------------------


class _Feeds:
    def __init__(self, fail: set[str] | None = None) -> None:
        self.loaded: list[str] = []
        self.fail = fail or set()

    def load_feed(self, _db: Any, name: str, **_k: Any) -> int:
        if name in self.fail:
            raise OSError(f"{name} unreachable")
        self.loaded.append(name)
        return 10

    def load_epss(self, _db: Any, **_k: Any) -> int:
        self.loaded.append("epss")
        return 5


def _sync(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, feeds: _Feeds) -> cves.CveSync:
    from strix.interface.web import nvdfeeds  # noqa: PLC0415

    monkeypatch.setattr(nvdfeeds, "load_feed", feeds.load_feed)
    monkeypatch.setattr(nvdfeeds, "load_epss", feeds.load_epss)
    # Neither the API catch-up nor the exploit indexes go to the network here.
    monkeypatch.setattr(nvdfeeds, "catch_up", lambda _db, **_: 0)
    monkeypatch.setattr(cves.exploit_index, "load_all", lambda _db, **_: {})
    return cves.CveTracker(tmp_path).updater


def test_the_first_sync_builds_every_year_newest_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    feeds = _Feeds()
    sync = _sync(tmp_path, monkeypatch, feeds)
    status = sync.run_once()
    years = [n for n in feeds.loaded if n.isdigit()]
    assert years == sorted(years, reverse=True)
    assert years[-1] == "2002"
    assert feeds.loaded[-1] == "epss"
    assert status["built"] is True
    assert status["state"] == "idle"


def test_later_syncs_only_read_the_rolling_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    feeds = _Feeds()
    sync = _sync(tmp_path, monkeypatch, feeds)
    sync.run_once()
    feeds.loaded.clear()
    sync.run_once()
    assert feeds.loaded == ["modified", "recent", "epss"]


def test_a_failed_year_means_the_build_is_not_finished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    feeds = _Feeds(fail={"2019"})
    sync = _sync(tmp_path, monkeypatch, feeds)
    status = sync.run_once()
    assert status["built"] is False
    assert status["state"] == "failed"
    assert "2019" in status["error"]
    # The other years still loaded, and the next run tries the whole set again.
    assert "2018" in feeds.loaded
    feeds.fail.clear()
    feeds.loaded.clear()
    sync.run_once()
    assert "2019" in feeds.loaded


def test_an_instance_off_for_longer_than_the_rolling_window_rebuilds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    feeds = _Feeds()
    sync = _sync(tmp_path, monkeypatch, feeds)
    sync.run_once()
    sync.db.mark("synced_at", "2026-01-01T00:00:00+00:00")
    feeds.loaded.clear()
    sync.run_once()
    assert "2002" in feeds.loaded


def test_with_feeds_off_nothing_is_fetched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    feeds = _Feeds()
    sync = _sync(tmp_path, monkeypatch, feeds)
    sync.start()
    assert sync._thread is None
    assert sync.status()["state"] == "off"


# -- the lab hand-off ----------------------------------------------------------------


class _Projects:
    def __init__(self, existing: list[dict[str, Any]] | None = None) -> None:
        self.items = {p["id"]: p for p in existing or []}
        self.created: list[dict[str, Any]] = []
        self.configs: list[dict[str, Any]] = []
        self.fetched = 0
        self.known = {"38513a7d", "38513a7d57343881f7bf58f37e67d6a87e0a47c5"}
        self.release_commit = False
        self.asked_with: list[str] = []

    def all(self) -> list[dict[str, Any]]:
        return list(self.items.values())

    def create(self, body: dict[str, Any]) -> dict[str, Any]:
        self.created.append(body)
        project = {"id": "p1", "state": "cloning", "deploy": {}, **body}
        self.items["p1"] = project
        return project

    def require(self, pid: str) -> dict[str, Any]:
        project = self.items[pid]
        # Each look finds the clone a step further along.
        if project["state"] == "cloning":
            project["state"] = "ready"
        return project

    def reclone(self, pid: str) -> dict[str, Any]:
        self.items[pid]["state"] = "cloning"
        return self.items[pid]

    def fetch(self, _pid: str) -> None:
        self.fetched += 1
        self.known.add("feedface")

    def resolve(self, _pid: str, ref: str) -> str:
        if ref not in self.known:
            raise LabError(f"'{ref}' is not a commit in this repository (try fetching first).")
        return ref

    def commit_info(self, _pid: str, sha: str) -> dict[str, Any]:
        return {"sha": sha, "parents": ["parent0"], "subject": "a commit"}

    def one_day_refs(
        self, pid: str, fix_ref: str, *, advisory_ids: Sequence[str] = ()
    ) -> dict[str, str]:
        self.asked_with = list(advisory_ids)
        fix = self.resolve(pid, fix_ref)
        if self.release_commit:
            # What a real advisory naming a release gives back.
            return {"fix": fix, "vulnerable": "v1.0tag", "kind": "release",
                    "note": "only changes release metadata"}  # fmt: skip
        return {"fix": fix, "vulnerable": "parent0", "kind": "patch", "note": ""}

    def set_notes(self, pid: str, notes: str) -> None:
        self.items[pid]["install_notes"] = notes

    # -- a vendor build's downloaded versions --------------------------------

    dists_root: Path | None = None

    def update(self, pid: str, change: Any) -> None:
        change(self.items[pid])

    def dists_dir(self, pid: str) -> Path:
        assert self.dists_root is not None
        folder = self.dists_root / pid
        folder.mkdir(parents=True, exist_ok=True)
        return folder

    def check_dist(self, _pid: str, name: str, _size: int | None = None) -> str:
        return name

    def adopt_dist(self, pid: str, name: str, incoming: Path) -> dict[str, Any]:
        kept = incoming.with_name(name)
        incoming.replace(kept)
        record = {"id": f"dist-{name}", "name": name, "file": kept.name}
        self.items[pid].setdefault("dists", {})[record["id"]] = record
        self.known.add(name)
        return record

    def set_config(self, pid: str, body: dict[str, Any]) -> dict[str, Any]:
        self.configs.append(body)
        self.items[pid].setdefault("deploy", {}).update(body.get("deploy") or {})
        return self.items[pid]


class _Setup:
    def __init__(self, outcome: str = "done") -> None:
        self.outcome = outcome
        self.started: list[tuple[str, dict[str, Any]]] = []
        self.release = threading.Event()
        self.release.set()
        self.log = "building the image\n"
        self.attempts = 1
        self.stopped: list[str] = []

    def start(self, pid: str, body: dict[str, Any]) -> dict[str, Any]:
        self.started.append((pid, body))
        if self.outcome == "refuse":
            raise LabError("No model is configured for the setup agent.")
        return {}

    def status(self, _pid: str) -> dict[str, Any]:
        if not self.release.is_set():
            return {"state": "running", "log": self.log, "attempts": self.attempts}
        return {"state": self.outcome, "error": "compose never came up",
                "log": self.log, "attempts": self.attempts}  # fmt: skip

    def stop(self, pid: str) -> None:
        self.stopped.append(pid)


class _Lab:
    def __init__(self, projects: _Projects, setup: _Setup | None = None) -> None:
        self.projects = projects
        self.setup = setup or _Setup()
        self.launched: list[tuple[str, dict[str, Any]]] = []

    def launch_one_day(self, project_id: str, body: dict[str, Any]) -> str:
        project = self.projects.items[project_id]
        deploy = project.get("deploy") or {}
        if deploy.get("mode") == "auto" and not (deploy.get("recipe") or {}).get("compose"):
            raise LabError("Generate the deployment first (Setup -> Set up with AI).")
        self.launched.append((project_id, body))
        return "run-1"


class _Tracker:
    def __init__(self, detail: dict[str, Any], vendor: dict[str, Any] | None = None) -> None:
        self._detail = detail
        self._vendor = vendor or {"product": None, "references": [], "vulhub": None}

    def detail(self, _cve: Any, **_k: Any) -> dict[str, Any]:
        return self._detail

    def vendor(self, cve: Any, **_k: Any) -> dict[str, Any]:
        return {"cve": str(cve), **self._vendor}


_READY = {
    "cve": "CVE-2021-44228",
    "description": "Log4Shell",
    "severity": "critical",
    "weaknesses": ["CWE-502"],
    "osv": {"id": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-44228"], "details": "JNDI"},
    "one_day": {
        "repo": "https://github.com/apache/logging-log4j2",
        "fix": "38513a7d",
        "advisory": "GHSA-jfh8-c2jp-5v3q",
        "alternatives": [],
    },
}


def _hunts(
    tmp_path: Path,
    lab: _Lab,
    detail: dict[str, Any] | None = None,
    vendor: dict[str, Any] | None = None,
) -> cve_lab.Hunts:
    return cve_lab.Hunts(
        tmp_path,
        lab,  # type: ignore[arg-type]
        _Tracker(detail or _READY, vendor),  # type: ignore[arg-type]
        sleep=lambda _s: None,
    )


_CONFLUENCE = {
    "vendor": "atlassian",
    "product": "confluence_data_center",
    "bounds": ["8.0.0 <= v < 8.5.4"],
    "references": [],
    "vulhub": None,
    "image": {"name": "atlassian/confluence", "official": False},
    "vulnerable": "8.5.3",
    "fixed": "8.5.4",
    "ai": None,
}


def test_a_vendor_cve_hunts_the_vendor_image_in_two_versions(tmp_path: Path) -> None:
    """No fixing commit, but the vendor publishes an image: still one click."""
    projects = _Projects()
    lab = _Lab(projects)
    detail = {"cve": "CVE-2023-22527", "one_day": None, "description": "OGNL injection",
              "severity": "critical", "weaknesses": ["CWE-74"]}  # fmt: skip
    hunts = _hunts(tmp_path, lab, detail, _CONFLUENCE)
    started = hunts.start("CVE-2023-22527")
    assert started["kind"] == "vendor"
    assert started["repo"] == "atlassian/confluence"
    hunt = _finish(hunts, "CVE-2023-22527")

    assert hunt["state"] == "running", hunt
    assert projects.created == [
        {"kind": "product", "name": "Confluence Data Center", "image": "atlassian/confluence"}
    ]
    # The image is known: no clone, and no setup agent working out a deployment.
    assert lab.setup.started == []
    pid, body = lab.launched[0]
    assert body["vulnerable"] == "8.5.3"
    assert body["fix"] == "8.5.4"
    assert body["advisory"]["id"] == "CVE-2023-22527"
    assert body["advisory"]["cwes"] == ["CWE-74"]
    assert "8.5.3" in projects.items[pid]["install_notes"]
    assert any("vulnerable 8.5.3, fixed 8.5.4" in n["text"] for n in hunt["notes"])


def test_a_vendor_cve_with_no_image_says_what_to_do_instead(tmp_path: Path) -> None:
    lab = _Lab(_Projects())
    vendor = {**_CONFLUENCE, "image": None, "vulnerable": None, "fixed": None}
    hunts = _hunts(tmp_path, lab, {"cve": "CVE-2026-0002", "one_day": None}, vendor)
    with pytest.raises(cves.NotFoundError, match="no image of it on Docker Hub"):
        hunts.start("CVE-2026-0002")
    assert hunts.get("CVE-2026-0002") is None


_OFBIZ_URL = "https://archive.apache.org/dist/ofbiz/apache-ofbiz-{}.zip"
_OFBIZ = {
    "vendor": "apache",
    "product": "ofbiz",
    "bounds": ["< 18.12.15"],
    "references": [],
    "vulhub": None,
    "image": None,
    "vulnerable": "",
    "fixed": "",
    "ai": None,
    "downloads": {
        "source": "ofbiz",
        "page": "https://archive.apache.org/dist/ofbiz/",
        "notes": "OFBiz builds with its Gradle wrapper.",
        "listed": 69,
        "vulnerable": {"version": "18.12.14", "url": _OFBIZ_URL.format("18.12.14"), "size": 9},
        "fixed": {"version": "18.12.15", "url": _OFBIZ_URL.format("18.12.15"), "size": 9},
    },
}


def _vendor_web(monkeypatch: pytest.MonkeyPatch, *, bad_sum: bool = False) -> list[str]:
    """The vendor's site: each archive's bytes, and a .sha512 beside the first."""
    fetched: list[str] = []

    def download(url: str, into: Path, *, max_bytes: int) -> str:
        assert max_bytes > 0
        fetched.append(url)
        into.write_bytes(url.encode())
        return url.rsplit("/", 1)[-1]

    def small_get(url: str) -> bytes:
        if url == _OFBIZ_URL.format("18.12.14") + ".sha512":
            body = b"other" if bad_sum else url[: -len(".sha512")].encode()
            return f"{hashlib.sha512(body).hexdigest()}  apache-ofbiz-18.12.14.zip".encode()
        raise OSError("404")

    monkeypatch.setattr(cve_lab.lab_docs, "download", download)
    monkeypatch.setattr(cve_lab, "_small_get", small_get)
    return fetched


def test_a_product_with_no_image_is_downloaded_installed_and_hunted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No fix commit and no image, but the vendor's archives: still one click."""
    fetched = _vendor_web(monkeypatch)
    projects = _Projects()
    projects.dists_root = tmp_path / "dists"
    lab = _Lab(projects)
    detail = {"cve": "CVE-2024-38856", "one_day": None, "severity": "critical"}
    hunts = _hunts(tmp_path, lab, detail, _OFBIZ)
    started = hunts.start("CVE-2024-38856")
    assert started["kind"] == "vendor" and started["downloads"] is True
    hunt = _finish(hunts, "CVE-2024-38856")

    assert hunt["state"] == "running", hunt
    # A product known by what it is, as it has no image.
    assert projects.created == [{"kind": "product", "name": "Ofbiz"}]
    project = projects.items["p1"]
    assert project["vendor_product"] == "apache/ofbiz"
    assert fetched == [_OFBIZ_URL.format("18.12.14"), _OFBIZ_URL.format("18.12.15")]
    assert sorted(d["name"] for d in project["dists"].values()) == [
        "apache-ofbiz-18.12.14.zip",
        "apache-ofbiz-18.12.15.zip",
    ]
    # The setup agent installs the vulnerable one; the run gets both.
    assert lab.setup.started == [("p1", {"ref": "apache-ofbiz-18.12.14.zip"})]
    _, body = lab.launched[0]
    assert body["vulnerable"] == "apache-ofbiz-18.12.14.zip"
    assert body["fix"] == "apache-ofbiz-18.12.15.zip"
    assert "Gradle wrapper" in project["install_notes"]
    texts = " ".join(n["text"] for n in hunt["notes"])
    assert "from archive.apache.org" in texts and "sha512 checksum" in texts

    # Hunted again, nothing is downloaded twice.
    fetched.clear()
    hunts.start("CVE-2024-38856")
    assert _finish(hunts, "CVE-2024-38856")["state"] == "running"
    assert fetched == []
    assert projects.created == [{"kind": "product", "name": "Ofbiz"}]


def test_a_download_that_fails_its_checksum_is_not_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _vendor_web(monkeypatch, bad_sum=True)
    projects = _Projects()
    projects.dists_root = tmp_path / "dists"
    lab = _Lab(projects)
    hunts = _hunts(tmp_path, lab, {"cve": "CVE-2024-38856", "one_day": None}, _OFBIZ)
    hunts.start("CVE-2024-38856")
    hunt = _finish(hunts, "CVE-2024-38856")
    assert hunt["state"] == "failed"
    assert "does not match the vendor's sha512 checksum" in hunt["error"]
    assert not list((tmp_path / "dists").rglob("*.zip")) and not list(
        (tmp_path / "dists").rglob(".incoming-*")
    )
    assert lab.launched == []


def test_a_downloaded_product_the_setup_agent_cannot_run_is_not_hunted_blind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _vendor_web(monkeypatch)
    projects = _Projects()
    projects.dists_root = tmp_path / "dists"
    lab = _Lab(projects, _Setup("failed"))
    hunts = _hunts(tmp_path, lab, {"cve": "CVE-2024-38856", "one_day": None}, _OFBIZ)
    hunts.start("CVE-2024-38856")
    hunt = _finish(hunts, "CVE-2024-38856")
    assert hunt["state"] == "failed"
    assert "no source to hunt in" in hunt["error"]
    assert not any("from the source" in n["text"] for n in hunt["notes"])
    assert lab.launched == []


def _finish(hunts: cve_lab.Hunts, cve: str = "CVE-2021-44228") -> dict[str, Any]:
    hunts.wait(cve, 10)
    hunt = hunts.get(cve)
    assert hunt is not None
    return hunt


def test_a_cve_with_no_fix_cannot_become_a_one_day(tmp_path: Path) -> None:
    lab = _Lab(_Projects())
    hunts = _hunts(tmp_path, lab, {"cve": "CVE-2026-0001", "one_day": None})
    with pytest.raises(cves.NotFoundError, match="no public fixing commit"):
        hunts.start("CVE-2026-0001")
    assert hunts.get("CVE-2026-0001") is None


def test_one_click_goes_from_nothing_to_agents_running(tmp_path: Path) -> None:
    """Clone, deploy the vulnerable parent, launch: no second click anywhere."""
    projects = _Projects()
    lab = _Lab(projects)
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    hunt = _finish(hunts)

    assert projects.created == [
        {"repo_url": "https://github.com/apache/logging-log4j2", "name": "logging-log4j2"}
    ]
    # The setup agent deploys the vulnerable commit, the fix's parent.
    assert lab.setup.started == [("p1", {"ref": "parent0"})]
    assert hunt["state"] == "running"
    assert hunt["stage"] == "running"
    assert hunt["run"] == "run-1"
    assert hunt["deployed"] is True
    pid, body = lab.launched[0]
    assert pid == "p1"
    assert body["fix"] == "38513a7d"
    assert body["reproduce"] is True
    assert body["advisory"]["id"] == "GHSA-jfh8-c2jp-5v3q"
    assert "CVE-2021-44228" in body["advisory"]["aliases"]
    assert body["advisory"]["cwes"] == ["CWE-502"]
    assert "runs unattended" in body["instruction"]
    # What comes back has to be an exploit someone else could run.
    assert "production-grade exploit" in body["instruction"]
    assert "the target as an argument, nothing of this lab in it" in body["instruction"]
    assert "affected versions it works on" in body["instruction"]


def test_a_working_deployment_is_reused_not_rebuilt(tmp_path: Path) -> None:
    verified = {"mode": "auto", "recipe": {"compose": "x", "verified": True}}
    projects = _Projects(
        [{"id": "old", "repo_url": "git@github.com:apache/logging-log4j2.git", "state": "ready",
          "name": "log4j2", "deploy": verified}]
    )  # fmt: skip
    lab = _Lab(projects)
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    hunt = _finish(hunts)
    assert projects.created == []
    assert lab.setup.started == []
    assert hunt["project_id"] == "old"
    assert hunt["run"] == "run-1"


def test_when_deploying_fails_the_hunt_goes_on_from_source(tmp_path: Path) -> None:
    """A half-made recipe must not block the launch; the agents get the source."""
    projects = _Projects()
    lab = _Lab(projects, _Setup("failed"))
    # The setup agent leaves an unverified recipe behind when it gives up.
    projects.create({"repo_url": "https://github.com/apache/logging-log4j2", "name": "x"})
    projects.items["p1"]["deploy"] = {"mode": "auto", "recipe": {}}
    projects.created.clear()
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    hunt = _finish(hunts)
    assert hunt["state"] == "running"
    assert hunt["deployed"] is False
    assert projects.items["p1"]["deploy"]["mode"] == "none"
    assert any("Hunting from the source" in n["text"] for n in hunt["notes"])
    assert lab.launched


def test_a_setup_agent_that_cannot_start_is_not_fatal_either(tmp_path: Path) -> None:
    lab = _Lab(_Projects(), _Setup("refuse"))
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    hunt = _finish(hunts)
    assert hunt["state"] == "running"
    assert hunt["deployed"] is False


def test_a_clone_older_than_the_fix_is_fetched(tmp_path: Path) -> None:
    projects = _Projects()
    projects.known = {"feedface"} - {"feedface"}
    lab = _Lab(projects)
    detail = {**_READY, "one_day": {**_READY["one_day"], "fix": "feedface"}}  # type: ignore[dict-item]
    hunts = _hunts(tmp_path, lab, detail)
    hunts.start("CVE-2021-44228")
    hunt = _finish(hunts)
    assert projects.fetched == 1
    assert hunt["state"] == "running"


def test_a_clone_that_fails_ends_the_hunt_with_the_reason(tmp_path: Path) -> None:
    projects = _Projects()
    lab = _Lab(projects)

    def broken(body: dict[str, Any]) -> dict[str, Any]:
        project = {"id": "p1", "state": "error", "error": "Repository not found.", **body}
        projects.items["p1"] = project
        return project

    projects.create = broken  # type: ignore[method-assign]
    projects.reclone = lambda pid: projects.items[pid]  # type: ignore[method-assign]
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    hunt = _finish(hunts)
    assert hunt["state"] == "failed"
    assert hunt["error"] == "Repository not found."
    assert lab.launched == []


def test_a_second_click_returns_the_hunt_already_running(tmp_path: Path) -> None:
    lab = _Lab(_Projects())
    hunts = _hunts(tmp_path, lab)
    gate = __import__("threading").Event()
    hunts._sleep = lambda _s: gate.wait(5)  # hold it mid-deploy
    lab.setup.outcome = "running"
    first = hunts.start("CVE-2021-44228")
    second = hunts.start("CVE-2021-44228")
    assert first["started_at"] == second["started_at"]
    assert len(hunts._threads) == 1
    lab.setup.outcome = "done"
    gate.set()
    assert _finish(hunts)["state"] == "running"
    assert len(lab.launched) == 1


def test_a_hunt_cut_off_by_a_restart_says_so(tmp_path: Path) -> None:
    lab = _Lab(_Projects())
    hunts = _hunts(tmp_path, lab)
    (hunts.dir / "CVE-2021-44228.json").write_text(
        '{"cve": "CVE-2021-44228", "state": "working", "stage": "deploying"}'
    )
    hunt = hunts.get("CVE-2021-44228")
    assert hunt is not None
    assert hunt["state"] == "failed"
    assert "restarted" in hunt["error"]


@pytest.mark.parametrize(
    ("deploy", "needed"),
    [
        ({}, True),
        ({"mode": "none"}, True),
        ({"mode": "auto", "recipe": {"compose": "x"}}, True),
        ({"mode": "auto", "recipe": {"compose": "x", "verified": True}}, False),
        ({"mode": "compose", "compose_file": "c.yml"}, False),
        ({"mode": "image", "image": "nginx"}, False),
    ],
)
def test_which_projects_need_the_setup_agent(deploy: dict[str, Any], needed: bool) -> None:
    assert cve_lab.needs_deploy({"deploy": deploy}) is needed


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


def test_the_hunt_deploys_the_version_the_fix_has_not_reached(tmp_path: Path) -> None:
    """An advisory that names a release must not deploy the release's parent.

    That parent already carries the fix -- the agents would be handed a
    patched build labelled VULNERABLE.
    """
    projects = _Projects()
    projects.release_commit = True
    lab = _Lab(projects)
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    hunt = _finish(hunts)

    assert lab.setup.started == [("p1", {"ref": "v1.0tag"})]
    assert hunt["vulnerable"] == "v1.0tag"
    assert hunt["state"] == "running"
    notes = " ".join(n["text"] for n in hunt["notes"])
    assert "only changes release metadata" in notes


def test_the_advisory_ids_are_offered_for_finding_the_real_fix(tmp_path: Path) -> None:
    projects = _Projects()
    lab = _Lab(projects)
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    _finish(hunts)
    assert "CVE-2021-44228" in projects.asked_with
    assert "GHSA-jfh8-c2jp-5v3q" in projects.asked_with


# -- a hunt outlives the page that started it ------------------------------------


def test_a_hunt_left_in_the_middle_is_picked_up_when_the_server_comes_back(
    tmp_path: Path,
) -> None:
    """The work was asked for; closing the browser or the server does not undo it."""
    lab = _Lab(_Projects())
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    _finish(hunts)
    # Rewind to what the file looks like mid-deploy, then start a fresh server
    # over the same data directory, as a restart would.
    path = tmp_path / ".web" / "cves" / "hunts" / "CVE-2021-44228.json"
    hunt = json.loads(path.read_text(encoding="utf-8"))
    hunt.update(state="working", stage="deploying", run=None)
    path.write_text(json.dumps(hunt), encoding="utf-8")

    again = _hunts(tmp_path, _Lab(_Projects()))
    # Before resuming, a hunt with no thread reads as lost.
    assert (again.get("CVE-2021-44228") or {})["state"] == "failed"
    assert again.resume() == ["CVE-2021-44228"]
    done = _finish(again)
    assert done["state"] == "running"
    assert done["run"] == "run-1"
    notes = " ".join(n["text"] for n in done["notes"])
    assert "picking this hunt up again" in notes


def test_a_hunt_that_already_launched_is_not_started_twice(tmp_path: Path) -> None:
    lab = _Lab(_Projects())
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    _finish(hunts)
    path = tmp_path / ".web" / "cves" / "hunts" / "CVE-2021-44228.json"
    hunt = json.loads(path.read_text(encoding="utf-8"))
    hunt["state"] = "working"  # stopped after the launch, before the last save
    path.write_text(json.dumps(hunt), encoding="utf-8")

    again_lab = _Lab(_Projects())
    again = _hunts(tmp_path, again_lab)
    assert again.resume() == []
    assert again_lab.launched == []


def test_hunts_run_side_by_side_and_are_listed_for_a_page_that_missed_them(
    tmp_path: Path,
) -> None:
    other = dict(_READY, cve="CVE-2021-45046")
    projects = _Projects()
    lab = _Lab(projects)
    hunts = cve_lab.Hunts(
        tmp_path,
        lab,  # type: ignore[arg-type]
        _TwoCves({"CVE-2021-44228": _READY, "CVE-2021-45046": other}),  # type: ignore[arg-type]
        sleep=lambda _s: None,
    )
    hunts.start("CVE-2021-44228")
    hunts.start("CVE-2021-45046")
    hunts.wait("CVE-2021-44228", 10)
    hunts.wait("CVE-2021-45046", 10)

    assert len(lab.launched) == 2
    listed = {h["cve"]: h for h in hunts.active()}
    assert set(listed) == {"CVE-2021-44228", "CVE-2021-45046"}
    assert all(h["state"] == "running" for h in listed.values())


def test_only_so_many_deployments_build_at_once(tmp_path: Path) -> None:
    """Parallel hunts, but not parallel enough to flatten the machine."""
    setup = _Setup()
    setup.release.clear()  # the first deployment stays busy
    lab = _Lab(_Projects(), setup)
    hunts = cve_lab.Hunts(
        tmp_path,
        lab,  # type: ignore[arg-type]
        _TwoCves({"CVE-2021-44228": _READY, "CVE-2021-45046": dict(_READY, cve="CVE-2021-45046")}),  # type: ignore[arg-type]
        sleep=lambda _s: None,
        slots=1,
    )
    hunts.start("CVE-2021-44228")
    hunts.start("CVE-2021-45046")
    waiting = _wait_for(
        lambda: [
            h for h in hunts.all()
            if any("Waiting: another hunt" in n["text"] for n in h.get("notes") or [])
        ]
    )
    assert len(waiting) == 1, "the second hunt should be queued behind the first"
    assert len(setup.started) == 1
    setup.release.set()
    hunts.wait("CVE-2021-44228", 10)
    hunts.wait("CVE-2021-45046", 10)
    assert len(lab.launched) == 2


def test_a_long_deployment_shows_what_the_setup_agent_is_doing(tmp_path: Path) -> None:
    setup = _Setup()
    setup.release.clear()
    setup.log = "== reading logging-log4j2\ndocker build step 3/9\n"
    lab = _Lab(_Projects(), setup)
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    live = _wait_for(lambda: (hunts.get("CVE-2021-44228") or {}).get("setup"))

    assert live["state"] == "running"
    assert "docker build step 3/9" in live["log"]
    setup.release.set()
    hunts.wait("CVE-2021-44228", 10)
    # Once it is deployed the card is past that stage, so the log goes away.
    assert "setup" not in (hunts.get("CVE-2021-44228") or {})


class _TwoCves:
    def __init__(self, details: dict[str, dict[str, Any]]) -> None:
        self._details = details

    def detail(self, cve: Any, **_k: Any) -> dict[str, Any]:
        return self._details[str(cve)]


def _wait_for(predicate: Any, timeout: float = 10.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("timed out waiting")


# -- taking a stuck hunt back ----------------------------------------------------


def test_a_hunt_can_be_stopped_while_it_deploys(tmp_path: Path) -> None:
    setup = _Setup()
    setup.release.clear()  # the deployment never finishes on its own
    lab = _Lab(_Projects(), setup)
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    _wait_for(lambda: (hunts.get("CVE-2021-44228") or {}).get("stage") == "deploying")

    hunts.stop("CVE-2021-44228")
    hunts.wait("CVE-2021-44228", 10)
    hunt = hunts.get("CVE-2021-44228")
    assert hunt is not None
    assert hunt["state"] == "stopped"
    assert hunt["error"] is None
    assert lab.launched == [], "a stopped hunt starts no agents"
    assert setup.stopped == ["p1"], "the setup agent is let go, not left running"
    # And it can be started again from scratch.
    setup.release.set()
    hunts.start("CVE-2021-44228")
    assert _finish(hunts)["state"] == "running"


def test_a_deployment_that_will_not_come_can_be_skipped(tmp_path: Path) -> None:
    """The point of the button: stop waiting, hunt from the source now."""
    setup = _Setup()
    setup.release.clear()
    lab = _Lab(_Projects(), setup)
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    _wait_for(lambda: (hunts.get("CVE-2021-44228") or {}).get("stage") == "deploying")

    hunts.skip_deploy("CVE-2021-44228")
    hunt = _finish(hunts)
    assert hunt["state"] == "running"
    assert hunt["deployed"] is False
    assert setup.stopped == ["p1"]
    assert lab.launched[0][1]["reproduce"] is True
    notes = " ".join(n["text"] for n in hunt["notes"])
    assert "carry on without one" in notes


def test_a_stop_and_the_hunts_own_progress_do_not_fight_over_the_file(
    tmp_path: Path,
) -> None:
    """Two threads, one file: the stop must not land on top of a later save."""
    setup = _Setup()
    setup.release.clear()
    hunts = _hunts(tmp_path, _Lab(_Projects(), setup))
    hunts.start("CVE-2021-44228")
    _wait_for(lambda: (hunts.get("CVE-2021-44228") or {}).get("stage") == "deploying")
    stop = threading.Thread(target=lambda: hunts.stop("CVE-2021-44228"))
    noise = threading.Thread(
        target=lambda: [hunts.get("CVE-2021-44228") for _ in range(200)]
    )
    stop.start()
    noise.start()
    stop.join(5)
    noise.join(5)
    hunts.wait("CVE-2021-44228", 10)

    hunt = hunts.get("CVE-2021-44228")
    assert hunt is not None, "the hunt file survived both writers"
    assert hunt["state"] == "stopped"
    # No half-written files left behind.
    assert list((tmp_path / ".web" / "cves" / "hunts").glob("*.tmp")) == []


def test_stopping_something_that_was_never_started_says_so(tmp_path: Path) -> None:
    hunts = _hunts(tmp_path, _Lab(_Projects()))
    with pytest.raises(cves.NotFoundError, match="No hunt has been started"):
        hunts.stop("CVE-2021-44228")


def test_a_finished_hunt_is_left_alone(tmp_path: Path) -> None:
    lab = _Lab(_Projects())
    hunts = _hunts(tmp_path, lab)
    hunts.start("CVE-2021-44228")
    _finish(hunts)
    assert hunts.stop("CVE-2021-44228")["state"] == "running"
    assert hunts.skip_deploy("CVE-2021-44228")["state"] == "running"


def test_the_card_can_say_how_long_this_stage_has_taken(tmp_path: Path) -> None:
    setup = _Setup()
    setup.release.clear()
    hunts = _hunts(tmp_path, _Lab(_Projects(), setup))
    hunts.start("CVE-2021-44228")
    hunt = _wait_for(
        lambda: (hunts.get("CVE-2021-44228") or {}).get("stage") == "deploying"
        and hunts.get("CVE-2021-44228")
    )
    assert hunt["stage_at"], "each stage records when it began"
    assert hunt["stage_at"] >= hunt["started_at"]
    setup.release.set()
    hunts.wait("CVE-2021-44228", 10)


# -- what somebody has already written -----------------------------------------------


def test_a_nuclei_template_is_a_link_not_a_tick(tmp_path: Path) -> None:
    """"There is a template" is a badge; the template is something to read."""
    tracker = cves.CveTracker(tmp_path)
    tracker.db.store_nuclei({"CVE-2021-44228": "http/cves/2021/CVE-2021-44228.yaml"})

    found = tracker.exploits("CVE-2021-44228")

    assert found["nuclei"]["path"] == "http/cves/2021/CVE-2021-44228.yaml"
    assert found["nuclei"]["url"].endswith("/http/cves/2021/CVE-2021-44228.yaml")
    assert tracker.exploits("CVE-2021-45046")["nuclei"] is None


def test_a_database_written_before_paths_were_kept_still_answers(tmp_path: Path) -> None:
    tracker = cves.CveTracker(tmp_path)
    tracker.db.store_nuclei(["CVE-2021-44228"])  # the old shape: a bare list

    template = tracker.exploits("CVE-2021-44228")["nuclei"]

    assert template is not None, "a template is known to exist"
    assert template["path"] == ""
    assert tracker.db.has_nuclei("CVE-2021-44228") is True


def test_the_advisorys_own_exploit_links_are_picked_out(tmp_path: Path) -> None:
    tracker = cves.CveTracker(tmp_path)
    tracker.db.store(
        [
            {
                "cve": "CVE-2021-44228",
                "published": "2021-12-10",
                "severity": "critical",
                "description": "log4j",
                "references": [
                    {"url": "https://example.test/advisory", "tags": ["Vendor Advisory"]},
                    {"url": "https://example.test/poc", "tags": ["Exploit", "Third Party"]},
                ],
            }
        ]
    )

    found = tracker.exploits("CVE-2021-44228")

    assert [r["url"] for r in found["references"]] == ["https://example.test/poc"]


def test_proof_of_concept_repos_are_asked_for_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Including when the answer is "none": an empty answer is still an answer."""
    tracker = cves.CveTracker(tmp_path)
    tracker.db.store([{"cve": "CVE-2021-44228", "published": "2021-12-10"}])
    asked = []

    def finder(cve: str, **_: Any) -> dict[str, Any]:
        asked.append(cve)
        repo = {"name": "a/one", "url": "https://github.com/a/one", "stars": 4}
        return {"repos": [repo], "files": [], "notes": [], "complete": True}

    monkeypatch.setattr(cves, "enabled", lambda: True)
    monkeypatch.setattr(cves.exploit_index, "lookup", finder)

    first = tracker.exploits("CVE-2021-44228")
    second = tracker.exploits("CVE-2021-44228")

    assert asked == ["CVE-2021-44228"], "asked again for an answer it already had"
    assert first["pocs"]["repos"] == second["pocs"]["repos"]
    assert first["pocs"]["repos"][0]["url"] == "https://github.com/a/one"
    assert first["pocs"]["asked"] is True


def test_offline_says_it_did_not_look_rather_than_nobody_wrote_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tracker = cves.CveTracker(tmp_path)
    tracker.db.store([{"cve": "CVE-2021-44228", "published": "2021-12-10"}])
    monkeypatch.setattr(cves, "enabled", lambda: False)

    found = tracker.exploits("CVE-2021-44228")

    assert found["pocs"] == {"repos": [], "files": [], "notes": [], "fetched": "", "asked": False}


def test_a_lookup_that_fails_is_not_cached_as_nothing_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tracker = cves.CveTracker(tmp_path)
    tracker.db.store([{"cve": "CVE-2021-44228", "published": "2021-12-10"}])
    monkeypatch.setattr(cves, "enabled", lambda: True)

    def broken(_cve: str, **_: Any) -> dict[str, Any]:
        return {"repos": [], "files": [], "notes": ["PoC-in-GitHub unreachable"],
                "complete": False}  # fmt: skip

    monkeypatch.setattr(cves.exploit_index, "lookup", broken)
    down = tracker.exploits("CVE-2021-44228")["pocs"]
    assert down["asked"] is False
    assert down["notes"] == ["PoC-in-GitHub unreachable"]

    repo = {"name": "a/one", "url": "https://github.com/a/one", "stars": 1}
    monkeypatch.setattr(
        cves.exploit_index,
        "lookup",
        lambda _cve, **_: {"repos": [repo], "files": [], "notes": [], "complete": True},
    )
    assert len(tracker.exploits("CVE-2021-44228")["pocs"]["repos"]) == 1


def test_osv_not_knowing_a_cve_yet_is_asked_again_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OSV indexes the fix days after publication; the first week matters most."""
    answers = [
        {"id": "CVE-2026-1234", "fixes": [], "missing": True},
        {"id": "CVE-2026-1234", "fixes": [{"repo": "https://github.com/a/b", "fix": "abcdef1"}]},
    ]
    calls: list[str] = []

    def osv(cve: str) -> dict[str, Any]:
        calls.append(cve)
        return dict(answers[len(calls) - 1])

    monkeypatch.setattr(cves, "fetch_osv", osv)
    tracker = _tracker(tmp_path)
    tracker.db.store([_record("CVE-2026-1234")])

    assert tracker.one_day("CVE-2026-1234")["one_day"] is None
    assert tracker.osv_fresh("CVE-2026-1234"), "asked a moment ago: not again yet"
    tracker.one_day("CVE-2026-1234")
    assert len(calls) == 1

    # A day later, the empty answer is no longer believed.
    held = tracker.db.get("CVE-2026-1234")["osv"]
    held["fetched"] = "2020-01-01T00:00:00+00:00"
    tracker.db.store_osv("CVE-2026-1234", held)
    assert not tracker.osv_fresh("CVE-2026-1234")

    plan = tracker.one_day("CVE-2026-1234")["one_day"]
    assert len(calls) == 2
    assert plan["fix"] == "abcdef1", "the CVE becomes huntable once OSV knows the fix"


def test_a_record_with_a_fix_is_never_asked_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def osv(cve: str) -> dict[str, Any]:
        calls.append(cve)
        return {"id": cve, "fixes": [{"repo": "https://github.com/a/b", "fix": "abcdef1"}]}

    monkeypatch.setattr(cves, "fetch_osv", osv)
    tracker = _tracker(tmp_path)
    tracker.db.store([_record("CVE-2026-1234")])
    tracker.one_day("CVE-2026-1234")
    held = tracker.db.get("CVE-2026-1234")["osv"]
    held["fetched"] = "2020-01-01T00:00:00+00:00"
    tracker.db.store_osv("CVE-2026-1234", held)

    tracker.one_day("CVE-2026-1234")

    assert calls == ["CVE-2026-1234"], "a known fix does not change"


def test_an_old_answer_is_used_when_osv_cannot_be_reached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def down(_cve: str) -> dict[str, Any]:
        raise OSError("unreachable")

    tracker = _tracker(tmp_path)
    tracker.db.store([_record("CVE-2026-1234")])
    tracker.db.store_osv(
        "CVE-2026-1234",
        {"id": "CVE-2026-1234", "fixes": [], "missing": True, "fetched": "2020-01-01T00:00:00"},
    )
    monkeypatch.setattr(cves, "fetch_osv", down)

    assert tracker.osv("CVE-2026-1234") is not None, "stale beats nothing"
