"""The exploit feed: merging, ordering, caching and failing softly.

Nothing here touches the network -- every source is a fake, so the suite runs
offline and stays honest about what the merge does rather than about what CISA
happened to publish today.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from strix.interface.web import feeds


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _kev(**overrides: Any) -> dict[str, Any]:
    entry = {
        "cveID": "CVE-2024-0001",
        "vendorProject": "Acme",
        "product": "Gateway",
        "vulnerabilityName": "Acme Gateway Auth Bypass",
        "dateAdded": "2024-05-01",
        "dueDate": "2024-05-22",
        "shortDescription": "An unauthenticated attacker can reach the admin API.",
        "knownRansomwareCampaignUse": "Unknown",
    }
    entry.update(overrides)
    return entry


def _catalog(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"catalogVersion": "2024.05.01", "count": len(entries), "vulnerabilities": list(entries)}


def _serving(value: Any) -> Any:
    """Stands in for _get_json / _get: ignores the URL and serves `value`."""

    def fetch(*_args: Any, **_kwargs: Any) -> Any:
        return value

    return fetch


def _normalised(cve: str, added: str) -> dict[str, Any]:
    """One KEV entry as fetch_kev() returns it."""
    return {
        "cve": cve,
        "added": added,
        "due": "",
        "vendor": "Acme",
        "product": "Gateway",
        "title": "Acme Gateway Auth Bypass",
        "summary": "Reachable admin API.",
        "ransomware": False,
    }


def _parsed_catalog(cve: str, added: str) -> dict[str, Any]:
    return {"version": "2024.05.01", "total": 1, "entries": [_normalised(cve, added)]}


# -- parsing ---------------------------------------------------------------------


def test_the_kev_catalogue_is_read_newest_first(monkeypatch: pytest.MonkeyPatch) -> None:
    catalog = _catalog(
        _kev(cveID="CVE-2024-0001", dateAdded="2024-01-09"),
        _kev(cveID="CVE-2024-0002", dateAdded="2024-06-02"),
        _kev(cveID="CVE-2024-0003", dateAdded="2024-03-14"),
    )
    monkeypatch.setattr(feeds, "_get_json", _serving(catalog))

    kev = feeds.fetch_kev()
    assert kev["total"] == 3
    assert [e["cve"] for e in kev["entries"]] == [
        "CVE-2024-0002",
        "CVE-2024-0003",
        "CVE-2024-0001",
    ]
    assert kev["entries"][0]["due"] == "2024-05-22"


def test_ransomware_use_is_only_true_when_cisa_says_known(monkeypatch: pytest.MonkeyPatch) -> None:
    catalog = _catalog(
        _kev(cveID="CVE-2024-0001", knownRansomwareCampaignUse="Known"),
        _kev(cveID="CVE-2024-0002", knownRansomwareCampaignUse="Unknown"),
    )
    monkeypatch.setattr(feeds, "_get_json", _serving(catalog))

    by_cve = {e["cve"]: e for e in feeds.fetch_kev()["entries"]}
    assert by_cve["CVE-2024-0001"]["ransomware"] is True
    # "Unknown" means CISA does not know, which is not evidence of use.
    assert by_cve["CVE-2024-0002"]["ransomware"] is False


def test_the_nuclei_index_survives_a_broken_line(monkeypatch: pytest.MonkeyPatch) -> None:
    body = "\n".join(
        [
            json.dumps(
                {
                    "ID": "CVE-2021-44228",
                    "Info": {"Severity": "critical"},
                    "file_path": "http/cves/2021/CVE-2021-44228.yaml",
                }
            ),
            "{ this is not json",
            "",
            json.dumps({"ID": "not-a-cve", "Info": {}}),
            json.dumps({"ID": "cve-2023-1234", "Info": {}}),
        ]
    )
    monkeypatch.setattr(feeds, "_get", _serving(body.encode()))

    found = feeds.fetch_nuclei()

    # The path comes back with the id: a template is something to read, and a
    # row that does not carry one is still a template that exists.
    assert found == {
        "CVE-2021-44228": "http/cves/2021/CVE-2021-44228.yaml",
        "CVE-2023-1234": "",
    }


def test_proof_of_concept_rows_without_a_cve_are_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    body = {
        "pocs": [
            {
                "cve_id": "CVE-2024-0001",
                "full_name": "someone/poc",
                "html_url": "https://example.test/poc",
                "stargazers_count": "12",
                "created_at": "2024-05-02T10:00:00",
            },
            {"cve_id": "", "full_name": "someone/other"},
            "not a dict",
        ]
    }
    monkeypatch.setattr(feeds, "_get_json", _serving(body))

    pocs = feeds.fetch_pocs()
    assert [p["cve"] for p in pocs] == ["CVE-2024-0001"]
    assert pocs[0]["stars"] == 12
    assert pocs[0]["created"] == "2024-05-02"


# -- the merge -------------------------------------------------------------------


def test_every_signal_for_one_cve_lands_on_a_single_row() -> None:
    kev = {"entries": [_normalised("CVE-2024-0001", "2024-05-01")], "total": 1, "version": ""}
    pocs = [
        {
            "cve": "CVE-2024-0001",
            "name": "a/one",
            "url": "u1",
            "stars": 3,
            "summary": "",
            "created": "2024-05-03",
        },
        {
            "cve": "CVE-2024-0001",
            "name": "b/two",
            "url": "u2",
            "stars": 40,
            "summary": "",
            "created": "2024-05-04",
        },
    ]
    items = feeds._merge(kev, pocs, {"CVE-2024-0001"})

    assert len(items) == 1
    row = items[0]
    assert row["kev"] is True
    assert row["nuclei"] is True
    assert row["poc_count"] == 2
    # The most-starred proof of concept is the one worth showing first.
    assert [p["name"] for p in row["pocs"]] == ["b/two", "a/one"]
    # The KEV date wins: it is when the thing became known-exploited, not when
    # somebody pushed a repository about it.
    assert row["date"] == "2024-05-01"


def test_known_exploited_leads_however_old_it_is() -> None:
    """A CVE on CISA's list outranks today's proof of concept."""
    kev = {"entries": [_normalised("CVE-2019-0001", "2019-02-02")], "total": 1, "version": ""}
    pocs = [
        {
            "cve": "CVE-2026-9999",
            "name": "x/new",
            "url": "u",
            "stars": 0,
            "summary": "",
            "created": "2026-12-14",
        }
    ]
    assert [i["cve"] for i in feeds._merge(kev, pocs, set())] == [
        "CVE-2019-0001",
        "CVE-2026-9999",
    ]


def test_a_cve_with_no_nuclei_template_says_so() -> None:
    kev = {"entries": [_normalised("CVE-2024-0001", "2024-05-01")], "total": 1, "version": ""}
    assert feeds._merge(kev, [], set())[0]["nuclei"] is False
    assert feeds._merge(kev, [], {"CVE-2024-0001"})[0]["nuclei"] is True


# -- failing softly --------------------------------------------------------------


def test_one_dead_source_does_not_take_the_panel_down(monkeypatch: pytest.MonkeyPatch) -> None:
    def dead() -> dict[str, int]:
        raise TimeoutError("nvd is having a day")

    monkeypatch.setattr(feeds, "_ATTEMPTS", 1)
    monkeypatch.setattr(feeds, "fetch_kev", lambda: _parsed_catalog("CVE-2024-0001", "2024-05-01"))
    monkeypatch.setattr(feeds, "fetch_nuclei", lambda: {"CVE-2024-0001"})
    monkeypatch.setattr(feeds, "fetch_pocs", list)
    monkeypatch.setattr(feeds, "fetch_nvd_counts", dead)

    payload = feeds.build()
    assert payload["sources"]["nvd"]["ok"] is False
    assert "nvd is having a day" in payload["sources"]["nvd"]["error"]
    # The rest of the panel is still fully populated.
    assert payload["sources"]["kev"]["ok"] is True
    assert payload["counts"]["kev_total"] == 1
    assert payload["counts"]["nuclei_templates"] == 1
    assert [i["cve"] for i in payload["items"]] == ["CVE-2024-0001"]


def test_a_source_that_recovers_on_a_retry_is_not_reported_as_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = {"n": 0}

    def flaky() -> set[str]:
        calls["n"] += 1
        if calls["n"] < 3:
            raise OSError("502")
        return {"CVE-2024-0001"}

    monkeypatch.setattr(feeds, "fetch_kev", lambda: _parsed_catalog("CVE-2024-0001", "2024-05-01"))
    monkeypatch.setattr(feeds, "fetch_nuclei", flaky)
    monkeypatch.setattr(feeds, "fetch_pocs", list)
    monkeypatch.setattr(feeds, "fetch_nvd_counts", lambda: {"last_7_days": 1, "last_30_days": 2})

    payload = feeds.build()
    assert calls["n"] == 3
    assert payload["sources"]["nuclei"]["ok"] is True
    assert payload["items"][0]["nuclei"] is True


# -- the service -----------------------------------------------------------------


def test_the_panel_is_served_from_disk_and_never_waits_on_the_network(tmp_path: Path) -> None:
    calls = {"n": 0}

    def build() -> dict[str, Any]:
        calls["n"] += 1
        return {"updated_at": feeds._now(), "items": [{"cve": "CVE-2024-0001"}], "counts": {}}

    service = feeds.FeedService(tmp_path, builder=build)
    # Nothing fetched yet: the panel says so instead of blocking.
    assert service.payload()["loading"] is True
    assert calls["n"] == 0

    service.refresh()
    assert service.path.exists()
    assert calls["n"] == 1

    # A second reader gets the cached copy without a rebuild.
    fresh = feeds.FeedService(tmp_path, builder=build)
    assert fresh.payload()["items"] == [{"cve": "CVE-2024-0001"}]
    assert calls["n"] == 1


def test_a_cache_older_than_the_refresh_window_is_stale(tmp_path: Path) -> None:
    service = feeds.FeedService(tmp_path, builder=dict, refresh_seconds=600)
    assert service._stale() is True

    service.path.parent.mkdir(parents=True, exist_ok=True)
    recent = (datetime.now(UTC) - timedelta(seconds=60)).isoformat()
    service.path.write_text(json.dumps({"updated_at": recent, "items": []}))
    assert service._stale() is False

    old = (datetime.now(UTC) - timedelta(seconds=3600)).isoformat()
    service.path.write_text(json.dumps({"updated_at": old, "items": []}))
    service._cached = None
    assert service._stale() is True


def test_a_corrupt_cache_is_treated_as_missing_not_as_a_crash(tmp_path: Path) -> None:
    service = feeds.FeedService(tmp_path, builder=dict)
    service.path.parent.mkdir(parents=True, exist_ok=True)
    service.path.write_text("{not json")
    assert service.payload()["loading"] is True


def test_switching_the_feed_off_leaves_the_ui_entirely_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode() -> dict[str, Any]:
        raise AssertionError("the feed must not reach the network when it is switched off")

    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    service = feeds.FeedService(tmp_path, builder=explode)
    payload = service.payload()
    assert payload["enabled"] is False
    assert payload["items"] == []

    # ...and the background timer never starts either.
    service.start()
    assert service._thread is None


def test_the_feed_identifies_itself_as_software_and_never_as_the_operator() -> None:
    """The sources are told what is calling, never who is running it."""
    assert feeds.USER_AGENT == "strix-web-feed/1.0"
    assert "@" not in feeds.USER_AGENT


def test_the_best_proof_of_concept_is_not_cut_off_by_the_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Capping before sorting keeps whichever the index happened to send first."""
    body = {
        "pocs": [
            {
                "cve_id": "CVE-2024-4577",
                "full_name": f"nobody/fork-{i}",
                "html_url": f"https://github.com/nobody/fork-{i}",
                "stargazers_count": 0,
            }
            for i in range(feeds._MAX_POC_PER_CVE + 5)
        ]
        + [
            {
                "cve_id": "CVE-2024-4577",
                "full_name": "watchtowrlabs/CVE-2024-4577",
                "html_url": "https://github.com/watchtowrlabs/CVE-2024-4577",
                "stargazers_count": 400,
            }
        ]
    }
    monkeypatch.setattr(feeds, "_get_json", lambda _url: body)

    found = feeds.fetch_pocs_for("CVE-2024-4577")

    assert len(found) == feeds._MAX_POC_PER_CVE
    assert found[0]["name"] == "watchtowrlabs/CVE-2024-4577", "the one people used was dropped"


def test_a_proof_of_concept_link_that_is_not_github_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = {
        "pocs": [
            {"cve_id": "CVE-2024-4577", "html_url": "https://example.test/not-github"},
            {"cve_id": "CVE-2024-4577", "html_url": "https://github.com/a/real", "name": "a/real"},
        ]
    }
    monkeypatch.setattr(feeds, "_get_json", lambda _url: body)

    assert [r["url"] for r in feeds.fetch_pocs_for("CVE-2024-4577")] == [
        "https://github.com/a/real"
    ]


def test_a_cve_id_that_is_not_one_is_never_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_url: str) -> dict[str, Any]:
        raise AssertionError("asked the index about something that is not a CVE")

    monkeypatch.setattr(feeds, "_get_json", refuse)

    assert feeds.fetch_pocs_for("../../etc/passwd") == []
