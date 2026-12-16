"""Finding a closed-source product and the two versions a vendor 1-day runs."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
from typing import TYPE_CHECKING, Any

from strix.interface.web import cve_lab, cvedb, vendor_lookup


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def test_the_newest_affected_tag_and_the_first_fixed_one() -> None:
    tags = ["8.5.2", "8.5.3", "8.5.4", "8.5.5", "8.5.3-jdk17", "latest"]
    assert vendor_lookup.pair(tags, ["< 8.5.4"]) == ("8.5.3", "8.5.4")
    # Two ranges: the later one decides; the gap between them is not "fixed".
    gitlab = ["16.1.5-ce.0", "16.1.6-ce.0", "16.7.0-ce.0", "16.7.2-ce.0"]
    ranges = [">= 16.1.0 < 16.1.6", ">= 16.7.0 < 16.7.2"]
    assert vendor_lookup.pair(gitlab, ranges) == ("16.7.0-ce.0", "16.7.2-ce.0")
    assert vendor_lookup.pair(["2.441", "2.442"], ["<= 2.441"]) == ("2.441", "2.442")
    assert vendor_lookup.pair(["9.0.0"], ["< 8.5.4"]) == ("", "")
    assert vendor_lookup.pair(["8.5.3"], ["< 8.5.4"]) == ("8.5.3", "")


def _hub(name: str, pulls: int, *, official: bool = False) -> dict[str, Any]:
    return {"repo_name": name, "pull_count": pulls, "is_official": official}


def test_the_image_is_the_vendors_product_not_a_wrapper() -> None:
    results = [
        _hub("haxqer/confluence", 9_000_000),
        _hub("vulhub/confluence", 80_000),
        _hub("atlassian/confluence-server", 20_000_000),
        _hub("atlassian/confluence", 14_000_000),
    ]
    picked = vendor_lookup.pick_image(results, "atlassian", "confluence_data_center")
    assert picked is not None
    assert picked["name"] == "atlassian/confluence"
    gitlab = [_hub("gitlab/gitlab-runner", 9_000_000), _hub("gitlab/gitlab-ce", 1_000_000)]
    picked = vendor_lookup.pick_image(gitlab, "gitlab", "gitlab")
    assert (picked or {})["name"] == "gitlab/gitlab-ce"
    official = vendor_lookup.pick_image([_hub("tomcat", 5, official=True)], "apache", "tomcat")
    assert official == {
        "name": "tomcat",
        "full": "library/tomcat",
        "url": "https://hub.docker.com/_/tomcat",
        "official": True,
        "pulls": 5,
    }
    # Somebody else's packaging is not offered as the product.
    assert vendor_lookup.pick_image([_hub("haxqer/jira", 9)], "atlassian", "jira") is None


def test_tag_filters_reach_the_versions_the_ranges_name() -> None:
    assert vendor_lookup._prefixes(["< 8.5.4"]) == ["8.5."]
    assert vendor_lookup._prefixes(["<= 2.441"]) == ["2.44"]
    assert vendor_lookup._prefixes([">= 16.1.0 < 16.1.6", ">= 16.7.0 < 16.7.2"]) == [
        "16.1.",
        "16.7.",
    ]


DETAIL = {
    "cve": "CVE-2023-22527",
    "severity": "critical",
    "description": "Template injection in Confluence.",
    "affected": [
        {"vendor": "atlassian", "product": "confluence_data_center", "versions": "< 8.5.4"},
        {"vendor": "other", "product": "thing", "versions": "1.0"},
    ],
    "references": [
        {"url": "https://example.test/blog", "tags": ["Third Party Advisory"]},
        {"url": "https://jira.atlassian.com/CONFSERVER-93833", "tags": ["Vendor Advisory"]},
        {"url": "http://insecure.test/notes", "tags": ["Release Notes"]},
    ],
}


class _Hub:
    def __init__(self) -> None:
        self.asked: list[str] = []

    def __call__(self, url: str) -> bytes:
        self.asked.append(url)
        if url.startswith("https://hub.docker.com/v2/search/"):
            return json.dumps({"results": [_hub("atlassian/confluence", 10)]}).encode()
        if "/tags?" in url:
            names = ["8.5.3", "8.5.4", "8.5.3-jdk17"]
            return json.dumps({"results": [{"name": n} for n in names], "next": None}).encode()
        raise urllib.error.URLError("unexpected")


def test_a_cve_gets_its_image_versions_and_vendor_links_once_per_product(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vendor_lookup.feeds, "enabled", lambda: True)
    hub = _Hub()
    look = vendor_lookup.VendorLookup(cvedb.CveDb(tmp_path), get=hub)
    answer = look.for_cve(DETAIL, exploits=[])
    assert (answer["vendor"], answer["product"]) == ("atlassian", "confluence_data_center")
    assert answer["image"]["name"] == "atlassian/confluence"
    assert (answer["vulnerable"], answer["fixed"]) == ("8.5.3", "8.5.4")
    assert answer["references"] == [
        {"url": "https://jira.atlassian.com/CONFSERVER-93833", "tag": "Vendor Advisory"}
    ]
    assert answer["ai_state"] == ""
    asked = len(hub.asked)
    look.for_cve({**DETAIL, "cve": "CVE-2023-22515"}, exploits=[])
    assert len(hub.asked) == asked, "the same product was looked up twice"


def _no_image(url: str) -> bytes:
    if url.startswith("https://hub.docker.com/v2/search/"):
        return json.dumps({"results": []}).encode()
    if url == "https://vendor.test/downloads":
        return b"<html>downloads</html>"
    if url == "https://hub.docker.com/v2/repositories/vendor/product/":
        return b"{}"
    raise urllib.error.URLError("nothing here")


def _wait(look: vendor_lookup.VendorLookup, vendor: str, product: str) -> dict[str, Any]:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        held = look.db.product_info(vendor, product) or {}
        if held.get("ai_state") not in {None, "", "working"}:
            return held
        time.sleep(0.02)
    raise AssertionError("the model was never asked")


def test_with_nothing_on_docker_hub_the_model_is_asked_and_its_links_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vendor_lookup.feeds, "enabled", lambda: True)
    reply = {
        "vendor_site": "https://made-up.test/",
        "download_page": "https://vendor.test/downloads",
        "docker_image": "vendor/product",
        "install": "Run the installer.",
        "licence": "30-day trial.",
    }
    prompts: list[str] = []

    def ask(_system: str, prompt: str) -> str:
        prompts.append(prompt)
        return json.dumps(reply)

    look = vendor_lookup.VendorLookup(cvedb.CveDb(tmp_path), get=_no_image, ask=ask)
    detail = {**DETAIL, "affected": [{"vendor": "vendor", "product": "product", "versions": "< 2"}]}
    first = look.for_cve(detail, exploits=[])
    assert first["ai_state"] == "working"
    held = _wait(look, "vendor", "product")
    assert held["ai_state"] == "done"
    assert held["ai"] == {
        "download_page": "https://vendor.test/downloads",
        "docker_image": "vendor/product",
        "install": "Run the installer.",
        "licence": "30-day trial.",
    }
    assert "CVE-2023-22527" in prompts[0]
    # Asked once per product.
    look.for_cve(detail, exploits=[])
    assert len(prompts) == 1


def test_the_model_is_not_asked_for_low_severity_or_past_the_daily_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vendor_lookup.feeds, "enabled", lambda: True)
    calls: list[str] = []
    look = vendor_lookup.VendorLookup(
        cvedb.CveDb(tmp_path), get=_no_image, ask=lambda _s, p: calls.append(p) or "{}"
    )
    low = {**DETAIL, "severity": "medium", "affected": [{"vendor": "a", "product": "b"}]}
    assert look.for_cve(low, exploits=[])["ai_state"] == ""
    today = time.strftime("%Y-%m-%d", time.gmtime())
    look.db.mark(f"vendor_ai:{today}", str(vendor_lookup.AI_PER_DAY))
    high = {**DETAIL, "affected": [{"vendor": "c", "product": "d", "versions": "1"}]}
    assert look.for_cve(high, exploits=[])["ai_state"].startswith("skipped")
    assert calls == []


def test_a_vulhub_environment_is_enough_to_run_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vendor_lookup.feeds, "enabled", lambda: True)
    look = vendor_lookup.VendorLookup(cvedb.CveDb(tmp_path), get=_no_image, ask=lambda _s, _p: "{}")
    vulhub = {"source": "vulhub", "ref": "confluence/CVE-2023-22527", "url": "https://v.test/x"}
    answer = look.for_cve(DETAIL, exploits=[vulhub])
    assert answer["vulhub"] == {"url": "https://v.test/x", "ref": "confluence/CVE-2023-22527"}
    assert answer["ai_state"] == ""


class _Projects:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self.lock = threading.Lock()

    def all(self) -> list[dict[str, Any]]:
        return self.items

    def create(self, body: dict[str, Any]) -> dict[str, Any]:
        image = body.get("image") or ""
        project = {
            "id": f"p{len(self.items)}",
            "name": body.get("name"),
            "kind": body["kind"],
            "deploy": {"image": f"docker.io/{image}:latest" if image else ""},
            "install_notes": "",
        }
        self.items.append(project)
        return project

    def set_notes(self, project_id: str, notes: str) -> None:
        next(p for p in self.items if p["id"] == project_id)["install_notes"] = notes


class _Lab:
    def __init__(self) -> None:
        self.projects = _Projects()


class _Tracker:
    def __init__(self, cve: str) -> None:
        self.cve = cve

    def vendor(self, _raw: Any) -> dict[str, Any]:
        return {
            "cve": self.cve,
            "vendor": "atlassian",
            "product": "confluence_data_center",
            "bounds": ["< 8.5.4"],
            "references": [{"url": "https://jira.atlassian.com/x", "tag": "Vendor Advisory"}],
            "vulhub": None,
            "image": {"name": "atlassian/confluence"},
            "vulnerable": "8.5.3",
            "fixed": "8.5.4",
            "ai": None,
        }


def test_a_vendor_project_is_created_once_and_collects_each_cves_notes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cve_lab, "normalize_image", lambda raw: f"docker.io/{raw}:latest")
    lab = _Lab()
    made = cve_lab.vendor_project(lab, _Tracker("CVE-2023-22527"), "CVE-2023-22527")  # type: ignore[arg-type]
    again = cve_lab.vendor_project(lab, _Tracker("CVE-2023-22515"), "CVE-2023-22515")  # type: ignore[arg-type]
    assert made == {"project": "p0", "created": True}
    assert again == {"project": "p0", "created": False}
    notes = lab.projects.items[0]["install_notes"]
    assert "## CVE-2023-22527" in notes
    assert "## CVE-2023-22515" in notes
    assert "- Vulnerable version: 8.5.3" in notes
    assert "- First fixed version: 8.5.4" in notes
    assert lab.projects.items[0]["name"] == "Confluence Data Center"
