"""Where a vendor keeps its old releases, and which of them a 1-day needs."""

from __future__ import annotations

import http.server
import json
import threading
import urllib.request
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import cvedb, vendor_downloads, vendor_lookup
from strix.interface.web.vendor_downloads import CATALOG


if TYPE_CHECKING:
    from pathlib import Path


def test_each_kind_of_listing_is_read() -> None:
    apache = b'<a href="5.18.2/">5.18.2/</a> <a href="5.18.3/">x</a> <a href="KEYS">'
    assert vendor_downloads.parse_versions(CATALOG["activemq"], apache) == ["5.18.2", "5.18.3"]
    ofbiz = b'href="apache-ofbiz-18.12.14.zip" href="apache-ofbiz-18.12.14.zip.asc"'
    assert vendor_downloads.parse_versions(CATALOG["ofbiz"], ofbiz) == ["18.12.14"]
    git = (
        b"003f0000 refs/tags/v4.7.4\n0040aaaa refs/tags/v4.7.4^{}\n"
        b"003fbbbb refs/tags/v4.7.10\n0040cccc refs/tags/nightly\n"
    )
    assert vendor_downloads.parse_versions(CATALOG["openfire"], git) == ["4.7.4", "4.7.10"]
    jetbrains = json.dumps({"TC": [{"version": "2023.11.4"}, {"version": "2023.11.3"}]})
    assert vendor_downloads.parse_versions(CATALOG["teamcity"], jetbrains.encode()) == [
        "2023.11.3",
        "2023.11.4",
    ]
    plugin = vendor_downloads.source_for("x", "y", {"description": "plugin for WordPress"})
    assert plugin is not None
    wordpress = json.dumps({"versions": {"5.9": "u", "5.9.2": "u", "trunk": "u"}}).encode()
    assert vendor_downloads.parse_versions(plugin, wordpress) == ["5.9", "5.9.2"]


def test_a_listing_per_major_version_the_cve_touches() -> None:
    urls = vendor_downloads.listing_urls(CATALOG["tomcat"], [">= 9.0.0 < 9.0.98", "< 10.1.34"])
    assert urls == [
        "https://archive.apache.org/dist/tomcat/tomcat-10/",
        "https://archive.apache.org/dist/tomcat/tomcat-9/",
    ]
    assert vendor_downloads.listing_urls(CATALOG["keycloak"], ["< 24.0.3"]) == [
        "https://github.com/keycloak/keycloak.git/info/refs?service=git-upload-pack"
    ]
    url = vendor_downloads.fill(CATALOG["openfire"].templates[0], "4.7.4")
    assert url.endswith("/v4.7.4/openfire_4_7_4.tar.gz")
    url = vendor_downloads.fill(CATALOG["tomcat"].templates[0], "9.0.97")
    assert url.endswith("/tomcat-9/v9.0.97/bin/apache-tomcat-9.0.97.tar.gz")


def test_without_a_listing_the_versions_come_from_nvds_ranges() -> None:
    vulnerable, fixed = vendor_downloads.candidates(["< 8.5.4"])
    assert fixed == ["8.5.4"]
    assert vulnerable[:3] == ["8.5.3", "8.5.2", "8.5.1"]
    assert vendor_downloads.candidates(["<= 2.441"]) == (["2.441"], [])
    assert vendor_downloads.candidates(["3.2.1"]) == (["3.2.1"], [])
    # 9.0 has no predecessor that can be named without a list.
    assert vendor_downloads.candidates(["< 9.0"])[0] == []


def test_wordpress_plugins_are_known_by_their_slug() -> None:
    detail = {
        "description": "The Foo plugin for WordPress is vulnerable to SQL injection.",
        "references": [
            {"url": "https://www.wordfence.com/threat-intel/x"},
            {"url": "https://plugins.trac.wordpress.org/browser/foo-forms/tags/1.2/x.php"},
        ],
    }
    assert vendor_downloads.wordpress_plugin(detail, "foo forms pro") == "foo-forms"
    assert (
        vendor_downloads.wordpress_plugin({"description": "plugin for WordPress"}, "a b") == "a-b"
    )
    assert vendor_downloads.wordpress_plugin({"description": "Drupal module"}, "a b") == ""
    source = vendor_downloads.source_for("someone", "foo forms pro", detail)
    assert source is not None and source.kind == "wordpress"
    assert vendor_downloads.fill(source.templates[0], "1.2") == (
        "https://downloads.wordpress.org/plugin/foo-forms.1.2.zip"
    )
    assert "wp plugin activate foo-forms" in source.notes
    # A catalog entry is only the vendor's own product of that name.
    assert vendor_downloads.source_for("someone", "openfire", {}) is None


def test_a_link_from_the_model_must_be_on_the_vendors_own_site() -> None:
    vendor_ref = {"url": "https://example-vendor.com/security/x", "tags": ["Vendor Advisory"]}
    detail = {"references": [vendor_ref]}
    assert vendor_downloads.allowed("https://example-vendor.com/dl/p-1.2.tar.gz", detail)
    assert vendor_downloads.allowed("https://downloads.example-vendor.com/p-1.2.tar.gz", detail)
    assert not vendor_downloads.allowed("http://downloads.example-vendor.com/p.tgz", detail)
    assert not vendor_downloads.allowed("https://evil.test/p-1.2.tar.gz", detail)
    # The vendor's site by the public suffix list: a sister host of the
    # advisory's is the vendor's, a neighbour under the same suffix is not.
    sub = {"references": [{"url": "https://sa.vendor.co.uk/x", "tags": ["Vendor Advisory"]}]}
    assert vendor_downloads.allowed("https://dl.vendor.co.uk/p-1.2.tgz", sub)
    assert not vendor_downloads.allowed("https://evil.co.uk/p-1.2.tgz", sub)
    assert not vendor_downloads.allowed("https://user@sa.vendor.co.uk/p.tgz", sub)
    atlassian = {
        "references": [{"url": "https://confluence.atlassian.com/sa", "tags": ["Release Notes"]}]
    }
    link = "https://product-downloads.atlassian.com/software/x/x-8.5.3.tar.gz"
    assert vendor_downloads.allowed(link, atlassian)
    # One tenant of a shared host is not another, even on a host we do not list.
    app = {"references": [{"url": "https://vendor.vercel.app/sa", "tags": ["Vendor Advisory"]}]}
    assert not vendor_downloads.allowed("https://evil.vercel.app/p-1.2.tgz", app)
    assert vendor_downloads.site_of("a.b.azurewebsites.net") == "b.azurewebsites.net"
    assert vendor_downloads.site_of("10.0.0.1") == ""


def test_shared_hosts_and_forges_vouch_for_nobody() -> None:
    for ref, link in (
        ("https://someone.github.io/writeup", "https://someone.github.io/p-1.2.tgz"),
        ("https://github.com/vendor/p/security", "https://github.com/attacker/p/p-1.2.tgz"),
        ("https://gitlab.com/vendor/p", "https://gitlab.com/attacker/p-1.2.tgz"),
        ("https://x.herokuapp.com/sa", "https://x.herokuapp.com/p-1.2.tgz"),
        ("https://10.0.0.5/sa", "https://10.0.0.5/p-1.2.tgz"),
    ):
        detail = {"references": [{"url": ref, "tags": ["Vendor Advisory"]}]}
        assert not vendor_downloads.allowed(link, detail), link
    # "Patch" and "Product" often point at a forge or a store: not evidence.
    patch = {"references": [{"url": "https://acme-vendor.com/p", "tags": ["Patch", "Product"]}]}
    assert not vendor_downloads.allowed("https://acme-vendor.com/p-1.2.tgz", patch)
    # A host with no known public suffix is nobody's site: refused.
    odd = {"references": [{"url": "https://vendor.test/sa", "tags": ["Vendor Advisory"]}]}
    assert not vendor_downloads.allowed("https://vendor.test/p-1.2.tgz", odd)


def test_the_catalog_is_trusted_for_its_own_addresses_only() -> None:
    openfire = "https://github.com/igniterealtime/Openfire/releases/download/"
    assert vendor_downloads.trusted(f"{openfire}v4.7.4/openfire_4_7_4.tar.gz", {})
    assert vendor_downloads.trusted(
        "https://archive.apache.org/dist/tomcat/tomcat-9/v9.0.97/bin/apache-tomcat-9.0.97.tar.gz",
        {},
    )
    assert vendor_downloads.trusted("https://downloads.wordpress.org/plugin/foo-bar.1.2.zip", {})
    # The same hosts, somebody else's files.
    assert not vendor_downloads.trusted(
        "https://github.com/attacker/x/releases/download/v1/x.tgz", {}
    )
    assert not vendor_downloads.trusted("https://archive.apache.org/dist/x/1.2/x.tgz", {})
    assert not vendor_downloads.trusted(f"{openfire}v4.7.4/openfire_4_7_4.tar.gz/../../x", {})


DETAIL = {
    "cve": "CVE-2024-38856",
    "severity": "critical",
    "description": "Incorrect authorization in Apache OFBiz.",
    "affected": [{"vendor": "apache", "product": "ofbiz", "versions": "< 18.12.15"}],
    "references": [{"url": "https://lists.apache.org/thread/x", "tags": ["Mailing List"]}],
}


def _fake_web(listing: bytes) -> tuple[Any, Any, list[str]]:
    asked: list[str] = []

    def get(url: str) -> bytes:
        asked.append(url)
        if "hub.docker.com" in url:
            return json.dumps({"results": [], "next": None}).encode()
        if url == "https://archive.apache.org/dist/ofbiz/":
            return listing
        raise OSError("nothing there")

    def size(url: str) -> int | None:
        asked.append("HEAD " + url)
        return 31_000_000 if url.endswith(("18.12.14.zip", "18.12.15.zip")) else None

    return get, size, asked


def test_with_no_image_the_vendors_downloads_are_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vendor_lookup.feeds, "enabled", lambda: True)
    listing = b'href="apache-ofbiz-18.12.14.zip" href="apache-ofbiz-18.12.15.zip"'
    get, size, asked = _fake_web(listing)
    look = vendor_lookup.VendorLookup(cvedb.CveDb(tmp_path), get=get, size=size, ask=None)
    answer = look.for_cve(DETAIL, exploits=[], ask_ai=False)
    downloads = answer["downloads"]
    base = "https://archive.apache.org/dist/ofbiz/apache-ofbiz-"
    assert downloads["source"] == "ofbiz" and downloads["listed"] == 2
    assert downloads["vulnerable"] == {
        "version": "18.12.14",
        "url": f"{base}18.12.14.zip",
        "size": 31_000_000,
    }
    assert downloads["fixed"]["version"] == "18.12.15"
    assert "gradlew" in downloads["notes"]
    # Asked again, it is all remembered: no listing and no file checks.
    asked.clear()
    look.for_cve(DETAIL, exploits=[], ask_ai=False)
    assert not [a for a in asked if "apache.org" in a]


def test_the_models_download_link_becomes_a_checked_pattern(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vendor_lookup.feeds, "enabled", lambda: True)
    there = {
        "https://dl.acme-vendor.com/p/2.4.1/p-2.4.1.tar.gz",
        "https://dl.acme-vendor.com/p/2.4.0/p-2.4.0.tar.gz",
    }
    look = vendor_lookup.VendorLookup(
        cvedb.CveDb(tmp_path),
        get=lambda _u: b"{}",
        size=lambda url: 5 if url in there else None,
        ask=None,
    )
    detail = {
        "references": [
            {"url": "https://www.acme-vendor.com/advisory/1", "tags": ["Vendor Advisory"]}
        ]
    }
    reply = {
        "download_url": "https://dl.acme-vendor.com/p/2.4.1/p-2.4.1.tar.gz",
        "download_version": "2.4.1",
    }
    checked = look.checked(reply, detail)
    assert (
        checked["download_template"] == "https://dl.acme-vendor.com/p/{version}/p-{version}.tar.gz"
    )
    # Not the vendor's site: dropped, however real the file.
    elsewhere = {**reply, "download_url": "https://mirror.test/p/2.4.1/p-2.4.1.tar.gz"}
    assert "download_template" not in look.checked(elsewhere, detail)
    # And from the pattern, the versions NVD's range implies.
    what = {"vendor": "v", "product": "p", "bounds": ["< 2.4.2"]}
    found = look.downloads(what, detail, {"ai": checked})
    assert found is not None
    assert found["source"] == "vendor-site" and found["listed"] == 0
    assert found["vulnerable"]["version"] == "2.4.1"
    assert found["fixed"] is None


def test_a_model_link_cannot_choose_its_own_host() -> None:
    # Only a reference NVD tags as the vendor's names the vendor's host.
    blog = {"references": [{"url": "https://blog.attacker.test/cve", "tags": ["Exploit"]}]}
    assert not vendor_downloads.allowed("https://dl.attacker.test/p-1.2.tgz", blog)
    # A "version" that is part of the host never becomes a placeholder there.
    assert vendor_downloads.template_from("https://1.2.vendor.test/p-1.2.tgz", "1.2") == (
        "https://1.2.vendor.test/p-{version}.tgz"
    )
    assert vendor_downloads.template_from("https://vendor.test/dl/p.tgz", "vendor") == ""
    assert vendor_downloads.template_from("https://vendor.test/p-1.2.tgz?x=1.2", "1.2") == ""


def test_a_download_that_lands_on_an_internal_address_is_refused_at_the_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the name check too: a name that answers differently the second time."""
    from strix.interface.web import lab_docs  # noqa: PLC0415

    server = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(lab_docs, "_private", lambda _host: False)
    try:
        with pytest.raises(lab_docs.DocError, match="private network"):
            lab_docs.download(
                f"http://127.0.0.1:{server.server_port}/", tmp_path / "x", max_bytes=99
            )
    finally:
        server.shutdown()


def test_a_download_redirect_cannot_reach_inside_or_drop_to_http() -> None:
    from strix.interface.web import lab_docs  # noqa: PLC0415

    hop = lab_docs._CheckedRedirects()
    request = urllib.request.Request("https://vendor.example/p.tgz")
    for target in ("http://example.com/p.tgz", "https://127.0.0.1/p", "file:///etc/passwd"):
        with pytest.raises(lab_docs.DocError):
            hop.redirect_request(request, None, 302, "Found", {}, target)
