"""Vendor builds that are not on Docker Hub: from the vendor's own downloads.

A vendor 1-day needs the product in two versions. When the vendor publishes
images, :mod:`vendor_lookup` takes them from Docker Hub. Plenty do not --
OFBiz, ActiveMQ, Openfire, GeoServer, Keycloak's own builds, every WordPress
plugin -- but they do keep every old release at a URL that only differs by
the version. This module knows those layouts, lists the versions each vendor
has published, and names the archive for a version; the lab downloads it and
the setup agent installs it, as it does for an archive uploaded by hand.

Three ways to a download, most trusted first:

* **The catalog** below: where a few vendors keep their releases, and where
  the list of versions is.
* **WordPress plugins**, whose every version is on wordpress.org.
* **The local model's suggestion**: one direct link it knows for one version,
  turned into a pattern. Only links on a host the CVE's own references name
  (the vendor's site) or a host in the catalog are taken, and a link is used
  only after the file is seen to be there.

Nothing here is run: an archive is data until the setup agent installs it in
the lab, as the operator's own upload would be.
"""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import tldextract

from strix.interface.web import feeds


if TYPE_CHECKING:
    from collections.abc import Callable


#: Archive names the lab can unpack (see lab_dists.SUFFIXES).
ARCHIVES = (".zip", ".jar", ".war", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz")
#: How far back from a fixed version the lab looks for the last vulnerable one.
MAX_PROBES = 8

_NUMBER = r"\d+(?:\.\d+)+"


@dataclass(frozen=True)
class Source:
    """Where one product's releases are, by version."""

    name: str
    #: The product's downloads page, for people.
    page: str
    #: Archive URLs by ``{version}``, ``{major}`` and ``{version_}`` (dots as
    #: underscores); the first one that exists for a version wins.
    templates: tuple[str, ...]
    #: Where the published versions are listed (may use ``{major}``).
    listings: tuple[str, ...] = ()
    #: How to read a listing: ``index`` (a web directory), ``git`` (a GitHub
    #: repository's tags), ``jetbrains`` or ``wordpress``.
    kind: str = "index"
    #: Where a version is, in an ``index`` listing.
    pattern: str = rf'href="({_NUMBER})/"'
    #: A tag prefix to drop, in a ``git`` listing ("v4.7.4").
    tag_prefix: str = ""
    #: For the setup agent: what installing this involves.
    notes: str = ""
    vendors: frozenset[str] = frozenset()


_APACHE = "https://archive.apache.org/dist/"

CATALOG: dict[str, Source] = {
    source.name: source
    for source in (
        Source(
            name="tomcat",
            page=f"{_APACHE}tomcat/",
            templates=(f"{_APACHE}tomcat/tomcat-{{major}}/v{{version}}/bin/apache-tomcat-{{version}}.tar.gz",),
            listings=(f"{_APACHE}tomcat/tomcat-{{major}}/",),
            pattern=rf'href="v({_NUMBER})/"',
            vendors=frozenset({"apache"}),
        ),
        Source(
            name="activemq",
            page=f"{_APACHE}activemq/",
            templates=(f"{_APACHE}activemq/{{version}}/apache-activemq-{{version}}-bin.tar.gz",),
            listings=(f"{_APACHE}activemq/",),
            notes="ActiveMQ Classic: a Java broker started with bin/activemq console; "
            "OpenWire listens on 61616 and the web console on 8161.",
            vendors=frozenset({"apache"}),
        ),
        Source(
            name="ofbiz",
            page=f"{_APACHE}ofbiz/",
            templates=(f"{_APACHE}ofbiz/apache-ofbiz-{{version}}.zip",),
            listings=(f"{_APACHE}ofbiz/",),
            pattern=rf'href="apache-ofbiz-({_NUMBER})\.zip"',
            notes="OFBiz builds from this source release with its Gradle wrapper "
            "(./gradlew cleanAll loadAll, then ./gradlew ofbiz); it serves HTTPS on 8443.",
            vendors=frozenset({"apache"}),
        ),
        Source(
            name="solr",
            page=f"{_APACHE}solr/solr/",
            templates=(f"{_APACHE}solr/solr/{{version}}/solr-{{version}}.tgz",),
            listings=(f"{_APACHE}solr/solr/",),
            vendors=frozenset({"apache"}),
        ),
        Source(
            name="druid",
            page=f"{_APACHE}druid/",
            templates=(f"{_APACHE}druid/{{version}}/apache-druid-{{version}}-bin.tar.gz",),
            listings=(f"{_APACHE}druid/",),
            vendors=frozenset({"apache"}),
        ),
        Source(
            name="openfire",
            page="https://github.com/igniterealtime/Openfire/releases",
            templates=(
                "https://github.com/igniterealtime/Openfire/releases/download/"
                "v{version}/openfire_{version_}.tar.gz",
            ),
            listings=("igniterealtime/Openfire",),
            kind="git",
            tag_prefix="v",
            notes="Openfire: a Java XMPP server, bin/openfire.sh; the admin console "
            "listens on 9090 and its setup wizard runs on first start.",
            vendors=frozenset({"igniterealtime"}),
        ),
        Source(
            name="keycloak",
            page="https://github.com/keycloak/keycloak/releases",
            templates=(
                "https://github.com/keycloak/keycloak/releases/download/"
                "{version}/keycloak-{version}.tar.gz",
            ),
            listings=("keycloak/keycloak",),
            kind="git",
            notes="Keycloak: bin/kc.sh start-dev serves on 8080; set "
            "KC_BOOTSTRAP_ADMIN_USERNAME/PASSWORD (older: KEYCLOAK_ADMIN) for the admin.",
            vendors=frozenset({"redhat", "keycloak"}),
        ),
        Source(
            name="geoserver",
            page="https://geoserver.org/download/",
            templates=(
                "https://downloads.sourceforge.net/project/geoserver/GeoServer/"
                "{version}/geoserver-{version}-bin.zip",
            ),
            listings=("geoserver/geoserver",),
            kind="git",
            notes="GeoServer's platform-independent binary: bin/startup.sh on a Java "
            "runtime, serving /geoserver on 8080 (admin / geoserver).",
            vendors=frozenset({"geoserver", "osgeo"}),
        ),
        Source(
            name="jenkins",
            page="https://get.jenkins.io/",
            templates=(
                "https://get.jenkins.io/war-stable/{version}/jenkins.war",
                "https://get.jenkins.io/war/{version}/jenkins.war",
            ),
            listings=("https://get.jenkins.io/war-stable/", "https://get.jenkins.io/war/"),
            notes="Jenkins: java -jar jenkins.war on a matching Java runtime, port 8080.",
            vendors=frozenset({"jenkins"}),
        ),
        Source(
            name="teamcity",
            page="https://www.jetbrains.com/teamcity/download/other.html",
            templates=("https://download.jetbrains.com/teamcity/TeamCity-{version}.tar.gz",),
            listings=("TC",),
            kind="jetbrains",
            notes="TeamCity: bin/teamcity-server.sh run (or runAll.sh start), port 8111; "
            "the first start asks for a data directory and an internal database.",
            vendors=frozenset({"jetbrains"}),
        ),
    )
}

_WP_SLUG = re.compile(
    r"https?://(?:plugins\.trac\.wordpress\.org/(?:browser|changeset/[^/]+|log)"
    r"|(?:[a-z]+\.)?wordpress\.org/plugins)/([a-z0-9][a-z0-9-]{0,80})(?:/|$|\?|#)"
)
_WP_NOTES = (
    "This is a WordPress plugin, not a standalone product. Run the official "
    "wordpress image with a MySQL/MariaDB database, mount this tree at "
    "/var/www/html/wp-content/plugins/{slug}, finish the install (wp-cli: wp core "
    "install, an admin user) and activate the plugin (wp plugin activate {slug}). "
    "The app's URL is WordPress's own."
)


def source_for(
    vendor: str, product: str, detail: dict[str, Any], ai: dict[str, Any] | None = None
) -> Source | None:
    """Where this product's releases are, if anywhere the lab knows."""
    known = CATALOG.get(product.strip().lower())
    if known and (not known.vendors or vendor.strip().lower() in known.vendors):
        return known
    slug = wordpress_plugin(detail, product)
    if slug:
        return Source(
            name="wordpress-plugin",
            page=f"https://wordpress.org/plugins/{slug}/advanced/",
            templates=(f"https://downloads.wordpress.org/plugin/{slug}.{{version}}.zip",),
            listings=(slug,),
            kind="wordpress",
            notes=_WP_NOTES.format(slug=slug),
        )
    template = str((ai or {}).get("download_template") or "")
    if template:
        return Source(
            name="vendor-site",
            page=str((ai or {}).get("download_page") or ""),
            templates=(template,),
            notes=str((ai or {}).get("install") or ""),
        )
    return None


def wordpress_plugin(detail: dict[str, Any], product: str) -> str:
    """The plugin's wordpress.org slug, when the CVE is about a WordPress plugin."""
    text = str(detail.get("description") or "")
    for ref in detail.get("references") or []:
        match = _WP_SLUG.match(str(ref.get("url") or ""))
        if match:
            return match[1]
    if re.search(r"\bplugin for WordPress\b|\bWordPress plugin\b", text, re.IGNORECASE):
        slug = re.sub(r"[^a-z0-9]+", "-", product.lower()).strip("-")
        return slug[:80]
    return ""


def fill(template: str, version: str) -> str:
    major = version.split(".", 1)[0]
    return (
        template.replace("{version_}", version.replace(".", "_"))
        .replace("{version}", version)
        .replace("{major}", major)
    )


def listing_urls(source: Source, bounds: list[str]) -> list[str]:
    """Where to read the versions from, for the major versions the CVE touches."""
    if source.kind == "git":
        refs = "info/refs?service=git-upload-pack"
        return [f"https://github.com/{repo}.git/{refs}" for repo in source.listings]
    if source.kind == "jetbrains":
        return [
            f"https://data.services.jetbrains.com/products/releases?code={code}&type=release"
            for code in source.listings
        ]
    if source.kind == "wordpress":
        api = "https://api.wordpress.org/plugins/info/1.0/"
        return [f"{api}{slug}.json" for slug in source.listings]
    urls: list[str] = []
    majors = sorted({m for b in bounds for m in re.findall(r"(?<![\d.])(\d+)\.\d", b)}) or [""]
    for listing in source.listings:
        for major in majors if "{major}" in listing else [""]:
            url = listing.replace("{major}", major)
            if "{major}" not in listing or major:
                urls.append(url)
    return urls


def parse_versions(source: Source, body: bytes) -> list[str]:
    """The versions a listing names."""
    text = body.decode("utf-8", "replace")
    if source.kind == "git":
        prefix = re.escape(source.tag_prefix)
        found = re.findall(rf"refs/tags/{prefix}({_NUMBER})(?:\^\{{\}})?\s", text + "\n")
    elif source.kind == "jetbrains":
        data = json.loads(text)
        found = [str(r.get("version") or "") for rows in data.values() for r in rows or []]
    elif source.kind == "wordpress":
        data = json.loads(text)
        found = [v for v in (data.get("versions") or {}) if re.fullmatch(_NUMBER, v)]
    else:
        found = re.findall(source.pattern, text)
    return sorted({v for v in found if v}, key=_key)


def candidates(bounds: list[str]) -> tuple[list[str], list[str]]:
    """Versions worth trying when nobody lists them: from NVD's ranges alone.

    "< 8.5.4" says 8.5.4 is fixed and the last vulnerable one is one of 8.5.3,
    8.5.2, ... -- whichever the vendor actually published. "<= 8.5.3" names it.
    """
    vulnerable: list[str] = []
    fixed: list[str] = []
    for bound in bounds:
        if match := re.search(rf"<=\s*({_NUMBER})", bound):
            vulnerable.append(match[1])
        elif match := re.search(rf"<\s*({_NUMBER})", bound):
            fixed.append(match[1])
            vulnerable += _before(match[1])
        elif re.fullmatch(_NUMBER, bound.strip()):
            vulnerable.append(bound.strip())
    newest_first = sorted(set(vulnerable), key=_key, reverse=True)
    return newest_first[: MAX_PROBES * 2], sorted(set(fixed), key=_key)


def _before(version: str) -> list[str]:
    parts = [int(p) for p in version.split(".")]
    out: list[str] = []
    for index in range(len(parts) - 1, 0, -1):
        if parts[index] > 0:
            for step in range(1, MAX_PROBES + 1):
                value = parts[index] - step
                if value < 0:
                    break
                out.append(".".join(str(p) for p in [*parts[:index], value, *parts[index + 1 :]]))
            break
    return out


def template_from(url: str, version: str) -> str:
    """A link the model gave for one version, as a pattern for every version.

    The version must look like one, and only the path is turned into a
    pattern: a placeholder in the host would let a "version" choose where
    the download comes from.
    """
    if not re.fullmatch(_NUMBER, version or ""):
        return ""
    parts = urllib.parse.urlsplit(url)
    if version not in parts.path:
        return ""
    path = parts.path.replace(version.replace(".", "_"), "{version_}")
    path = path.replace(version, "{version}")
    if parts.query or parts.fragment:
        return ""
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


# References whose site is the vendor's own: NVD tags them so. "Patch" and
# "Product" are left out -- they often point at a code forge or a store.
_VENDOR_TAGS = frozenset({"Vendor Advisory", "Release Notes"})


def allowed(url: str, detail: dict[str, Any]) -> bool:
    """A model's download link on the vendor's own site. HTTPS only.

    The vendor's site is that of a reference NVD tags as the vendor's
    advisory or release notes, so ``product-downloads.atlassian.com`` is the
    vendor's when the advisory is on ``confluence.atlassian.com``. "Site"
    is the registrable domain by the Public Suffix List, its private part
    included: ``vendor.co.uk``, not ``co.uk``, and one Heroku app is not
    another. Hosts where anyone can publish -- code forges, shared hosting
    -- never count, whatever the tag says.
    """
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme != "https" or not host or parts.username or parts.password:
        return False
    if _is_ip(host) or _shared(host):
        return False
    site = site_of(host)
    if not site:
        return False
    for ref in detail.get("references") or []:
        if not _VENDOR_TAGS & {str(t) for t in ref.get("tags") or []}:
            continue
        ref_host = (urllib.parse.urlsplit(str(ref.get("url") or "")).hostname or "").lower()
        ref_host = ref_host.rstrip(".")
        if not ref_host or _is_ip(ref_host) or _shared(ref_host):
            continue
        if site_of(ref_host) == site:
            return True
    return False


# The Public Suffix List as the package ships it: no network, ever.
_PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def site_of(host: str) -> str:
    """The registrable domain: ``dl.vendor.co.uk`` -> ``vendor.co.uk``; "" if none."""
    if not host or _is_ip(host):
        return ""
    return str(_PSL(host).top_domain_under_public_suffix or "").lower()


def from_catalog(url: str) -> bool:
    """Is this exactly an address the catalog (or wordpress.org) gives for a version?"""
    for source in CATALOG.values():
        for template in source.templates:
            if _template_regex(template).fullmatch(url):
                return True
    return bool(_WP_DOWNLOAD.fullmatch(url))


def trusted(url: str, detail: dict[str, Any]) -> bool:
    """Where the lab will download a version from."""
    return from_catalog(url) or allowed(url, detail)


_WP_DOWNLOAD = re.compile(rf"https://downloads\.wordpress\.org/plugin/[a-z0-9][a-z0-9-]*\.{_NUMBER}\.zip")


def _template_regex(template: str) -> re.Pattern[str]:
    pattern = re.escape(template)
    for name, value in (
        ("version_", r"\d+(?:_\d+)+"),
        ("version", _NUMBER),
        ("major", r"\d+"),
    ):
        pattern = pattern.replace(re.escape("{" + name + "}"), value)
    return re.compile(pattern)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _shared(host: str) -> bool:
    return any(host == site or host.endswith("." + site) for site in _SHARED)


# Hosts where anyone can publish: a reference there vouches for nobody, and
# a link there could be anybody's file.
_SHARED = frozenset(
    {
        # code forges and package hosts
        "github.com", "githubusercontent.com", "github.io", "gitlab.com", "gitlab.io",
        "bitbucket.org", "codeberg.org", "sourceforge.net", "sourceforge.io",
        "launchpad.net", "gitee.com", "sr.ht", "pypi.org", "npmjs.com", "npmjs.org",
        "hub.docker.com", "docker.io", "repo1.maven.org", "wordpress.org", "wordpress.com",
        # shared hosting, storage and CDNs
        "amazonaws.com", "cloudfront.net", "azurewebsites.net", "windows.net",
        "blob.core.windows.net", "herokuapp.com", "netlify.app", "vercel.app",
        "pages.dev", "workers.dev", "appspot.com", "web.app", "firebaseapp.com",
        "googleusercontent.com", "storage.googleapis.com", "fly.dev", "onrender.com",
        "dropbox.com", "drive.google.com", "box.com", "mega.nz", "mediafire.com",
        # blogs, pastes, social, and the CVE databases themselves
        "medium.com", "blogspot.com", "substack.com", "pastebin.com", "gist.github.com",
        "twitter.com", "x.com", "google.com", "mitre.org", "nist.gov", "cisa.gov",
    }
)  # fmt: skip


def is_archive(url: str) -> bool:
    return urllib.parse.urlsplit(url).path.lower().endswith(ARCHIVES)


def size_of(url: str, *, timeout: float = 30) -> int | None:
    """The file's size if it is there (``0``: there, size unknown); else ``None``."""
    for method, headers in (("HEAD", {}), ("GET", {"Range": "bytes=0-0"})):
        request = urllib.request.Request(  # noqa: S310 - https only, checked by callers
            url, method=method, headers={"User-Agent": feeds.USER_AGENT, **headers}
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                if urllib.parse.urlsplit(response.geturl()).scheme != "https":
                    return None
                ranged = response.headers.get("Content-Range") or ""
                if ranged and "/" in ranged and ranged.rsplit("/", 1)[1].isdigit():
                    return int(ranged.rsplit("/", 1)[1])
                return int(response.headers.get("Content-Length") or 0)
        except urllib.error.HTTPError as exc:
            if exc.code in {404, 410}:
                return None
            continue
        except (OSError, ValueError):
            return None
    return None


def expected_digest(url: str, get: Callable[[str], bytes]) -> tuple[str, str] | None:
    """The checksum the vendor publishes next to the file, if it does."""
    for algorithm in ("sha512", "sha256"):
        try:
            text = get(f"{url}.{algorithm}").decode("ascii", "replace")
        except (OSError, ValueError):
            continue
        length = 128 if algorithm == "sha512" else 64
        match = re.search(rf"\b([0-9a-fA-F]{{{length}}})\b", text)
        if match:
            return algorithm, match[1].lower()
    return None


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version)[:5])


__all__ = [
    "CATALOG",
    "Source",
    "allowed",
    "candidates",
    "expected_digest",
    "fill",
    "from_catalog",
    "is_archive",
    "listing_urls",
    "parse_versions",
    "site_of",
    "size_of",
    "source_for",
    "template_from",
    "trusted",
    "wordpress_plugin",
]
