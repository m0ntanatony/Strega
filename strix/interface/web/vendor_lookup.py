"""Where to get a closed-source product, and which two versions a 1-day needs.

OSV only knows fixing commits for open source, so for Confluence, Fortinet,
Exchange and the rest the CVE page used to say "no diff to hunt" and stop.
What a vendor 1-day actually needs is the software running in two versions,
the last vulnerable one and the first fixed one. Most of that is answerable
without a model:

* **NVD's own references**, tagged "Vendor Advisory", "Release Notes",
  "Product" or "Patch" -- the vendor's advisory and download pages;
* **Docker Hub**, which most vendors publish images to, with every version as
  a tag;
* **NVD's affected ranges** ("< 8.5.4"), which pick the vulnerable and the
  fixed tag out of that list;
* **Vulhub**, when it has an environment for the CVE.

* **The vendor's own downloads** (:mod:`vendor_downloads`), for products with
  no image: where the vendor keeps every release, and which ones exist.

Only when none of that finds a way to run the product is the local model
asked, once per product, for the vendor's download page and what installing
it involves. Every link it gives is checked before it is shown, and an image
it names must exist on Docker Hub. Answers are kept per product, so the
hundred Confluence CVEs cost one lookup.

Only public facts go out: a product name to Docker Hub, a CVE's published
text to the local model.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from strix.interface.web import cvedb, feeds, vendor_downloads


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.interface.web.vendor_downloads import Source


logger = logging.getLogger(__name__)

HUB_SEARCH = "https://hub.docker.com/v2/search/repositories/?query={query}&page_size=25"
HUB_REPO = "https://hub.docker.com/v2/repositories/{name}/"
HUB_TAGS = "https://hub.docker.com/v2/repositories/{name}/tags?page_size=100&name={prefix}"
HUB_PAGE = "https://hub.docker.com/r/{name}"

KEEP_DAYS = 14
TAG_PAGES = 4
MAX_TAGS = 600
#: Model lookups a day, at most: each is a product nobody could find otherwise.
AI_PER_DAY = 50
AI_SEVERITIES = {"critical", "high"}

#: A tag that is a version: "8.5.4", "v2.1", or with an edition ("16.7.1-ce.0").
_PLAIN_VERSION = re.compile(r"^v?(\d+(?:\.\d+){1,3})(?:-(?:ce|ee|community|oss)(?:\.\d+)?)?$")
_REFERENCE_TAGS = ("Vendor Advisory", "Release Notes", "Product", "Patch", "Mitigation")

SYSTEM = (
    "You help an operator install a specific version of a commercial software product in "
    "their own private lab, to reproduce a published CVE. Answer with one JSON object and "
    "nothing else:\n"
    '{"vendor_site": "", "download_page": "", "download_url": "", "download_version": "", '
    '"docker_image": "", "install": "", "licence": "", "notes": ""}\n'
    "- download_page: the vendor's page where old versions can be downloaded, if any.\n"
    "- download_url: a direct link to one specific version's Linux archive (.zip, .tar.gz, "
    ".war ...) on the vendor's own site, the kind whose address differs between versions only "
    "by the version; download_version: the version in that link. Empty if downloads need a "
    "login or there is no such archive.\n"
    "- docker_image: an image on Docker Hub (namespace/name) that ships this product, if any.\n"
    "- install: two to five sentences on how it is installed (installer, archive, appliance "
    "image, OS requirements, database it needs).\n"
    "- licence: whether a free trial, evaluation or developer licence exists and how to get it.\n"
    "Give only URLs and image names you are confident exist; leave a field empty otherwise. "
    "Never invent version numbers."
)


def subject(detail: dict[str, Any]) -> dict[str, Any] | None:
    """The product the CVE is about, and every affected range NVD gives for it."""
    affected = list(detail.get("affected") or [])
    if not affected:
        return None
    first = affected[0]
    vendor, product = str(first.get("vendor") or ""), str(first.get("product") or "")
    if not product:
        return None
    bounds = [
        str(row.get("versions") or "")
        for row in affected
        if row.get("vendor") == vendor and row.get("product") == product
    ]
    return {"vendor": vendor, "product": product, "bounds": [b for b in bounds if b]}


def references(detail: dict[str, Any]) -> list[dict[str, str]]:
    """The advisory's links that lead to the vendor, the most useful kinds first."""
    picked: list[dict[str, str]] = []
    for wanted in _REFERENCE_TAGS:
        for ref in detail.get("references") or []:
            tags = [str(t) for t in ref.get("tags") or []]
            url = str(ref.get("url") or "")
            if (
                wanted in tags
                and url.startswith("https://")
                and all(p["url"] != url for p in picked)
            ):
                picked.append({"url": url, "tag": wanted})
    return picked[:8]


def pair(tags: list[str], bounds: list[str]) -> tuple[str, str]:
    """The newest affected tag, and the first tag after it that is not affected."""
    plain = sorted({t for t in tags if _PLAIN_VERSION.match(t)}, key=_key)
    if not plain or not bounds:
        return "", ""

    def affected(tag: str) -> bool:
        match = _PLAIN_VERSION.match(tag)
        number = match[1] if match else tag
        return any(cvedb.version_in(number, b) for b in bounds)

    hit = [t for t in plain if affected(t)]
    if not hit:
        return "", ""
    vulnerable = hit[-1]
    later = [t for t in plain if _key(t) > _key(vulnerable) and not affected(t)]
    return vulnerable, later[0] if later else ""


def _key(tag: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", tag)[:4])


#: Words an image name may add to the product's and still be the product.
_EDITIONS = {"ce", "ee", "server", "community", "enterprise", "oss", "core", "edition"}


def pick_image(results: list[dict[str, Any]], vendor: str, product: str) -> dict[str, Any] | None:
    """The image that is the product, not somebody's wrapper of it, when there is one.

    Only official images and the vendor's own namespace are offered. Among
    those, the image named exactly as the product wins, then the product plus
    an edition ("gitlab-ce"), then anything else with its name in it ("gitlab-
    runner" is the vendor's, but not the product). Pulls break ties.
    """
    words = _words(product)
    owner = _words(vendor)
    if not words:
        return None
    best: tuple[int, int, dict[str, Any]] | None = None
    for row in results:
        name = str(row.get("repo_name") or "")
        namespace, _, short = name.rpartition("/")
        if not short or namespace == "vulhub":
            continue
        short_words = _words(short)
        official = bool(row.get("is_official"))
        own = bool(owner) and _words(namespace or "library")[:1] == owner[:1]
        if not (official or own) or words[0] not in short_words:
            continue
        extra = set(short_words) - set(words)
        if short_words in (words, words[:1]):
            fit = 3
        elif extra <= _EDITIONS:
            fit = 2
        else:
            fit = 1
        score = fit * 2 + (1 if own else 0)
        pulls = int(row.get("pull_count") or 0)
        if best is None or (score, pulls) > (best[0], best[1]):
            best = (score, pulls, row)
    if best is None:
        return None
    row = best[2]
    name = str(row.get("repo_name") or "")
    return {
        "name": name,
        "full": name if "/" in name else f"library/{name}",
        "url": HUB_PAGE.format(name=name) if "/" in name else f"https://hub.docker.com/_/{name}",
        "official": bool(row.get("is_official")),
        "pulls": int(row.get("pull_count") or 0),
    }


def _words(text: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", text.lower()) if w]


def _prefixes(bounds: list[str]) -> list[str]:
    """Docker Hub tag filters narrow enough to reach the versions the ranges name.

    The filter is a substring match and answers newest first, so "2." on
    Jenkins returns four hundred recent tags and never reaches 2.441. The
    version's own leading part ("8.5." for 8.5.4, "2.44" for 2.441) does.
    """
    found: list[str] = []
    for bound in bounds:
        for value in re.findall(r"\d+(?:\.\d+)+", bound):
            parts = value.split(".")
            prefix = f"{parts[0]}.{parts[1]}." if len(parts) > 2 else f"{parts[0]}.{parts[1][:-1]}"
            if prefix not in found:
                found.append(prefix)
    return found[:6] or [""]


class VendorLookup:
    """Per-product answers, kept in the CVE database for a fortnight."""

    def __init__(
        self,
        db: cvedb.CveDb,
        *,
        get: Callable[[str], bytes] | None = None,
        ask: Callable[[str, str], str] | None = None,
        size: Callable[[str], int | None] | None = None,
    ) -> None:
        self.db = db
        self._get = get or _get
        self._size = size or vendor_downloads.size_of
        self._ask = ask
        self._lock = threading.Lock()
        self._asking: set[str] = set()

    # -- the answer for one CVE -----------------------------------------------------

    def for_cve(
        self, detail: dict[str, Any], *, exploits: list[dict[str, Any]], ask_ai: bool = True
    ) -> dict[str, Any]:
        what = subject(detail)
        refs = references(detail)
        vulhub = next((e for e in exploits if e.get("source") == "vulhub"), None)
        if what is None:
            return {"product": None, "references": refs, "vulhub": _vulhub(vulhub)}
        known = self.product(what["vendor"], what["product"], what["bounds"])
        vulnerable, fixed = pair(known.get("tags") or [], what["bounds"])
        answer = {
            "vendor": what["vendor"],
            "product": what["product"],
            "bounds": what["bounds"][:6],
            "references": refs,
            "vulhub": _vulhub(vulhub),
            "image": known.get("image"),
            "vulnerable": vulnerable,
            "fixed": fixed,
            "ai": known.get("ai"),
            "ai_state": known.get("ai_state") or "",
            "checked": known.get("fetched") or "",
            "downloads": None,
        }
        if not (answer["image"] and vulnerable):
            answer["downloads"] = self.downloads(what, detail, known)
        if ask_ai and self._wants_ai(answer, detail, known):
            answer["ai_state"] = self._ask_later(what, detail, refs)
        return answer

    def _wants_ai(
        self, answer: dict[str, Any], detail: dict[str, Any], known: dict[str, Any]
    ) -> bool:
        if answer["image"] or answer["vulhub"] or known.get("ai") or known.get("ai_state"):
            return False
        if (answer.get("downloads") or {}).get("vulnerable"):
            return False
        return str(detail.get("severity") or "").lower() in AI_SEVERITIES

    # -- per product ----------------------------------------------------------------

    def product(self, vendor: str, product: str, bounds: list[str]) -> dict[str, Any]:
        held = self.db.product_info(vendor, product)
        if held and not _stale(held.get("fetched")):
            return held
        if not feeds.enabled():
            return held or {}
        found: dict[str, Any] = {
            "ai": (held or {}).get("ai"),
            "ai_state": (held or {}).get("ai_state", ""),
        }
        try:
            found["image"] = self._image(vendor, product)
            found["tags"] = self._tags(found["image"]["full"], bounds) if found["image"] else []
        except (OSError, ValueError) as exc:
            logger.info("Docker Hub unavailable for %s/%s: %s", vendor, product, exc)
            return held or {"image": None, "tags": [], "fetched": ""}
        found["fetched"] = datetime.now(UTC).isoformat(timespec="seconds")
        self.db.store_product_info(vendor, product, found)
        return found

    def _image(self, vendor: str, product: str) -> dict[str, Any] | None:
        queries = [" ".join(_words(product))]
        if len(_words(product)) > 1:
            queries.append(_words(product)[0])
        for query in queries:
            data = json.loads(self._get(HUB_SEARCH.format(query=urllib.parse.quote(query))))
            image = pick_image(list(data.get("results") or []), vendor, product)
            if image:
                return image
        return None

    def _tags(self, full: str, bounds: list[str]) -> list[str]:
        tags: list[str] = []
        for prefix in _prefixes(bounds):
            url: str | None = HUB_TAGS.format(name=full, prefix=urllib.parse.quote(prefix))
            for _ in range(TAG_PAGES):
                if not url:
                    break
                data = json.loads(self._get(url))
                tags += [
                    str(r.get("name") or "")
                    for r in data.get("results") or []
                    if _PLAIN_VERSION.match(str(r.get("name") or ""))
                ]
                url = (
                    data.get("next")
                    if str(data.get("next") or "").startswith("https://hub.docker.com/")
                    else None
                )
        return sorted(set(tags), key=_key)[-MAX_TAGS:]

    # -- the vendor's own downloads -------------------------------------------------

    def downloads(
        self, what: dict[str, Any], detail: dict[str, Any], known: dict[str, Any]
    ) -> dict[str, Any] | None:
        """The vulnerable and the fixed version's archives, where the vendor keeps them."""
        source = vendor_downloads.source_for(
            what["vendor"], what["product"], detail, known.get("ai")
        )
        if source is None:
            return None
        bounds = list(what["bounds"])
        versions = self._versions(what, source, bounds)
        vulnerable, fixed = vendor_downloads.candidates(bounds)
        if versions:
            # The vendor's own list beats guessing: the newest version it
            # published inside the range, and the first one after it.
            picked, after = pair(versions, bounds)
            vulnerable = [picked] if picked else vulnerable
            fixed = [after] if after else []
        return {
            "source": source.name,
            "page": source.page,
            "notes": source.notes,
            "listed": len(versions),
            "vulnerable": self._first_there(source, vulnerable, detail),
            "fixed": self._first_there(source, fixed, detail),
        }

    def _versions(self, what: dict[str, Any], source: Source, bounds: list[str]) -> list[str]:
        key = f"dl-versions:{source.name}:{what['vendor']}/{what['product']}"
        held = _loads(self.db.marked(key))
        if (held and not _stale(held.get("at"))) or not feeds.enabled():
            return list((held or {}).get("versions") or [])
        versions: list[str] = []
        for url in vendor_downloads.listing_urls(source, bounds):
            try:
                versions += vendor_downloads.parse_versions(source, self._get(url))
            except (OSError, ValueError) as exc:
                logger.info("vendor downloads: cannot list %s: %s", url, exc)
        if versions or not held:
            ordered = sorted(set(versions), key=_key)
            stamp = datetime.now(UTC).isoformat(timespec="seconds")
            self.db.mark(key, json.dumps({"at": stamp, "versions": ordered}))
            return ordered
        return list(held.get("versions") or [])

    def _first_there(
        self, source: Source, versions: list[str], detail: dict[str, Any]
    ) -> dict[str, Any] | None:
        """The first of ``versions`` the vendor actually has an archive for."""
        for version in versions[: vendor_downloads.MAX_PROBES]:
            for template in source.templates:
                url = vendor_downloads.fill(template, version)
                # Every address, not just the one the pattern was made from.
                if not vendor_downloads.trusted(url, detail):
                    continue
                size = self._there(url)
                if size is not None:
                    return {"version": version, "url": url, "size": size}
        return None

    def _there(self, url: str) -> int | None:
        """Is the file there? Remembered: a published release does not move."""
        key = f"dl:{url}"
        held = self.db.marked(key)
        if held.isdigit():
            return int(held)
        # A version not out yet may be out tomorrow: a miss is asked again daily.
        if (held.startswith("missing:") and not _stale(held[8:], days=1)) or not feeds.enabled():
            return None
        size = self._size(url)
        stamp = datetime.now(UTC).isoformat(timespec="seconds")
        self.db.mark(key, str(size) if size is not None else f"missing:{stamp}")
        return size

    # -- the model, as a last resort ---------------------------------------------

    def _ask_later(
        self, what: dict[str, Any], detail: dict[str, Any], refs: list[dict[str, str]]
    ) -> str:
        key = f"{what['vendor']}/{what['product']}"
        with self._lock:
            if key in self._asking:
                return "working"
            today = datetime.now(UTC).date().isoformat()
            used = self.db.marked(f"vendor_ai:{today}")
            if int(used or 0) >= AI_PER_DAY:
                return f"skipped: {AI_PER_DAY} model lookups already today"
            self.db.mark(f"vendor_ai:{today}", str(int(used or 0) + 1))
            self._asking.add(key)
        threading.Thread(
            target=self._ask_now, args=(what, detail, refs, key), daemon=True,
            name=f"vendor-ai-{key}",
        ).start()  # fmt: skip
        return "working"

    def _ask_now(
        self, what: dict[str, Any], detail: dict[str, Any], refs: list[dict[str, str]], key: str
    ) -> None:
        state, answer = "done", None
        try:
            prompt = "\n".join(
                [
                    f"CVE: {detail.get('cve')}",
                    f"Vendor: {what['vendor']}",
                    f"Product: {what['product']}",
                    f"Affected versions: {'; '.join(what['bounds'][:6]) or 'unknown'}",
                    f"Description: {str(detail.get('description') or '')[:800]}",
                    "References: " + ", ".join(r["url"] for r in refs) if refs else "",
                ]
            )
            answer = self.checked(self.ask(SYSTEM, prompt), detail)
        except Exception as exc:  # noqa: BLE001 - no model, or a broken answer: say so
            logger.info("vendor lookup: the model could not help with %s: %s", key, exc)
            state = f"failed: {str(exc)[:160]}"
        finally:
            held = self.db.product_info(what["vendor"], what["product"]) or {}
            held.update(ai=answer, ai_state=state)
            self.db.store_product_info(what["vendor"], what["product"], held)
            with self._lock:
                self._asking.discard(key)

    def ask(self, system: str, prompt: str) -> dict[str, Any]:
        if self._ask is not None:
            reply = self._ask(system, prompt)
        else:
            from strix.interface.web import llm  # noqa: PLC0415 - heavy, only when used

            reply = llm.ask_sync(system, prompt, timeout=180, role="quick")
        from strix.interface.web.llm import json_object  # noqa: PLC0415

        return json_object(reply)

    def checked(
        self, answer: dict[str, Any], detail: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """The model's answer with every link and image it could not back up removed."""
        out: dict[str, Any] = {}
        for field in ("vendor_site", "download_page"):
            url = str(answer.get(field) or "").strip()
            if url.startswith("https://") and self._reachable(url):
                out[field] = url
        # A download link becomes a pattern for every version -- only when it
        # is on the vendor's own site, names an archive, and the file is there.
        link = str(answer.get("download_url") or "").strip()
        version = str(answer.get("download_version") or "").strip()
        template = vendor_downloads.template_from(link, version)
        if (
            template
            and vendor_downloads.allowed(link, detail or {})
            and vendor_downloads.is_archive(link)
            and self._size(link) is not None
        ):
            out["download_template"] = template
        image = str(answer.get("docker_image") or "").strip().lower()
        if re.fullmatch(r"[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)?", image):
            full = image if "/" in image else f"library/{image}"
            try:
                json.loads(self._get(HUB_REPO.format(name=full)))
                out["docker_image"] = image
            except (OSError, ValueError):
                pass
        for field in ("install", "licence", "notes"):
            text = " ".join(str(answer.get(field) or "").split())[:800]
            if text:
                out[field] = text
        return out

    def _reachable(self, url: str) -> bool:
        try:
            self._get(url)
        except (OSError, ValueError):
            return False
        return True


def _vulhub(entry: dict[str, Any] | None) -> dict[str, str] | None:
    if not entry:
        return None
    return {"url": str(entry.get("url") or ""), "ref": str(entry.get("ref") or "")}


def _loads(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text) if text else None
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _stale(stamp: Any, days: int = KEEP_DAYS) -> bool:
    try:
        when = datetime.fromisoformat(str(stamp))
    except ValueError:
        return True
    return datetime.now(UTC) - when > timedelta(days=days)


def _get(url: str) -> bytes:
    request = urllib.request.Request(  # noqa: S310 - https only, checked by callers
        url, headers={"User-Agent": feeds.USER_AGENT, "Accept": "application/json, */*"}
    )
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        body: bytes = response.read(4 * 1024 * 1024)
    return body


__all__ = ["VendorLookup", "pair", "pick_image", "references", "subject"]
