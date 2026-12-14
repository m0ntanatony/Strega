"""The CVE tracker: look one up, and turn it into a 1-day in the lab.

Four public sources, none of which needs a key:

- **NVD** -- the record itself: description, CVSS, affected software, weaknesses.
- **EPSS** (FIRST) -- the probability it gets exploited in the next 30 days.
- **OSV** -- for open source, the repository and the **commit that fixed it**.
- the exploit feed's own cached indexes -- CISA KEV status and whether
  projectdiscovery ships a nuclei template.

The OSV part is what makes this more than a reader. A CVE with a fixing commit
is a 1-day waiting to happen: the lab already knows how to clone a repository,
check out the commit and its parent, and hunt the diff. So the tracker's job is
to hand the lab a repository and a SHA, and get out of the way.

As with the feed, none of these services is told anything about the operator.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
import urllib.error
from collections import deque
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from strix.interface.web import cvedb, vendors
from strix.interface.web.feeds import _get_json


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_URL = "https://api.osv.dev/v1/vulns"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_GITHUBISH = re.compile(r"^https?://(github\.com|gitlab\.com|bitbucket\.org)/[^/]+/[^/]+/?$")

PAGE_SIZE = 40
# NVD's maximum page size: the whole KEV catalogue fits in one request.
_BULK_PAGE = 2000
# EPSS takes a hundred ids per request.
_EPSS_BATCH = 100
MAX_PAGE_SIZE = 100
SEVERITIES = ("critical", "high", "medium", "low")
CACHE_SECONDS = 24 * 60 * 60

# NVD rejects a keyword search shorter than this as too broad to be useful.
MIN_QUERY = 3

# NVD answers a publication window wider than this with a bare 404.
MAX_WINDOW_DAYS = 120

_NVD_ATTEMPTS = 3
_RETRY_CODES = {403, 429, 503}


class NotFoundError(LookupError):
    """Nothing is published about this CVE, or nothing of the kind asked for.

    Narrower than ``LookupError`` on purpose: a stray ``KeyError`` is also a
    ``LookupError``, and a route that caught the broad class would answer 404
    to what is really a bug here.
    """


def clean_cve(raw: Any) -> str:
    text = str(raw or "").strip().upper()
    if not CVE_RE.match(text):
        msg = "That is not a CVE id."
        raise ValueError(msg)
    return text


def _severity_of(metrics: dict[str, Any]) -> tuple[float | None, str, str]:
    """Best available CVSS: v4 if the record has it, then v3.1, v3.0, v2."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            severity = str(
                data.get("baseSeverity") or entry.get("baseSeverity") or ""
            ).lower()
            if not severity:
                severity = _band(float(score))
            return float(score), severity, str(data.get("vectorString") or "")
    return None, "unknown", ""


def _band(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _english(descriptions: list[dict[str, Any]]) -> str:
    for item in descriptions or []:
        if str(item.get("lang") or "").lower().startswith("en"):
            return str(item.get("value") or "")
    return str((descriptions or [{}])[0].get("value") or "")


def _affected(cve: dict[str, Any]) -> list[dict[str, str]]:
    """Affected software, read out of the CPE match rules NVD publishes."""
    rows: list[dict[str, str]] = []
    seen = set()
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                parts = str(match.get("criteria") or "").split(":")
                if len(parts) < 6:
                    continue
                vendor, product, version = parts[3], parts[4], parts[5]
                bounds = _bounds(match, version)
                key = (vendor, product, bounds)
                if key in seen:
                    continue
                seen.add(key)
                rows.append(
                    {
                        "vendor": vendor.replace("_", " "),
                        "product": product.replace("_", " "),
                        "versions": bounds,
                    }
                )
    return rows[:60]


def _bounds(match: dict[str, Any], version: str) -> str:
    start_in = match.get("versionStartIncluding")
    start_ex = match.get("versionStartExcluding")
    end_in = match.get("versionEndIncluding")
    end_ex = match.get("versionEndExcluding")
    left = f">= {start_in}" if start_in else (f"> {start_ex}" if start_ex else "")
    right = f"<= {end_in}" if end_in else (f"< {end_ex}" if end_ex else "")
    if left or right:
        return " ".join(part for part in (left, right) if part)
    return "all versions" if version == "*" else version


def _row(cve: dict[str, Any]) -> dict[str, Any]:
    """One CVE, flattened to what both the list and the detail page need."""
    score, severity, vector = _severity_of(cve.get("metrics") or {})
    affected = _affected(cve)
    vendor = affected[0]["vendor"] if affected else ""
    return {
        "cve": str(cve.get("id") or ""),
        "published": str(cve.get("published") or "")[:10],
        "modified": str(cve.get("lastModified") or "")[:10],
        "status": str(cve.get("vulnStatus") or ""),
        "description": _english(cve.get("descriptions") or []),
        "score": score,
        "severity": severity,
        "vector": vector,
        "weaknesses": sorted(
            {
                str(d.get("value"))
                for w in cve.get("weaknesses") or []
                for d in w.get("description") or []
                if str(d.get("value", "")).startswith("CWE-")
            }
        )[:6],
        "affected": affected,
        "vendor": vendor,
        "references": [
            {"url": str(r.get("url") or ""), "tags": [str(t) for t in r.get("tags") or []]}
            for r in (cve.get("references") or [])[:40]
        ],
    }


# -- fetching ------------------------------------------------------------------------


def fetch_nvd(cve: str) -> dict[str, Any] | None:
    data = _get_json(f"{NVD_URL}?cveId={cve}")
    items = data.get("vulnerabilities") or []
    return _row(items[0]["cve"]) if items else None


def fetch_epss_many(cves: list[str]) -> dict[str, dict[str, float]]:
    """EPSS for any number of CVEs, a hundred at a time."""
    out: dict[str, dict[str, float]] = {}
    for i in range(0, len(cves), _EPSS_BATCH):
        try:
            out.update(fetch_epss(cves[i : i + _EPSS_BATCH]))
        except (OSError, ValueError) as exc:
            logger.debug("EPSS batch failed: %s", exc)
    return out


def fetch_epss(cves: list[str]) -> dict[str, dict[str, float]]:
    """Exploit Prediction Scoring System: chance of exploitation in 30 days."""
    if not cves:
        return {}
    data = _get_json(f"{EPSS_URL}?cve={','.join(cves[:_EPSS_BATCH])}")
    out = {}
    for row in data.get("data") or []:
        try:
            out[str(row["cve"]).upper()] = {
                "score": float(row["epss"]),
                "percentile": float(row["percentile"]),
            }
        except (KeyError, TypeError, ValueError):
            continue
    return out


def fetch_osv(cve: str) -> dict[str, Any] | None:
    """OSV's view: packages, and for git ranges the commit that fixed it."""
    try:
        data = _get_json(f"{OSV_URL}/{cve}")
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("id"):
        return None

    packages, fixes = [], []
    for affected in data.get("affected") or []:
        package = affected.get("package") or {}
        if package.get("name"):
            packages.append(
                {"ecosystem": str(package.get("ecosystem") or ""), "name": str(package["name"])}
            )
        for rng in affected.get("ranges") or []:
            repo = str(rng.get("repo") or "")
            if str(rng.get("type") or "") != "GIT" or not _GITHUBISH.match(repo.rstrip("/")):
                continue
            for event in rng.get("events") or []:
                sha = str(event.get("fixed") or "")
                if _SHA.match(sha):
                    fixes.append({"repo": repo.rstrip("/"), "fix": sha})
    return {
        "id": str(data["id"]),
        "aliases": [str(a) for a in data.get("aliases") or []][:6],
        "summary": str(data.get("summary") or ""),
        "packages": packages[:10],
        "fixes": _dedupe_fixes(fixes),
    }


def _dedupe_fixes(fixes: list[dict[str, str]]) -> list[dict[str, str]]:
    seen, out = set(), []
    for fix in fixes:
        key = (fix["repo"], fix["fix"])
        if key not in seen:
            seen.add(key)
            out.append(fix)
    return out[:8]


class Query:
    """What to look for. Every field maps to something NVD filters on itself.

    Keeping this a value rather than a pile of keyword arguments is what lets
    the same search serve the tracker page, the HTTP route and the agents'
    ``cve_search`` tool without any of them re-deriving the rules.
    """

    def __init__(
        self,
        text: str = "",
        *,
        vendor: str = "",
        product: str = "",
        version: str = "",
        severity: str = "",
        cwe: str = "",
        days: int = 0,
        kev: bool = False,
        ransomware: bool = False,
        nuclei: bool = False,
        since: str = "",
        min_score: float = 0.0,
        min_epss: float = 0.0,
        exact: bool = False,
    ) -> None:
        self.text = " ".join(str(text or "").split())
        self.vendor = _cpe_part(vendor)
        self.product = _cpe_part(product)
        self.version = _cpe_part(version)
        self.severity = str(severity or "").lower()
        self.cwe = str(cwe or "").upper().strip()
        self.days = max(int(days or 0), 0)
        self.kev = bool(kev)
        self.ransomware = bool(ransomware)
        self.nuclei = bool(nuclei)
        self.since = str(since or "").strip()[:10]
        self.min_score = float(min_score or 0.0)
        self.min_epss = float(min_epss or 0.0)
        self.exact = bool(exact)

    @property
    def local(self) -> bool:
        """Whether the local corpus can answer this on its own.

        Only KEV-confined searches can: that is the one set the database holds
        completely. Anything else might be missing rows, and quietly serving a
        partial answer would be worse than being slow.
        """
        return (self.kev or self.ransomware) and not self.cve_id

    def where(self) -> cvedb.Where:
        return cvedb.Where(
            self.text,
            vendor=self.vendor,
            product=self.product,
            severity=self.severity,
            cwe=self.cwe,
            kev=self.kev,
            ransomware=self.ransomware,
            nuclei=self.nuclei,
            since=self.since,
            min_score=self.min_score,
            min_epss=self.min_epss,
        )

    @property
    def cve_id(self) -> str:
        """Set when the text is itself a CVE id: one record, no filtering."""
        return self.text.upper() if CVE_RE.match(self.text.upper()) else ""

    def params(self) -> list[str]:
        params: list[str] = ["noRejected"]
        if len(self.text) >= MIN_QUERY:
            params.append(f"keywordSearch={_quote(self.text)}")
            if self.exact:
                params.append("keywordExactMatch")
        # The product filter: CPE is how NVD actually knows what software a
        # vulnerability is in, so "CVEs in log4j" is a CPE match, not a
        # keyword guess that also catches everything mentioning log4j.
        if self.product:
            match = f"cpe:2.3:*:{self.vendor or '*'}:{self.product}"
            params.append(f"virtualMatchString={_quote(match)}")
            if self.version:
                params.append(f"versionStart={_quote(self.version)}")
                params.append("versionStartType=including")
                params.append(f"versionEnd={_quote(self.version)}")
                params.append("versionEndType=including")
        if self.severity in SEVERITIES:
            # NVD filters severity per CVSS version; v3 covers almost
            # everything published since 2015.
            params.append(f"cvssV3Severity={self.severity.upper()}")
        if re.fullmatch(r"CWE-\d{1,4}", self.cwe):
            params.append(f"cweId={self.cwe}")
        if self.kev:
            # Server-side, so "known exploited" is the whole catalogue rather
            # than whichever of them happen to land on the page being shown.
            params.append("hasKev")
        if self.days:
            # NVD refuses a window wider than 120 days with a bare 404.
            days = min(self.days, MAX_WINDOW_DAYS)
            now = datetime.now(UTC)
            params.append(f"pubStartDate={_stamp(now - timedelta(days=days))}")
            params.append(f"pubEndDate={_stamp(now)}")
        return params


def _cpe_part(raw: Any) -> str:
    """A CPE field: letters, digits and the few separators CPE names use."""
    return re.sub(r"[^A-Za-z0-9._\-+]", "", str(raw or "")).lower()[:64]


def _stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%S.000")


def search_nvd(query: Query | str = "", *, start: int = 0, size: int = PAGE_SIZE) -> dict[str, Any]:
    """NVD's own search, newest first.

    NVD indexes oldest-first and has no sort parameter, so an unmodified
    search opens on 1988. Nobody tracking vulnerabilities wants that: read the
    total, then page in from the far end and reverse.
    """
    wanted = query if isinstance(query, Query) else Query(query)
    if wanted.cve_id:  # one record; nothing to order or count.
        return _page([f"cveId={wanted.cve_id}"])

    want = min(max(size, 1), MAX_PAGE_SIZE)
    filters = wanted.params()
    total = _total(filters)
    if total == 0:
        return {"total": 0, "rows": []}
    # `start` counts back from the newest, so page 2 is the 40 before page 1.
    end = max(total - max(start, 0), 0)
    index = max(end - want, 0)
    page_size = min(want, end - index) or 1
    found = _page([*filters, f"resultsPerPage={page_size}", f"startIndex={index}"])
    found["rows"].reverse()
    found["total"] = total
    return found


def _total(filters: list[str]) -> int:
    """How many match, asking for as little of them as NVD allows."""
    data = nvd(f"{NVD_URL}?{'&'.join([*filters, 'resultsPerPage=1'])}")
    return int(data.get("totalResults") or 0)


def _page(params: list[str]) -> dict[str, Any]:
    data = nvd(f"{NVD_URL}?{'&'.join(params)}")
    rows = [_row(item["cve"]) for item in data.get("vulnerabilities") or [] if item.get("cve")]
    return {"total": int(data.get("totalResults") or 0), "rows": rows}


# NVD allows 5 requests per rolling 30 seconds without a key, and 50 with one.
# A person clicking around never gets near that; an agent in a loop does, and
# the punishment is a 403 for everyone sharing the instance. So every call goes
# through one limiter, process-wide.
#
# It is a window, not a fixed gap: spacing calls evenly would make the first
# search of the day wait six seconds between its two requests for no reason.
# Letting a burst through and only slowing down once the window is full stays
# inside the same limit and feels immediate.
_WINDOW = 30.0
_NO_KEY_BUDGET = 5
_KEYED_BUDGET = 50
_throttle = threading.Lock()
_recent: deque[float] = deque()


def api_key() -> str:
    """An optional NVD key, which raises the rate limit tenfold."""
    return os.environ.get("NVD_API_KEY", "").strip()


def _take_a_slot(budget: int) -> None:
    """Block until this call fits inside the rolling window."""
    while True:
        with _throttle:
            now = time.monotonic()
            while _recent and now - _recent[0] >= _WINDOW:
                _recent.popleft()
            if len(_recent) < budget:
                _recent.append(now)
                return
            wait = _WINDOW - (now - _recent[0])
        time.sleep(max(wait, 0.01))


def nvd(url: str, *, timeout: float = 60.0) -> Any:
    """One NVD request, rate-limited and retried through a refusal."""
    key = api_key()
    budget = _KEYED_BUDGET if key else _NO_KEY_BUDGET
    headers = {"apiKey": key} if key else None
    for attempt in range(_NVD_ATTEMPTS):
        _take_a_slot(budget)
        try:
            return _get_json(url, timeout=timeout, headers=headers)
        except urllib.error.HTTPError as exc:
            if exc.code not in _RETRY_CODES or attempt == _NVD_ATTEMPTS - 1:
                raise
            # Refused anyway (another process, or a burst): back off and wait
            # out the window rather than hammering.
            time.sleep(_WINDOW / budget * (attempt + 2))
    raise AssertionError  # unreachable: the loop returns or raises


def _quote(text: str) -> str:
    from urllib.parse import quote  # noqa: PLC0415 - only needed here

    return quote(text)


# -- the tracker ---------------------------------------------------------------------


class CveTracker:
    """Lookups and searches, served from the local database wherever it can be.

    The database holds the whole KEV catalogue plus every CVE anyone has
    looked up. A search that stays inside that corpus is answered by SQL --
    instantly, offline, and with filters NVD's REST API cannot express.
    Anything wider goes to NVD live, and whatever comes back is written down
    on the way through, so the corpus grows as the instance is used.
    """

    def __init__(self, data_dir: Path) -> None:
        self.db = cvedb.CveDb(data_dir)

    # -- one CVE ---------------------------------------------------------------

    def detail(self, raw: Any, *, refresh: bool = False) -> dict[str, Any]:
        """Everything known about one CVE, from every source, merged."""
        cve = clean_cve(raw)
        if not refresh and (stored := self.db.get(cve)) and stored.get("osv") is not None:
            return self._enrich(stored)

        record = fetch_nvd(cve)
        if record is None:
            # It may still be one we hold from an earlier, working fetch.
            if not refresh and (stored := self.db.get(cve)):
                return self._enrich(stored)
            msg = f"{cve} is not in the National Vulnerability Database."
            raise NotFoundError(msg)
        record["osv"] = fetch_osv(cve)
        self.db.store([record])
        try:
            self.db.store_epss(fetch_epss([cve]))
        except (OSError, ValueError):
            logger.debug("EPSS unavailable for %s", cve)
        return self._enrich(record)

    def _enrich(self, record: dict[str, Any]) -> dict[str, Any]:
        """KEV, nuclei, EPSS and the 1-day pair, all from the local store."""
        cve = str(record.get("cve") or "")
        kev = self.db.kev_entry(cve)
        enriched = dict(record)
        enriched["kev"] = kev
        enriched["nuclei"] = self.db.has_nuclei(cve)
        enriched["epss"] = self.db.epss_for([cve]).get(cve)
        enriched["one_day"] = self.one_day_plan(record)
        vendor = str(kev.get("vendor") if kev else record.get("vendor") or "")
        enriched["where"] = vendors.locate(vendor)
        enriched["affected"] = _subject_first(record.get("affected") or [], vendor)
        return enriched

    def enrich_rows(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The list view: KEV, nuclei and EPSS for a page of results at once."""
        ids = [str(r.get("cve") or "") for r in rows]
        epss = self.db.epss_for(ids)
        missing = [cve for cve in ids if cve not in epss]
        if missing:
            # Only CVEs we have never scored: the local copy covers the rest.
            try:
                fetched = fetch_epss(missing)
            except (OSError, ValueError):
                fetched = {}
            self.db.store_epss(fetched)
            epss.update(fetched)
        out = []
        for row in rows:
            cve = str(row.get("cve") or "")
            item = dict(row)
            item["kev"] = self.db.kev_entry(cve) is not None
            item["nuclei"] = self.db.has_nuclei(cve)
            item["epss"] = epss.get(cve)
            out.append(item)
        return out

    # -- searching -------------------------------------------------------------

    def search(self, wanted: Query, *, start: int = 0, size: int = PAGE_SIZE) -> dict[str, Any]:
        """Answer locally when the local corpus can answer; otherwise ask NVD."""
        if wanted.local:
            found = self.db.search(wanted.where(), start=start, size=size)
            return {
                "total": found["total"],
                "rows": self.enrich_rows(found["rows"]),
                "source": "local",
            }
        found = search_nvd(wanted, start=start, size=size)
        # Everything NVD hands back is worth keeping.
        self.db.store(found["rows"])
        return {
            "total": found["total"],
            "rows": self.enrich_rows(found["rows"]),
            "source": "nvd",
        }

    # -- keeping the local copy current ----------------------------------------

    def sync(self, *, kev: dict[str, Any], nuclei: set[str], force: bool = False) -> dict[str, Any]:
        """Refresh the local corpus from the feed's fetch, plus NVD for KEV.

        Called from the exploit feed's background cycle, which has already
        fetched the KEV catalogue and the nuclei list. The only extra work is
        pulling the KEV CVEs' NVD records -- one request for all of them --
        and that only when the catalogue has actually changed.
        """
        done: dict[str, Any] = {"kev": self.db.store_kev(kev.get("entries") or [])}
        done["nuclei"] = self.db.store_nuclei(nuclei)

        version = str(kev.get("version") or "")
        if not force and version and version == self.db.marked("kev_version"):
            done["cves"] = 0
            return done

        try:
            # `hasKev` with NVD's maximum page size: the whole catalogue in one.
            page = _page(["hasKev", "noRejected", f"resultsPerPage={_BULK_PAGE}"])
            done["cves"] = self.db.store(page["rows"])
            self.db.store_epss(fetch_epss_many([row["cve"] for row in page["rows"]]))
            if version:
                self.db.mark("kev_version", version)
        except (OSError, ValueError) as exc:
            logger.warning("Could not refresh the local CVE corpus: %s", exc)
            done["cves"] = 0
        return done

    # -- turning a CVE into a 1-day --------------------------------------------

    @staticmethod
    def one_day_plan(record: dict[str, Any]) -> dict[str, Any] | None:
        """The repository and commit a 1-day hunt would start from, if known.

        OSV is the only source here that gives a *fixing commit*; without one
        there is nothing for the lab to diff, and the UI says so rather than
        offering a button that cannot work.
        """
        osv = record.get("osv") or {}
        fixes = osv.get("fixes") or []
        if not fixes:
            return None
        best = fixes[0]
        return {
            "repo": best["repo"],
            "fix": best["fix"],
            "advisory": str(osv.get("id") or record.get("cve") or ""),
            "alternatives": fixes[1:],
        }


def _subject_first(affected: list[dict[str, str]], vendor: str) -> list[dict[str, str]]:
    """Put the vulnerability's own vendor at the top of the affected list.

    NVD's CPE rules are in no useful order: Log4Shell's list opens with twenty
    Siemens appliances that bundle log4j, and Apache's own entry is buried.
    Whoever the advisory is about should be read first.
    """
    name = vendors.normalise(vendor)
    if not name:
        return affected
    mine = [row for row in affected if vendors.normalise(row.get("vendor", "")) == name]
    return mine + [row for row in affected if row not in mine] if mine else affected


def build_index(kev: dict[str, Any], nuclei: set[str]) -> dict[str, Any]:
    """The lookup side of the feed: KEV keyed by CVE, plus the nuclei set."""
    return {
        "kev": {
            entry["cve"]: {
                "added": entry.get("added"),
                "due": entry.get("due"),
                "vendor": entry.get("vendor"),
                "product": entry.get("product"),
                "title": entry.get("title"),
                "ransomware": entry.get("ransomware"),
            }
            for entry in kev.get("entries") or []
            if entry.get("cve")
        },
        "nuclei": sorted(nuclei),
        "built_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }


__all__ = [
    "CveTracker",
    "NotFoundError",
    "Query",
    "build_index",
    "clean_cve",
    "fetch_epss",
    "fetch_epss_many",
    "fetch_nvd",
    "fetch_osv",
    "search_nvd",
]
