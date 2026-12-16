"""The CVE tracker: every published CVE, searched locally, and turned into 1-days.

Every search and every filter is answered from the local database
(``cvedb``), which ``nvdfeeds`` keeps as a full copy of NVD. Nothing a user
does on the page waits on the network. The sources, none of which needs a key:

- **NVD's bulk feeds** -- every CVE record: description, CVSS, affected
  software, weaknesses. Static files, not the rate-limited API.
- **EPSS** (FIRST) -- the probability of exploitation in the next 30 days,
  for every scored CVE, from one daily file.
- **CISA KEV** and **nuclei-templates** -- from the exploit feed's own cycle.
- **OSV** -- for open source, the repository and the commit that fixed it.
  Asked per CVE, the first time someone opens it, and remembered.

The OSV part is what makes this more than a reader: a CVE with a fixing commit
is a 1-day waiting to happen, and ``cve_lab`` hands it to the research lab.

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

from strix.interface.web import cvedb, exploit_index, nvdfeeds, vendor_lookup, vendors
from strix.interface.web.feeds import _get_json, enabled


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

#: Where a nuclei template is read on the web.
NUCLEI_TREE = "https://github.com/projectdiscovery/nuclei-templates/blob/main"
#: How long a proof-of-concept search is trusted. New exploits for an old CVE
#: appear in weeks, not hours, and the lookup is a request to somebody else's
#: free service.
POC_DAYS = 7.0

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_URL = "https://api.osv.dev/v1/vulns"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_GITHUBISH = re.compile(r"^https?://(github\.com|gitlab\.com|bitbucket\.org)/[^/]+/[^/]+/?$")

PAGE_SIZE = 40
MAX_PAGE_SIZE = 100
SEVERITIES = ("critical", "high", "medium", "low")

# How often the local copy is brought up to date from NVD's rolling feeds.
SYNC_SECONDS = 2 * 60 * 60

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


# -- reading an NVD record -----------------------------------------------------------


def _severity_of(metrics: dict[str, Any]) -> tuple[float | None, str, str]:
    """Best available CVSS: v4 if the record has it, then v3.1, v3.0, v2."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            severity = str(data.get("baseSeverity") or entry.get("baseSeverity") or "").lower()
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


def _matches(cve: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        match
        for config in cve.get("configurations") or []
        for node in config.get("nodes") or []
        for match in node.get("cpeMatch") or []
    ]


def _affected(matches: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Affected software, read out of the CPE match rules NVD publishes."""
    rows: list[dict[str, str]] = []
    seen = set()
    for match in matches:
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
        if len(rows) >= cvedb.MAX_AFFECTED:
            break
    return rows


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
    matches = _matches(cve)
    affected = _affected(matches)
    products = []
    for match in matches:
        parts = str(match.get("criteria") or "").split(":")
        if len(parts) >= 6:
            products.append((parts[3], parts[4]))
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
        # Every product, uncapped by version ranges, so a CVE that lists one
        # product a hundred times still lists its other products for search.
        "products": products,
        "vendor": affected[0]["vendor"] if affected else "",
        "references": [
            {"url": str(r.get("url") or ""), "tags": [str(t) for t in r.get("tags") or []]}
            for r in (cve.get("references") or [])[:40]
        ],
    }


# -- the few live requests that remain -----------------------------------------------


def fetch_nvd(cve: str) -> dict[str, Any] | None:
    """One record from NVD's API: only for a CVE newer than the last sync."""
    data = nvd(f"{NVD_URL}?cveId={cve}")
    items = data.get("vulnerabilities") or []
    return _row(items[0]["cve"]) if items else None


def fetch_epss(cves: list[str]) -> dict[str, dict[str, float]]:
    """EPSS for a few CVEs; the daily bulk file covers the rest."""
    if not cves:
        return {}
    data = _get_json(f"{EPSS_URL}?cve={','.join(cves[:100])}")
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


def fetch_osv(cve: str) -> dict[str, Any]:
    """OSV's view: packages, and for git ranges the commit that fixed it.

    Returns a record with ``missing`` set when OSV has nothing on this CVE --
    a real answer worth remembering. Raises when OSV could not be asked, which
    is not.
    """
    try:
        data = _get_json(f"{OSV_URL}/{cve}")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"id": cve, "aliases": [], "summary": "", "packages": [], "fixes": [],
                    "missing": True}  # fmt: skip
        raise
    if not isinstance(data, dict) or not data.get("id"):
        return {"id": cve, "aliases": [], "summary": "", "packages": [], "fixes": [],
                "missing": True}  # fmt: skip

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
        "details": str(data.get("details") or "")[:4000],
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


# NVD allows 5 requests per rolling 30 seconds without a key, and 50 with one.
# Only single-record fallbacks use the API now, but an agent looking up CVEs in
# a loop could still trip it, so every call goes through one limiter.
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
    """One NVD API request, rate-limited and retried through a refusal."""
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
            time.sleep(_WINDOW / budget * (attempt + 2))
    raise AssertionError  # unreachable: the loop returns or raises


# -- what to look for ----------------------------------------------------------------


class Query:
    """A search, as the page, the HTTP route and the agents' tool all express it."""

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
        exploit: bool = False,
        since: str = "",
        min_score: float = 0.0,
        min_epss: float = 0.0,
    ) -> None:
        self.exploit = bool(exploit)
        self.text = " ".join(str(text or "").split())[:200]
        self.vendor = str(vendor or "")
        self.product = str(product or "")
        self.version = str(version or "")
        self.severity = str(severity or "").lower()
        if self.severity not in SEVERITIES:
            self.severity = ""
        self.cwe = str(cwe or "").upper().strip()
        if self.cwe and not re.fullmatch(r"CWE-\d{1,5}", self.cwe):
            self.cwe = ""
        self.days = max(int(days or 0), 0)
        self.kev = bool(kev)
        self.ransomware = bool(ransomware)
        self.nuclei = bool(nuclei)
        self.since = str(since or "").strip()[:10]
        self.min_score = max(float(min_score or 0.0), 0.0)
        self.min_epss = max(float(min_epss or 0.0), 0.0)

    @property
    def filtered(self) -> bool:
        """Whether anything at all narrows the search."""
        return bool(
            self.text or self.vendor or self.product or self.severity or self.cwe or self.days
            or self.kev or self.ransomware or self.nuclei or self.since or self.min_score
            or self.min_epss or self.exploit
        )  # fmt: skip

    def where(self) -> cvedb.Where:
        since = self.since
        if self.days:
            window = (datetime.now(UTC) - timedelta(days=self.days)).date().isoformat()
            since = max(since, window) if since else window
        return cvedb.Where(
            self.text,
            vendor=self.vendor,
            product=self.product,
            version=self.version,
            severity=self.severity,
            cwe=self.cwe,
            kev=self.kev,
            ransomware=self.ransomware,
            nuclei=self.nuclei,
            exploit=self.exploit,
            since=since,
            min_score=self.min_score,
            min_epss=self.min_epss,
        )


# -- keeping the local copy current --------------------------------------------------


class CveSync:
    """Builds the local copy from NVD's yearly files once, then keeps it current.

    The first run loads every year, newest first, so this year's CVEs are
    searchable within a minute and the rest fill in behind them. A run that is
    interrupted resumes: a year whose file has not changed is skipped. After
    that, the two rolling files (the last eight days of new and changed CVEs)
    are enough, every couple of hours.
    """

    def __init__(self, db: cvedb.CveDb, *, interval: float = SYNC_SECONDS) -> None:
        self.db = db
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._state: dict[str, Any] = {"state": "idle"}

    def status(self) -> dict[str, Any]:
        with self._lock:
            state = dict(self._state)
        state["built"] = bool(self.db.marked("built_at"))
        state["synced_at"] = self.db.marked("synced_at") or None
        # When NVD's feeds stall, the gap comes from its API; say so.
        state["api_caught_up"] = self.db.marked("api_caught_up") or None
        state["feeds_stale_since"] = self.db.marked("feeds_stale_since") or None
        if not enabled():
            state["state"] = "off"
        return state

    def _set(self, **changes: Any) -> None:
        with self._lock:
            self._state.update(changes)

    def start(self) -> None:
        if self._thread is not None or not enabled():
            return
        self._thread = threading.Thread(target=self._loop, name="cve-sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        if self._stop.wait(3.0):
            return
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception as exc:
                logger.exception("CVE sync failed")
                self._set(state="failed", error=str(exc)[:300])
            self._stop.wait(self.interval)

    def _needs_rebuild(self) -> bool:
        if not self.db.marked("built_at"):
            return True
        last = self.db.marked("synced_at")
        try:
            age = datetime.now(UTC) - datetime.fromisoformat(last)
        except ValueError:
            return True
        # The rolling files only reach back eight days.
        return age > timedelta(days=nvdfeeds.ROLLING_DAYS)

    def run_once(self) -> dict[str, Any]:
        rebuild = self._needs_rebuild()
        names = nvdfeeds.years() if rebuild else ["modified", "recent"]
        self._set(
            state="building" if rebuild else "updating",
            feeds_total=len(names), feeds_done=0, current=None, written=0, error=None,
        )  # fmt: skip
        written, failures = 0, []

        def progress(name: str, count: int) -> None:
            self._set(current=name, written=written + count)

        for done, name in enumerate(names):
            if self._stop.is_set():
                return self.status()
            self._set(current=name, feeds_done=done)
            try:
                written += nvdfeeds.load_feed(self.db, name, to_row=_row, progress=progress)
            except (OSError, ValueError) as exc:
                logger.warning("Could not load NVD feed %s: %s", name, exc)
                failures.append(f"{name}: {exc}")
        if not self._stop.is_set():
            self._set(current="NVD API (the feeds are behind)")
            try:
                written += nvdfeeds.catch_up(self.db, to_row=_row)
            except (OSError, ValueError) as exc:
                logger.warning("Could not catch up from the NVD API: %s", exc)
                failures.append(f"NVD API: {exc}")
        try:
            nvdfeeds.load_epss(self.db)
        except (OSError, ValueError) as exc:
            logger.warning("Could not load EPSS: %s", exc)
            failures.append(f"epss: {exc}")

        if exploit_index.due(self.db) and not self._stop.is_set():
            # Its own daily schedule, and its own failures: an Exploit-DB
            # outage is not an NVD sync failure.
            self._set(current="exploit indexes")
            exploit_index.load_all(self.db, token=exploit_index.github_token())

        now = datetime.now(UTC).isoformat(timespec="seconds")
        if not failures:
            if rebuild:
                self.db.mark("built_at", now)
            self.db.mark("synced_at", now)
        self._set(
            state="failed" if failures else "idle",
            feeds_done=len(names), current=None, written=written,
            error="; ".join(failures)[:500] or None,
        )  # fmt: skip
        return self.status()


# -- the tracker ---------------------------------------------------------------------


class CveTracker:
    """Searches and lookups, all answered from the local database."""

    def __init__(self, data_dir: Path) -> None:
        self.db = cvedb.CveDb(data_dir)
        self.updater = CveSync(self.db)
        self.vendors = vendor_lookup.VendorLookup(self.db)

    def start(self) -> None:
        self.updater.start()

    def stop(self) -> None:
        self.updater.stop()

    def status(self) -> dict[str, Any]:
        """How complete the local copy is, for the page and the agents."""
        status = self.updater.status()
        status["counts"] = self.db.counts()
        return status

    # -- one CVE ---------------------------------------------------------------

    def detail(self, raw: Any, *, with_osv: bool = False) -> dict[str, Any]:
        """Everything known about one CVE, from the local copy.

        OSV is asked only with ``with_osv`` (the page asks separately, so the
        record shows at once and the 1-day panel fills in after).
        """
        cve = clean_cve(raw)
        record = self.db.get(cve)
        if record is None:
            if not enabled():
                msg = (
                    f"{cve} is not in the local database, and outbound feeds are off on this "
                    "server (STRIX_WEB_FEEDS=0)."
                )
                raise NotFoundError(msg)
            # Published since the last sync: the one place the API is still used.
            try:
                record = fetch_nvd(cve)
            except (OSError, ValueError) as exc:
                msg = f"{cve} is not in the local database, and NVD could not be asked: {exc}"
                raise NotFoundError(msg) from exc
            if record is None:
                msg = f"{cve} is not in the National Vulnerability Database."
                raise NotFoundError(msg)
            self.db.store([record])
            record = self.db.get(cve) or record
        if with_osv and record.get("osv") is None:
            record["osv"] = self.osv(cve)
        return self._enrich(record)

    def exploits(self, raw: Any) -> dict[str, Any]:
        """What somebody has already written for this CVE.

        Four different things, and the difference matters when the 1-lab is
        deciding how to reproduce one:

        * a **nuclei template** -- a check that has been reviewed and is known
          to run, but which usually only proves the version is affected;
        * **curated exploits** -- Metasploit modules (ranked for reliability),
          Exploit-DB entries (some verified) and Vulhub environments (the
          vulnerable version, ready to run);
        * **proof-of-concept repositories and files** on GitHub -- somebody's
          working exploit, of wildly varying quality, best read before writing
          another;
        * **references NVD itself tagged as an exploit**.

        GitHub is asked once per CVE and the answer remembered for a week,
        "none found" included, so opening the same CVE again costs nothing.
        """
        cve = clean_cve(raw)
        template = self.db.nuclei_path(cve)
        record = self.db.get(cve) or {}
        tagged = [
            reference
            for reference in (record.get("references") or [])
            if any("exploit" in str(tag).lower() for tag in (reference.get("tags") or []))
        ]
        return {
            "cve": cve,
            "nuclei": _template(template),
            "curated": exploit_index.curated(self.db.exploits_for(cve)),
            "pocs": self._pocs(cve),
            "references": tagged[:20],
        }

    def _pocs(self, cve: str) -> dict[str, Any]:
        held = self.db.pocs_for(cve)
        current = held is not None and held.get("v") == 2
        if current and held is not None and not _stale(held.get("fetched"), POC_DAYS):
            return {**_shown(held), "fetched": held["fetched"], "asked": True}
        if not enabled():
            # Offline: say so rather than claiming nobody has written one.
            return {**_shown(held or {}), "fetched": "", "asked": False}
        found = exploit_index.lookup(cve, token=exploit_index.github_token())
        if not found.get("complete") and not found["repos"]:
            # The index could not be asked: that is not "nobody wrote one", so
            # nothing is remembered and the last good answer stays on show.
            return {**_shown(held or {}), "notes": found["notes"], "fetched": "", "asked": False}
        when = datetime.now(UTC).isoformat(timespec="seconds")
        self.db.store_pocs(cve, found, when=when)
        return {**_shown(found), "fetched": when, "asked": True}

    def vendor(self, raw: Any, *, ask_ai: bool = True) -> dict[str, Any]:
        """Where to get the product a CVE is about, and the two versions to run.

        ``ask_ai=False`` for background callers (the scout): the model is asked
        only when somebody opens the CVE.
        """
        cve = clean_cve(raw)
        detail = self.detail(cve)
        found = self.vendors.for_cve(detail, exploits=self.db.exploits_for(cve), ask_ai=ask_ai)
        return {"cve": cve, **found}

    def osv_fresh(self, raw: Any) -> bool:
        """Would :meth:`osv` answer from what is stored, without asking OSV?"""
        stored = self.db.get(clean_cve(raw))
        held = stored.get("osv") if stored else None
        return isinstance(held, dict) and not _osv_stale(held)

    def osv(self, raw: Any) -> dict[str, Any] | None:
        """OSV's record for one CVE, remembered -- but "nothing yet" is not forever.

        OSV indexes a CVE's fix commit some days after the CVE is published.
        Caching its first "nothing known" for good made every CVE looked up in
        its first week permanently un-huntable, and the first week is when a
        1-day is worth the most. So an empty answer is asked again after a day,
        and a record with no fix commit after a few; one with a fix is kept.
        """
        cve = clean_cve(raw)
        stored = self.db.get(cve)
        held = stored.get("osv") if stored else None
        if isinstance(held, dict) and not _osv_stale(held):
            return dict(held)
        if not enabled():
            # The one lookup that is asked per CVE; off means off.
            return dict(held) if isinstance(held, dict) else None
        try:
            found = fetch_osv(cve)
        except (OSError, ValueError) as exc:
            logger.debug("OSV unavailable for %s: %s", cve, exc)
            return dict(held) if isinstance(held, dict) else None
        found["fetched"] = datetime.now(UTC).isoformat(timespec="seconds")
        if stored:
            self.db.store_osv(cve, found)
        return found

    def one_day(self, raw: Any) -> dict[str, Any]:
        """Just the 1-day part of a CVE, for the page's lazy panel."""
        cve = clean_cve(raw)
        osv = self.osv(cve)
        return {
            "cve": cve,
            "checked": osv is not None,
            "one_day": self.one_day_plan({"cve": cve, "osv": osv}),
        }

    def _enrich(self, record: dict[str, Any]) -> dict[str, Any]:
        cve = str(record.get("cve") or "")
        kev = self.db.kev_entry(cve)
        enriched = dict(record)
        enriched.pop("products", None)
        enriched["kev"] = kev
        enriched["nuclei"] = self.db.has_nuclei(cve)
        enriched["nuclei_template"] = _template(self.db.nuclei_path(cve))
        enriched["epss"] = self.db.epss_for([cve]).get(cve)
        enriched["osv_checked"] = record.get("osv") is not None
        enriched["one_day"] = self.one_day_plan(record)
        vendor = str(kev.get("vendor") if kev else record.get("vendor") or "")
        enriched["where"] = vendors.locate(vendor)
        enriched["affected"] = _subject_first(record.get("affected") or [], vendor)
        return enriched

    # -- searching -------------------------------------------------------------

    def search(self, wanted: Query, *, start: int = 0, size: int = PAGE_SIZE) -> dict[str, Any]:
        """The whole local corpus, filtered, newest first."""
        found = self.db.search(wanted.where(), start=start, size=min(max(size, 1), MAX_PAGE_SIZE))
        return {"total": found["total"], "rows": found["rows"], "start": max(start, 0)}

    # -- what the exploit feed hands over --------------------------------------

    def sync(self, *, kev: dict[str, Any], nuclei: set[str]) -> dict[str, Any]:
        """Store the KEV catalogue and nuclei list the feed has just fetched."""
        return {
            "kev": self.db.store_kev(kev.get("entries") or []),
            "nuclei": self.db.store_nuclei(nuclei),
        }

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


def _shown(held: dict[str, Any]) -> dict[str, Any]:
    return {
        "repos": list(held.get("repos") or []),
        "files": list(held.get("files") or []),
        "notes": list(held.get("notes") or []),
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


__all__ = [
    "CveSync",
    "CveTracker",
    "NotFoundError",
    "Query",
    "clean_cve",
    "fetch_epss",
    "fetch_nvd",
    "fetch_osv",
]


def _template(path: str | None) -> dict[str, str] | None:
    """A nuclei template as something the page can link to."""
    if path is None:
        return None
    if not path:
        # An older database knows there is one but not where it is; the next
        # feed cycle fills the path in.
        return {"path": "", "url": NUCLEI_TREE}
    return {"path": path, "url": f"{NUCLEI_TREE}/{path}"}


#: How long OSV's "nothing known" is believed before asking again, and how
#: long a record that names no fix commit is.
OSV_MISSING_DAYS = 1.0
OSV_NO_FIX_DAYS = 3.0


def _osv_stale(held: dict[str, Any]) -> bool:
    if held.get("fixes"):
        return False
    days = OSV_MISSING_DAYS if held.get("missing") else OSV_NO_FIX_DAYS
    # A record from before this was stamped has no date: treat it as old.
    return _stale(str(held.get("fetched") or ""), days)


def _stale(when: Any, days: float) -> bool:
    if not isinstance(when, str) or not when:
        return True
    try:
        asked = datetime.fromisoformat(when)
    except ValueError:
        return True
    if asked.tzinfo is None:
        asked = asked.replace(tzinfo=UTC)
    return datetime.now(UTC) - asked > timedelta(days=days)
