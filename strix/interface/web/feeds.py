"""The exploit feed: what the world found today, next to what you found.

This is the one part of the web UI that reaches the network. It reads four
public sources, none of which needs a key and none of which is told anything
about you -- no run names, no targets, no account, and a generic User-Agent:

- **CISA KEV** -- the catalogue of vulnerabilities known to be exploited.
- **NVD** -- how many CVEs were published in the last 7 and 30 days.
- **nuclei-templates** -- which CVEs projectdiscovery ships a template for,
  so a KEV entry can say whether you can test for it right now.
- **PoC-in-GitHub** -- recently published proof-of-concept repositories, and
  (asked per CVE, when a CVE's page is opened) the ones written for it.

Everything is fetched on a timer in the background and served from a disk
cache, so a request never waits on the network and a source being down leaves
the rest of the panel working. Set ``STRIX_WEB_FEEDS=0`` to switch the whole
thing off and make the UI fully offline again.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path


logger = logging.getLogger(__name__)

# Deliberately generic: the sources are told what software is calling, never
# who is running it.
USER_AGENT = "strix-web-feed/1.0"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NUCLEI_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
POC_URL = "https://poc-in-github.motikan2010.net/api/v1/"

REFRESH_SECONDS = 30 * 60
_RETRY_SECONDS = 120.0
_TIMEOUT = 45.0
_ATTEMPTS = 3
_MAX_BYTES = 24 * 1024 * 1024
MAX_ITEMS = 60
_MAX_POC = 60
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

SEVERITIES = ("critical", "high", "medium", "low", "unknown")


def enabled() -> bool:
    return os.environ.get("STRIX_WEB_FEEDS", "1").strip().lower() not in {"0", "false", "no"}


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _get(url: str, *, timeout: float = _TIMEOUT, headers: dict[str, str] | None = None) -> bytes:
    sending = {"User-Agent": USER_AGENT, **(headers or {})}
    request = urllib.request.Request(url, headers=sending)  # noqa: S310
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        body: bytes = response.read(_MAX_BYTES)
    return body


def _get_json(url: str, *, timeout: float = _TIMEOUT, headers: dict[str, str] | None = None) -> Any:
    return json.loads(_get(url, timeout=timeout, headers=headers).decode("utf-8", "replace"))


def _severity(value: Any) -> str:
    severity = str(value or "").lower().strip()
    return severity if severity in SEVERITIES else "unknown"


def _day(value: Any) -> str:
    text = str(value or "")
    return text[:10] if len(text) >= 10 else ""


def fetch_kev() -> dict[str, Any]:
    """CISA's known-exploited catalogue, newest additions first."""
    data = _get_json(KEV_URL)
    entries: list[dict[str, Any]] = []
    for row in data.get("vulnerabilities") or []:
        if not isinstance(row, dict):
            continue
        entries.append(
            {
                "cve": str(row.get("cveID") or "").upper(),
                "added": _day(row.get("dateAdded")),
                "due": _day(row.get("dueDate")),
                "vendor": str(row.get("vendorProject") or ""),
                "product": str(row.get("product") or ""),
                "title": str(row.get("vulnerabilityName") or ""),
                "summary": str(row.get("shortDescription") or "")[:600],
                "ransomware": str(row.get("knownRansomwareCampaignUse") or "") == "Known",
            }
        )
    entries.sort(key=lambda row: str(row["added"]), reverse=True)
    return {"version": str(data.get("catalogVersion") or ""), "total": len(entries),
            "entries": entries}  # fmt: skip


def fetch_nuclei() -> dict[str, str]:
    """Every CVE projectdiscovery ships a template for, and where it lives.

    The path matters: "there is a template" is a badge, but the template
    itself is a check somebody has already written and verified, which is
    worth reading before writing a reproduction from scratch.
    """
    text = _get(NUCLEI_URL).decode("utf-8", "replace")
    found: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        cve = str(row.get("ID") or "").upper()
        if _CVE.fullmatch(cve):
            found[cve] = str(row.get("file_path") or "")
    return found


#: How many proof-of-concept repositories are kept for one CVE. Enough to see
#: the serious ones and the forks around them; a popular CVE has hundreds.
_MAX_POC_PER_CVE = 25


def _by_stars(repo: dict[str, Any]) -> tuple[int, str]:
    return int(repo.get("stars") or 0), str(repo.get("created") or "")


def fetch_pocs_for(cve: str) -> list[dict[str, Any]]:
    """Proof-of-concept repositories published for one CVE, best first.

    Asked per CVE rather than taken from the daily list: the daily list only
    holds what appeared this week, and the CVE being reproduced is usually
    older than that.
    """
    if not _CVE.fullmatch(cve.upper()):
        return []
    data = _get_json(f"{POC_URL}?cve_id={cve.upper()}&sort=stargazers&sort_type=desc")
    out: list[dict[str, Any]] = []
    # Everything first, then sorted, then capped. Capping an unsorted answer
    # throws away the repository everybody actually used and keeps whichever
    # dozen the index happened to return first.
    for row in data.get("pocs") or []:
        if not isinstance(row, dict):
            continue
        url = str(row.get("html_url") or "")
        if not url.startswith("https://github.com/"):
            continue
        out.append(
            {
                "name": str(row.get("full_name") or row.get("name") or ""),
                "url": url,
                "summary": str(row.get("description") or "")[:400],
                "stars": int(str(row.get("stargazers_count") or "0") or 0),
                "created": _day(row.get("created_at")),
                "pushed": _day(row.get("pushed_at")),
            }
        )
    # Most-starred first: with sixty repos for one CVE, the one people
    # actually used is the one worth reading.
    out.sort(key=_by_stars, reverse=True)
    return out[:_MAX_POC_PER_CVE]


def _nvd_total(days: int) -> int:
    end = datetime.now(UTC)
    start = end - timedelta(days=days)
    stamp = "%Y-%m-%dT%H:%M:%S.000"
    url = (
        f"{NVD_URL}?pubStartDate={start.strftime(stamp)}"
        f"&pubEndDate={end.strftime(stamp)}&resultsPerPage=1"
    )
    data = _get_json(url)
    return int(data.get("totalResults") or 0)


def fetch_nvd_counts() -> dict[str, int]:
    """How many CVEs were published recently. Two of the cheapest NVD queries."""
    return {"last_7_days": _nvd_total(7), "last_30_days": _nvd_total(30)}


def fetch_pocs() -> list[dict[str, Any]]:
    """Recently published proof-of-concept repositories, newest first."""
    data = _get_json(f"{POC_URL}?sort=created_at&sort_type=desc&limit={_MAX_POC}")
    out = []
    for row in data.get("pocs") or []:
        if not isinstance(row, dict):
            continue
        cve = str(row.get("cve_id") or "").upper()
        if not _CVE.fullmatch(cve):
            continue
        out.append(
            {
                "cve": cve,
                "name": str(row.get("full_name") or row.get("name") or ""),
                "url": str(row.get("html_url") or ""),
                "summary": str(row.get("description") or "")[:400],
                "stars": int(str(row.get("stargazers_count") or "0") or 0),
                "created": _day(row.get("created_at")),
            }
        )
    return out


def _merge(
    kev: dict[str, Any], pocs: list[dict[str, Any]], nuclei: Mapping[str, str]
) -> list[dict[str, Any]]:
    """One row per CVE, newest first, carrying every signal we have for it."""
    items: dict[str, dict[str, Any]] = {}

    def row(cve: str) -> dict[str, Any]:
        return items.setdefault(
            cve,
            {
                "cve": cve,
                "title": "",
                "summary": "",
                "vendor": "",
                "date": "",
                "kev": False,
                "ransomware": False,
                "nuclei": cve in nuclei,
                "pocs": [],
                "severity": "unknown",
            },
        )

    for entry in kev["entries"][:MAX_ITEMS]:
        if not entry["cve"]:
            continue
        item = row(entry["cve"])
        item.update(
            kev=True,
            title=entry["title"],
            summary=entry["summary"],
            vendor=" ".join(x for x in (entry["vendor"], entry["product"]) if x),
            date=entry["added"],
            ransomware=entry["ransomware"],
            due=entry["due"],
            # On CISA's list means someone is using it, so it leads the panel.
            severity="critical" if entry["ransomware"] else "high",
        )
    for poc in pocs:
        item = row(poc["cve"])
        item["pocs"].append({"name": poc["name"], "url": poc["url"], "stars": poc["stars"]})
        if not item["date"]:
            item["date"] = poc["created"]
        if not item["title"]:
            item["title"] = poc["name"]
            item["summary"] = poc["summary"]

    merged = list(items.values())
    for item in merged:
        item["pocs"] = sorted(item["pocs"], key=lambda p: p["stars"], reverse=True)[:5]
        item["poc_count"] = len(item["pocs"])
    # Being on CISA's list means someone is already using it, so those lead
    # however old they are; a proof of concept published today is the next
    # most useful thing to know about. Sorting by date alone buries the KEV
    # entries under whatever was pushed to GitHub this morning.
    merged.sort(key=lambda item: str(item["date"]), reverse=True)
    exploited = [item for item in merged if item["kev"]]
    rest = [item for item in merged if not item["kev"]]
    return (exploited + rest)[:MAX_ITEMS]


def build() -> dict[str, Any]:
    """Fetch every source and assemble the panel. One failing does not stop the rest."""
    sources: dict[str, Any] = {}

    def run(name: str, work: Any, fallback: Any) -> Any:
        for attempt in range(_ATTEMPTS):
            try:
                value = work()
            except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
                if attempt == _ATTEMPTS - 1:
                    logger.info("feed source %s failed: %s", name, exc)
                    sources[name] = {"ok": False, "error": str(exc)[:200]}
                    return fallback
            else:
                sources[name] = {"ok": True, "at": _now()}
                return value
        return fallback

    kev = run("kev", fetch_kev, {"version": "", "total": 0, "entries": []})
    nuclei = run("nuclei", fetch_nuclei, {})
    pocs = run("pocs", fetch_pocs, [])
    counts = run("nvd", fetch_nvd_counts, {"last_7_days": 0, "last_30_days": 0})

    items = _merge(kev, pocs, nuclei)
    for item in items:
        item["where"] = _where(item)
    cutoff = _since(30)
    recent_kev = [e for e in kev["entries"] if str(e["added"]) >= cutoff]
    return {
        # Popped by FeedService before the panel is written; see _sync_tracker.
        "_index": {"kev": kev, "nuclei": nuclei},
        "updated_at": _now(),
        "counts": {
            **counts,
            "kev_total": kev["total"],
            "kev_last_30_days": len(recent_kev),
            "nuclei_templates": len(nuclei),
        },
        "kev_version": kev["version"],
        "items": items,
        "sources": sources,
    }


def _where(item: dict[str, Any]) -> dict[str, Any] | None:
    """Where the vendor is headquartered, when we know -- nothing when not.

    This is the only position the globe ever plots by. It is a fact about the
    organisation, not about the vulnerability: nothing in these feeds says
    where anything is happening.
    """
    from strix.interface.web import vendors  # noqa: PLC0415 - avoids a cycle

    return vendors.locate(str(item.get("vendor") or ""))


def _since(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).date().isoformat()


class FeedService:
    """Keeps the exploit feed fresh in the background and serves it from disk."""

    def __init__(
        self,
        data_dir: Path,
        *,
        builder: Any = None,
        refresh_seconds: float = REFRESH_SECONDS,
        tracker: Any = None,
    ) -> None:
        # Set by WebState once the tracker exists; the feed's fetch is what
        # keeps its local database current.
        self.tracker = tracker
        self.path = data_dir / ".web" / "feeds" / "exploit-feed.json"
        self._build = builder or build
        self._refresh = refresh_seconds
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._cached: dict[str, Any] | None = None

    # -- reading ---------------------------------------------------------------

    def payload(self) -> dict[str, Any]:
        """What the panel renders. Never blocks on the network."""
        if not enabled():
            return {"enabled": False, "items": [], "counts": {}, "sources": {}}
        data = self._read()
        if data is None:
            return {"enabled": True, "loading": True, "items": [], "counts": {}, "sources": {}}
        return {"enabled": True, "loading": False, **data}

    def _read(self) -> dict[str, Any] | None:
        with self._lock:
            if self._cached is not None:
                return self._cached
        try:
            data = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        with self._lock:
            self._cached = data
        return data

    def _write(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps(data), "utf-8")
        temp.replace(self.path)
        with self._lock:
            self._cached = data

    def _stale(self) -> bool:
        data = self._read()
        if data is None:
            return True
        try:
            updated = datetime.fromisoformat(str(data.get("updated_at")))
        except ValueError:
            return True
        return (datetime.now(UTC) - updated).total_seconds() >= self._refresh

    # -- refreshing ------------------------------------------------------------

    def refresh(self) -> dict[str, Any]:
        """Fetch now and store the result. Used by the timer and by tests."""
        data = self._build()
        # Hand the lookup side to the CVE tracker BEFORE the panel is written:
        # it is the raw KEV catalogue and nuclei list, which the browser must
        # never be sent, and the panel payload goes out on every poll.
        self._sync_tracker(data.pop("_index", None))
        self._write(data)
        return data

    def _sync_tracker(self, index: Any) -> None:
        """Feed the local CVE database from the same fetch as the panel.

        Doing it here means the tracker never asks CISA or GitHub for anything
        of its own, and the local corpus is refreshed on the feed's cycle.
        """
        if self.tracker is None or not isinstance(index, dict):
            return
        try:
            self.tracker.sync(kev=index["kev"], nuclei=index["nuclei"])
        except Exception:
            logger.exception("Could not refresh the local CVE database")

    def start(self) -> None:
        if self._thread is None and enabled():
            self._thread = threading.Thread(target=self._loop, name="exploit-feed", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        # A short first wait so starting the server is not held up by the network.
        wait = 5.0
        while not self._stop.wait(wait):
            wait = self._refresh
            if not self._stale():
                continue
            try:
                self.refresh()
            except Exception:
                logger.exception("exploit feed refresh failed")
                wait = _RETRY_SECONDS
