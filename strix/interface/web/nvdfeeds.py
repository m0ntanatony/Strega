"""NVD's bulk data feeds, streamed straight into the local CVE database.

NVD publishes every CVE twice: through a REST API that allows five requests
per thirty seconds without a key, and as static gzipped JSON files, one per
year plus a rolling "modified" and "recent" file, that anyone may download
without a limit. The tracker is built on the second. A search never touches
NVD at all; the network is only used, in the background, to keep the local
copy current.

The files are large -- the 2026 one is 650 MB of JSON -- so they are never
loaded whole. Each is read as a gzip stream and decoded one vulnerability at
a time, and nothing is written to disk except the rows that end up in
SQLite. A full first build downloads about 245 MB and holds at most one
record in memory beyond the current batch.

Like the exploit feed, these requests carry a generic User-Agent and nothing
about the operator.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from strix.interface.web.feeds import USER_AGENT


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from strix.interface.web.cvedb import CveDb


logger = logging.getLogger(__name__)

FEED_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{name}.json.gz"
META_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{name}.meta"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
#: NVD regenerates its feeds every two hours. Older than this, they have stalled.
STALE_HOURS = 26
_API_PAGE = 2000
_API_MAX_PAGES = 40
#: NVD's limit is 5 requests per 30 s without a key, 50 with one.
_API_PAUSE = (6.5, 0.7)
#: lastModStartDate/lastModEndDate may span at most 120 days.
_API_MAX_DAYS = 119

# NVD's yearly files start at 2002; that one also holds 1999-2001.
FIRST_YEAR = 2002
# The rolling files cover the last eight days. An instance that has been off
# for longer than this has to rebuild from the yearly files to catch up.
ROLLING_DAYS = 7

BATCH = 1000
_CHUNK = 1 << 20
_TIMEOUT = 120.0
_SKIP = re.compile(r"[\s,]*")


def years(now: datetime | None = None) -> list[str]:
    """Every yearly feed, newest first, so recent CVEs are searchable soonest."""
    last = (now or datetime.now(UTC)).year
    return [str(year) for year in range(last, FIRST_YEAR - 1, -1)]


def _open(url: str) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    return urllib.request.urlopen(request, timeout=_TIMEOUT)  # noqa: S310


def meta(name: str) -> dict[str, str]:
    """A feed's ``.meta`` file: its size, last change and sha256."""
    with _open(META_URL.format(name=name)) as response:
        text = response.read(4096).decode("utf-8", "replace")
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            out[key.strip()] = value.strip()
    return out


def iter_vulnerabilities(text: io.TextIOBase) -> Iterator[dict[str, Any]]:  # noqa: PLR0912
    """Each ``vulnerabilities[]`` entry of a feed, decoded one at a time.

    The document is ``{..., "vulnerabilities": [ {...}, {...}, ... ]}``. Skip
    to the array, then let ``raw_decode`` take one complete object off the
    front of the buffer at a time, reading more whenever an object straddles
    the end of what has been read so far.
    """
    decoder = json.JSONDecoder()
    buf = ""
    while True:
        chunk = text.read(_CHUNK)
        if not chunk:
            return
        buf += chunk
        at = buf.find('"vulnerabilities"')
        if at >= 0:
            start = buf.find("[", at)
            if start >= 0:
                buf = buf[start + 1 :]
                break
            # The key arrived but its "[" has not: keep from the key on.
            buf = buf[at:]
        else:
            # Keep a tail in case the key itself straddles the boundary.
            buf = buf[-64:]

    pos = 0
    while True:
        pos = _SKIP.match(buf, pos).end()  # type: ignore[union-attr]
        if pos >= len(buf):
            chunk = text.read(_CHUNK)
            if not chunk:
                return
            buf, pos = buf[pos:] + chunk, 0
            continue
        if buf[pos] == "]":
            return
        try:
            item, end = decoder.raw_decode(buf, pos)
        except json.JSONDecodeError:
            chunk = text.read(_CHUNK)
            if not chunk:
                raise
            buf, pos = buf[pos:] + chunk, 0
            continue
        if isinstance(item, dict):
            yield item
        pos = end
        if pos > _CHUNK:
            buf, pos = buf[pos:], 0


def read_feed(stream: Any) -> Iterator[dict[str, Any]]:
    """The CVE objects of one gzipped feed, from any binary stream."""
    with gzip.GzipFile(fileobj=stream) as unzipped:
        text = io.TextIOWrapper(unzipped, encoding="utf-8", errors="replace")
        for item in iter_vulnerabilities(text):
            cve = item.get("cve")
            if isinstance(cve, dict) and cve.get("id"):
                yield cve


def load_feed(
    db: CveDb,
    name: str,
    *,
    to_row: Callable[[dict[str, Any]], dict[str, Any]],
    force: bool = False,
    progress: Callable[[str, int], None] | None = None,
) -> int:
    """Download one feed into the database, unless it has not changed.

    Returns how many records were written; 0 when the feed's sha256 matched
    what was loaded last time.
    """
    info = meta(name)
    stamp = info.get("sha256") or info.get("lastModifiedDate") or ""
    if not force and stamp and db.marked(f"feed:{name}") == stamp:
        return 0

    written = 0
    batch: list[dict[str, Any]] = []
    with _open(FEED_URL.format(name=name)) as response:
        for cve in read_feed(response):
            if str(cve.get("vulnStatus") or "") == "Rejected":
                db.forget([str(cve["id"])])
                continue
            batch.append(to_row(cve))
            if len(batch) >= BATCH:
                written += db.store(batch)
                batch = []
                if progress:
                    progress(name, written)
    if batch:
        written += db.store(batch)
    if stamp:
        db.mark(f"feed:{name}", stamp)
    if progress:
        progress(name, written)
    return written


def catch_up(
    db: CveDb,
    *,
    to_row: Callable[[dict[str, Any]], dict[str, Any]],
    get: Callable[[str, dict[str, str]], bytes] | None = None,
    now: datetime | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Fetch what NVD changed since its feeds stalled, from its API.

    The feeds are the cheap way in, and the only one needed while NVD keeps
    regenerating them. It sometimes stops for days (December 2026: six days,
    three thousand CVEs) while its API stays current. When the newest feed is
    older than a day, the gap is asked of the API: no key needed, 2000 CVEs a
    request, and only from where the last catch-up ended.
    """
    current = now or datetime.now(UTC)
    fed = _parse_time(meta("modified").get("lastModifiedDate", ""))
    if fed is None or current - fed < timedelta(hours=STALE_HOURS):
        return 0
    start = fed - timedelta(hours=1)
    done = _parse_time(db.marked("api_caught_up"))
    if done is not None and done > start:
        start = done - timedelta(minutes=10)
    start = max(start, current - timedelta(days=_API_MAX_DAYS))
    from strix.interface.web.exploit_index import _setting  # noqa: PLC0415 - cycle

    key = os.environ.get("NVD_API_KEY", "").strip() or _setting("nvd_api_key")
    fetch = get or _api_get
    stamp = "%Y-%m-%dT%H:%M:%S.000"
    written, index = 0, 0
    for page in range(_API_MAX_PAGES):
        query = urllib.parse.urlencode(
            {
                "lastModStartDate": start.astimezone(UTC).strftime(stamp),
                "lastModEndDate": current.astimezone(UTC).strftime(stamp),
                "resultsPerPage": _API_PAGE,
                "startIndex": index,
            }
        )
        if page:
            sleep(_API_PAUSE[1 if key else 0])
        data = json.loads(fetch(f"{API_URL}?{query}", {"apiKey": key} if key else {}))
        items = [i.get("cve") for i in data.get("vulnerabilities") or [] if isinstance(i, dict)]
        rows, gone = [], []
        for cve in items:
            if not isinstance(cve, dict) or not cve.get("id"):
                continue
            if str(cve.get("vulnStatus") or "") == "Rejected":
                gone.append(str(cve["id"]))
            else:
                rows.append(to_row(cve))
        if gone:
            db.forget(gone)
        written += db.store(rows) if rows else 0
        index += len(items)
        if not items or index >= int(data.get("totalResults") or 0):
            break
    db.mark("api_caught_up", current.isoformat(timespec="seconds"))
    db.mark("feeds_stale_since", fed.isoformat(timespec="seconds"))
    return written


def _parse_time(text: str) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(text).strip())
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _api_get(url: str, headers: dict[str, str]) -> bytes:
    """One API request, retried when NVD says to slow down."""
    for attempt in range(3):
        request = urllib.request.Request(  # noqa: S310 - fixed https URL
            url, headers={"User-Agent": USER_AGENT, **headers}
        )
        try:
            with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:  # noqa: S310
                body: bytes = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code not in {403, 429, 503} or attempt == 2:
                raise
            time.sleep(15 * (attempt + 1))
        else:
            return body
    msg = "unreachable"
    raise OSError(msg)


def load_epss(db: CveDb, *, force: bool = False) -> int:
    """EPSS for every scored CVE, from FIRST's daily file (about 3 MB)."""
    with _open(EPSS_URL) as response, gzip.GzipFile(fileobj=response) as unzipped:
        text = io.TextIOWrapper(unzipped, encoding="utf-8", errors="replace")
        header = text.readline()
        # The first line names the model and the day it scored, e.g.
        # model_version v2026.06.15 and score_date 2026-12-14.
        stamp = header.strip().lstrip("#")
        if not force and stamp and db.marked("epss") == stamp:
            return 0
        rows = []
        for record in csv.DictReader(text):
            try:
                rows.append(
                    (
                        str(record["cve"]).upper(),
                        float(record["epss"]),
                        float(record["percentile"]),
                    )
                )
            except (KeyError, TypeError, ValueError):
                continue
    written = db.replace_epss(rows)
    db.mark("epss", stamp)
    return written


__all__ = ["iter_vulnerabilities", "load_epss", "load_feed", "meta", "read_feed", "years"]
