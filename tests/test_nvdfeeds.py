"""NVD's bulk feeds: streamed, one record at a time, into the local database."""

from __future__ import annotations

import gzip
import io
import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import cves, nvdfeeds
from strix.interface.web.cvedb import CveDb


if TYPE_CHECKING:
    from pathlib import Path


_CVSS = {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}
_STRUTS = {
    "criteria": "cpe:2.3:a:apache:struts:*:*:*:*:*:*:*:*",
    "versionEndExcluding": "2.5.31",
}


def _cve(n: int, **over: Any) -> dict[str, Any]:
    return {
        "cve": {
            "id": f"CVE-2026-{n:04d}",
            "published": "2026-06-01T10:00:00.000",
            "lastModified": "2026-06-02T10:00:00.000",
            "vulnStatus": "Analyzed",
            # Braces and brackets in strings must not confuse the parser.
            "descriptions": [{"lang": "en", "value": f"Bug {n} with }} and ]] in it"}],
            "metrics": {"cvssMetricV31": [{"cvssData": _CVSS}]},
            "configurations": [{"nodes": [{"cpeMatch": [_STRUTS]}]}],
            **over,
        }
    }


def _feed(items: list[dict[str, Any]]) -> bytes:
    doc = {
        "resultsPerPage": len(items),
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2026-12-14T00:00:00.000",
        "vulnerabilities": items,
    }
    return gzip.compress(json.dumps(doc).encode())


@pytest.mark.parametrize("chunk", [7, 64, 1000, 1 << 20])
def test_every_record_is_read_whatever_the_chunk_size(
    monkeypatch: pytest.MonkeyPatch, chunk: int
) -> None:
    """Records straddle reads all the time in a 650 MB file; none may be lost."""
    monkeypatch.setattr(nvdfeeds, "_CHUNK", chunk)
    items = [_cve(i) for i in range(40)]
    got = list(nvdfeeds.read_feed(io.BytesIO(_feed(items))))
    assert [c["id"] for c in got] == [f"CVE-2026-{i:04d}" for i in range(40)]
    assert got[3]["descriptions"][0]["value"] == "Bug 3 with } and ]] in it"


def test_an_empty_feed_yields_nothing() -> None:
    assert list(nvdfeeds.read_feed(io.BytesIO(_feed([])))) == []


def test_a_truncated_feed_is_an_error_not_a_silent_short_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(nvdfeeds, "_CHUNK", 50)
    raw = json.dumps({"vulnerabilities": [_cve(1), _cve(2)]})
    cut = raw[: len(raw) - 120]  # mid-way through the second record
    text = io.StringIO(cut)
    with pytest.raises(json.JSONDecodeError):
        list(nvdfeeds.iter_vulnerabilities(text))


def test_years_run_newest_first_back_to_2002() -> None:
    from datetime import UTC, datetime  # noqa: PLC0415

    names = nvdfeeds.years(datetime(2026, 12, 14, tzinfo=UTC))
    assert names[0] == "2026"
    assert names[-1] == "2002"
    assert len(names) == 25


class _Net:
    """Stands in for NVD: a meta file and a feed per name."""

    def __init__(self, feeds: dict[str, bytes], sha: str = "abc") -> None:
        self.feeds = feeds
        self.sha = sha
        self.downloads: list[str] = []

    def open(self, url: str) -> Any:
        if url.endswith(".meta"):
            body = f"lastModifiedDate:2026-12-14T03:00:00-05:00\r\nsha256:{self.sha}\r\n"
            return io.BytesIO(body.encode())
        self.downloads.append(url)
        name = url.rsplit("nvdcve-2.0-", 1)[1].removesuffix(".json.gz")
        return io.BytesIO(self.feeds[name])


def test_a_feed_is_loaded_then_skipped_until_it_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    net = _Net({"2026": _feed([_cve(i) for i in range(5)])})
    monkeypatch.setattr(nvdfeeds, "_open", net.open)
    db = CveDb(tmp_path)

    assert nvdfeeds.load_feed(db, "2026", to_row=cves._row) == 5
    assert db.counts()["cves"] == 5
    record = db.get("CVE-2026-0003")
    assert record is not None
    assert record["severity"] == "critical"
    assert record["affected"][0]["versions"] == "< 2.5.31"

    # Same sha256: not downloaded again.
    assert nvdfeeds.load_feed(db, "2026", to_row=cves._row) == 0
    assert len(net.downloads) == 1
    # Changed: downloaded and applied.
    net.sha = "def"
    assert nvdfeeds.load_feed(db, "2026", to_row=cves._row) == 5
    assert len(net.downloads) == 2


def test_a_rejected_cve_is_dropped_from_the_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = CveDb(tmp_path)
    monkeypatch.setattr(nvdfeeds, "_open", _Net({"2026": _feed([_cve(1), _cve(2)])}).open)
    nvdfeeds.load_feed(db, "2026", to_row=cves._row)
    assert db.counts()["cves"] == 2

    rejected = _feed([_cve(1, vulnStatus="Rejected")])
    monkeypatch.setattr(nvdfeeds, "_open", _Net({"modified": rejected}, sha="x").open)
    nvdfeeds.load_feed(db, "modified", to_row=cves._row)
    assert db.get("CVE-2026-0001") is None
    assert db.get("CVE-2026-0002") is not None


def test_progress_is_reported_as_batches_land(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(nvdfeeds, "BATCH", 10)
    monkeypatch.setattr(nvdfeeds, "_open", _Net({"2026": _feed([_cve(i) for i in range(25)])}).open)
    seen: list[int] = []
    nvdfeeds.load_feed(
        CveDb(tmp_path), "2026", to_row=cves._row, progress=lambda _n, count: seen.append(count)
    )
    assert seen == [10, 20, 25]


def test_epss_is_read_from_the_daily_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    body = (
        "#model_version:v2026.06.15,score_date:2026-12-14T12:00:20Z\n"
        "cve,epss,percentile\n"
        "CVE-2021-44228,0.94358,0.99950\n"
        "cve-2026-0001,0.0004,0.1\n"
        "CVE-BROKEN,not-a-number,0\n"
    )
    payload = gzip.compress(body.encode())
    monkeypatch.setattr(nvdfeeds, "_open", lambda _url: io.BytesIO(payload))
    db = CveDb(tmp_path)
    assert nvdfeeds.load_epss(db) == 2
    assert db.epss_for(["CVE-2021-44228"])["CVE-2021-44228"]["score"] == 0.94358
    assert "CVE-2026-0001" in db.epss_for(["CVE-2026-0001"])
    # The same day's file again is not re-applied.
    assert nvdfeeds.load_epss(db) == 0


def _api(pages: list[list[dict[str, Any]]], total: int) -> tuple[list[str], Any]:
    asked: list[str] = []

    def get(url: str, headers: dict[str, str]) -> bytes:
        asked.append(url)
        page = pages[len(asked) - 1]
        assert "apiKey" not in headers
        return json.dumps(
            {"totalResults": total, "vulnerabilities": page}
        ).encode()

    return asked, get


def test_stalled_feeds_are_caught_up_from_the_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = CveDb(tmp_path)
    db.store([cves._row(_cve(9)["cve"])])
    now = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    monkeypatch.setattr(
        nvdfeeds, "meta", lambda _name: {"lastModifiedDate": "2026-12-10T10:00:01-05:00"}
    )
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    rejected = _cve(9, vulnStatus="Rejected")
    asked, get = _api([[_cve(1), _cve(2)], [_cve(3), rejected]], total=4)
    pauses: list[float] = []

    written = nvdfeeds.catch_up(db, to_row=cves._row, get=get, now=now, sleep=pauses.append)

    assert written == 3
    assert len(asked) == 2 and "startIndex=2" in asked[1]
    assert "lastModStartDate=2026-12-10T14%3A00%3A01.000" in asked[0]
    assert pauses == [6.5], "NVD's keyless limit is 5 requests per 30 seconds"
    assert db.get("CVE-2026-0009") is None
    assert db.marked("api_caught_up").startswith("2026-12-16T12:00")

    # The next pass starts where this one ended, not at the stalled feed.
    later = datetime(2026, 12, 16, 14, 0, tzinfo=UTC)
    asked, get = _api([[]], total=0)
    nvdfeeds.catch_up(db, to_row=cves._row, get=get, now=later, sleep=pauses.append)
    assert "lastModStartDate=2026-12-16T11%3A50%3A00.000" in asked[0]


def test_fresh_feeds_need_no_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        nvdfeeds, "meta", lambda _name: {"lastModifiedDate": "2026-12-16T08:00:00-05:00"}
    )

    def never(_url: str, _headers: dict[str, str]) -> bytes:
        raise AssertionError("asked the API while the feeds were current")

    now = datetime(2026, 12, 16, 15, 0, tzinfo=UTC)
    assert nvdfeeds.catch_up(CveDb(tmp_path), to_row=cves._row, get=never, now=now) == 0
