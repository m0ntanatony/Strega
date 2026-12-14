"""A local SQLite copy of the vulnerabilities this instance cares about.

Why keep one at all: NVD allows five requests per thirty seconds without an
API key, and every search costs two of them. That is fine for one person
clicking around and useless for an agent that wants to ask "what is known
about this product" in the middle of a scan. It also means the tracker stops
working the moment NVD does.

What goes in:

- **the whole CISA KEV catalogue** (about 1,800 CVEs, one request to seed),
  because those are the ones that matter most and the set is small enough to
  hold completely;
- **every CVE anyone looks up**, kept forever -- published CVE records barely
  change, so a lookup is worth storing;
- the nuclei template list and EPSS scores alongside them.

What that buys: any search that stays inside the local corpus is answered by
SQL, instantly, offline, and with filters far more flexible than NVD's own --
filter by vendor *and* product *and* CWE *and* ransomware use at once, which
the REST API cannot do. Anything outside it still goes to NVD live, and
whatever comes back is written down on the way through.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path


logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    cve         TEXT PRIMARY KEY,
    published   TEXT,
    modified    TEXT,
    status      TEXT,
    description TEXT,
    score       REAL,
    severity    TEXT,
    vector      TEXT,
    vendor      TEXT,
    weaknesses  TEXT,
    affected    TEXT,
    refs        TEXT,
    osv         TEXT,
    fetched_at  TEXT
);
CREATE INDEX IF NOT EXISTS cves_published ON cves (published DESC);
CREATE INDEX IF NOT EXISTS cves_severity  ON cves (severity);

-- One row per vendor/product pair, so "CVEs in this product" is an index
-- lookup rather than a scan of the CPE blobs.
CREATE TABLE IF NOT EXISTS products (
    cve     TEXT NOT NULL,
    vendor  TEXT NOT NULL,
    product TEXT NOT NULL,
    PRIMARY KEY (cve, vendor, product)
);
CREATE INDEX IF NOT EXISTS products_lookup ON products (product, vendor);

CREATE TABLE IF NOT EXISTS weaknesses (
    cve TEXT NOT NULL,
    cwe TEXT NOT NULL,
    PRIMARY KEY (cve, cwe)
);
CREATE INDEX IF NOT EXISTS weaknesses_cwe ON weaknesses (cwe);

CREATE TABLE IF NOT EXISTS kev (
    cve        TEXT PRIMARY KEY,
    added      TEXT,
    due        TEXT,
    vendor     TEXT,
    product    TEXT,
    title      TEXT,
    ransomware INTEGER
);
CREATE TABLE IF NOT EXISTS nuclei (cve TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS epss (
    cve        TEXT PRIMARY KEY,
    score      REAL,
    percentile REAL,
    fetched_at TEXT
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

# The corpus the database is complete for. A search confined to this can be
# answered locally; anything wider has to go to NVD.
COMPLETE_FOR_KEV = "kev"


class CveDb:
    """The local store. Safe to use from the server's handler threads."""

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / ".web" / "cves" / "cves.db"
        self._lock = threading.Lock()
        self._local = threading.local()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(self.path, timeout=30.0)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            self._local.db = db
        return db

    def close(self) -> None:
        db = getattr(self._local, "db", None)
        if db is not None:
            db.close()
            self._local.db = None

    # -- writing ---------------------------------------------------------------

    def store(self, records: Iterable[dict[str, Any]]) -> int:
        """Write CVE records, replacing any older copy of the same id."""
        rows = [r for r in records if r.get("cve")]
        if not rows:
            return 0
        now = datetime.now(UTC).isoformat(timespec="seconds")
        db = self._connect()
        with self._lock, db:
            db.executemany(
                """INSERT INTO cves
                   (cve, published, modified, status, description, score, severity, vector,
                    vendor, weaknesses, affected, refs, osv, fetched_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(cve) DO UPDATE SET
                     published=excluded.published, modified=excluded.modified,
                     status=excluded.status, description=excluded.description,
                     score=excluded.score, severity=excluded.severity,
                     vector=excluded.vector, vendor=excluded.vendor,
                     weaknesses=excluded.weaknesses, affected=excluded.affected,
                     refs=excluded.refs, fetched_at=excluded.fetched_at,
                     -- A bulk refresh carries no OSV data; keep what we have.
                     osv=COALESCE(excluded.osv, cves.osv)""",
                [
                    (
                        row["cve"],
                        row.get("published"),
                        row.get("modified"),
                        row.get("status"),
                        row.get("description"),
                        row.get("score"),
                        row.get("severity"),
                        row.get("vector"),
                        row.get("vendor"),
                        json.dumps(row.get("weaknesses") or []),
                        json.dumps(row.get("affected") or []),
                        json.dumps(row.get("references") or []),
                        json.dumps(row["osv"]) if row.get("osv") else None,
                        now,
                    )
                    for row in rows
                ],
            )
            ids = [(row["cve"],) for row in rows]
            db.executemany("DELETE FROM products WHERE cve = ?", ids)
            db.executemany("DELETE FROM weaknesses WHERE cve = ?", ids)
            db.executemany(
                "INSERT OR IGNORE INTO products (cve, vendor, product) VALUES (?,?,?)",
                [
                    (row["cve"], str(a.get("vendor") or ""), str(a.get("product") or ""))
                    for row in rows
                    for a in row.get("affected") or []
                    if a.get("product")
                ],
            )
            db.executemany(
                "INSERT OR IGNORE INTO weaknesses (cve, cwe) VALUES (?,?)",
                [(row["cve"], cwe) for row in rows for cwe in row.get("weaknesses") or []],
            )
        return len(rows)

    def store_osv(self, cve: str, osv: dict[str, Any] | None) -> None:
        db = self._connect()
        with self._lock, db:
            blob = json.dumps(osv) if osv else None
            db.execute("UPDATE cves SET osv = ? WHERE cve = ?", (blob, cve))

    def store_kev(self, entries: Iterable[dict[str, Any]]) -> int:
        rows = [e for e in entries if e.get("cve")]
        db = self._connect()
        with self._lock, db:
            db.execute("DELETE FROM kev")
            db.executemany(
                """INSERT OR REPLACE INTO kev (cve, added, due, vendor, product, title, ransomware)
                   VALUES (?,?,?,?,?,?,?)""",
                [
                    (
                        e["cve"],
                        e.get("added"),
                        e.get("due"),
                        e.get("vendor"),
                        e.get("product"),
                        e.get("title"),
                        int(bool(e.get("ransomware"))),
                    )
                    for e in rows
                ],
            )
        return len(rows)

    def store_nuclei(self, cves: Iterable[str]) -> int:
        ids = sorted({str(c).upper() for c in cves if c})
        db = self._connect()
        with self._lock, db:
            db.execute("DELETE FROM nuclei")
            db.executemany("INSERT OR IGNORE INTO nuclei (cve) VALUES (?)", [(c,) for c in ids])
        return len(ids)

    def store_epss(self, scores: dict[str, dict[str, float]]) -> int:
        if not scores:
            return 0
        now = datetime.now(UTC).isoformat(timespec="seconds")
        db = self._connect()
        with self._lock, db:
            db.executemany(
                """INSERT OR REPLACE INTO epss (cve, score, percentile, fetched_at)
                   VALUES (?,?,?,?)""",
                [(c, v["score"], v["percentile"], now) for c, v in scores.items()],
            )
        return len(scores)

    def mark(self, key: str, value: str) -> None:
        db = self._connect()
        with self._lock, db:
            db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?,?)", (key, value))

    def marked(self, key: str) -> str:
        row = self._connect().execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else ""

    # -- reading ---------------------------------------------------------------

    def get(self, cve: str) -> dict[str, Any] | None:
        row = self._connect().execute("SELECT * FROM cves WHERE cve = ?", (cve,)).fetchone()
        return _record(row) if row else None

    def kev_entry(self, cve: str) -> dict[str, Any] | None:
        row = self._connect().execute("SELECT * FROM kev WHERE cve = ?", (cve,)).fetchone()
        if not row:
            return None
        entry = dict(row)
        entry["ransomware"] = bool(entry["ransomware"])
        return entry

    def has_nuclei(self, cve: str) -> bool:
        return (
            self._connect().execute("SELECT 1 FROM nuclei WHERE cve = ?", (cve,)).fetchone()
            is not None
        )

    def epss_for(self, cves: list[str]) -> dict[str, dict[str, float]]:
        if not cves:
            return {}
        marks = ",".join("?" * len(cves))
        rows = self._connect().execute(
            f"SELECT cve, score, percentile FROM epss WHERE cve IN ({marks})",  # noqa: S608
            cves,
        )
        return {r["cve"]: {"score": r["score"], "percentile": r["percentile"]} for r in rows}

    def counts(self) -> dict[str, int]:
        db = self._connect()
        return {
            name: int(db.execute(f"SELECT COUNT(*) AS n FROM {name}").fetchone()["n"])  # noqa: S608
            for name in ("cves", "kev", "nuclei", "epss")
        }

    def search(self, where: Where, *, start: int = 0, size: int = 40) -> dict[str, Any]:
        """Filter the local corpus. Every clause is optional and they compose."""
        sql, args = where.build()
        db = self._connect()
        total = int(db.execute(f"SELECT COUNT(*) AS n FROM {sql}", args).fetchone()["n"])  # noqa: S608
        rows = db.execute(
            # Newest first, and a stable tiebreak so paging never repeats a row.
            f"SELECT c.* FROM {sql} ORDER BY c.published DESC, c.cve DESC LIMIT ? OFFSET ?",  # noqa: S608
            [*args, max(size, 1), max(start, 0)],
        )
        return {"total": total, "rows": [_record(row) for row in rows]}


class Where:
    """The filter clauses, built once and used for both the count and the page."""

    def __init__(
        self,
        text: str = "",
        *,
        vendor: str = "",
        product: str = "",
        severity: str = "",
        cwe: str = "",
        kev: bool = False,
        ransomware: bool = False,
        nuclei: bool = False,
        since: str = "",
        min_score: float = 0.0,
        min_epss: float = 0.0,
    ) -> None:
        self.text = " ".join(str(text or "").split())
        self.vendor = str(vendor or "").strip().lower()
        self.product = str(product or "").strip().lower()
        self.severity = str(severity or "").strip().lower()
        self.cwe = str(cwe or "").strip().upper()
        self.kev = bool(kev)
        self.ransomware = bool(ransomware)
        self.nuclei = bool(nuclei)
        self.since = str(since or "").strip()[:10]
        self.min_score = float(min_score or 0.0)
        self.min_epss = float(min_epss or 0.0)

    def build(self) -> tuple[str, list[Any]]:  # noqa: PLR0912 - one branch per filter
        joins = ["cves c"]
        clauses: list[str] = []
        args: list[Any] = []

        if self.kev or self.ransomware:
            joins.append("JOIN kev k ON k.cve = c.cve")
            if self.ransomware:
                clauses.append("k.ransomware = 1")
        if self.nuclei:
            joins.append("JOIN nuclei n ON n.cve = c.cve")
        if self.min_epss > 0:
            joins.append("JOIN epss e ON e.cve = c.cve")
            clauses.append("e.score >= ?")
            args.append(self.min_epss)
        if self.product or self.vendor:
            joins.append("JOIN products p ON p.cve = c.cve")
            if self.product:
                clauses.append("p.product LIKE ?")
                args.append(f"%{self.product}%")
            if self.vendor:
                clauses.append("p.vendor LIKE ?")
                args.append(f"%{self.vendor}%")
        if self.cwe:
            joins.append("JOIN weaknesses w ON w.cve = c.cve")
            clauses.append("w.cwe = ?")
            args.append(self.cwe)
        if self.text:
            clauses.append("(c.description LIKE ? OR c.cve LIKE ?)")
            args.extend([f"%{self.text}%", f"%{self.text.upper()}%"])
        if self.severity:
            clauses.append("c.severity = ?")
            args.append(self.severity)
        if self.min_score > 0:
            clauses.append("c.score >= ?")
            args.append(self.min_score)
        if self.since:
            clauses.append("c.published >= ?")
            args.append(self.since)

        sql = " ".join(joins)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        # A CVE with several matching products would otherwise appear twice.
        # Only fixed literals are interpolated here -- every value the caller
        # supplied is in args, bound through a placeholder.
        return f"(SELECT DISTINCT c.* FROM {sql}) c", args  # noqa: S608 - literals only


def _record(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["weaknesses"] = json.loads(data.get("weaknesses") or "[]")
    data["affected"] = json.loads(data.get("affected") or "[]")
    data["references"] = json.loads(data.pop("refs", None) or "[]")
    data["osv"] = json.loads(data["osv"]) if data.get("osv") else None
    return data
