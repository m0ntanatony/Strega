"""The local CVE database: every published CVE, searchable without the network.

The tracker answers every search and every filter from here, so a page loads
in milliseconds whether or not NVD is up, and the agents' ``cve_search`` can
be called as often as a scan likes. ``nvdfeeds`` fills it from NVD's bulk
files; the exploit feed's cycle adds CISA's known-exploited catalogue and the
nuclei template list; EPSS comes from FIRST's daily file.

Layout, chosen for the queries the tracker actually runs:

- ``cves`` -- one row per CVE, the fields the list and detail pages show. The
  affected-software and references lists are JSON, read only on the detail
  page. Ordered newest first through ``(published, num)``.
- ``cve_fts`` -- full-text index over descriptions, kept in step by triggers.
- ``products`` / ``product_names`` -- which software each CVE is in, from the
  CPE match rules. The distinct names table is small, so a partial product
  name is resolved against it first and only then joined to CVEs.
- ``weaknesses``, ``kev``, ``nuclei``, ``epss`` -- one table per filter, each
  indexed on what it is filtered by.
"""

from __future__ import annotations

import contextlib
import functools
import json
import logging
import queue
import re
import sqlite3
import threading
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from pathlib import Path


logger = logging.getLogger(__name__)

SCHEMA_VERSION = "2"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    cve         TEXT PRIMARY KEY,
    num         INTEGER NOT NULL DEFAULT 0,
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
CREATE INDEX IF NOT EXISTS cves_newest   ON cves (published DESC, num DESC);
CREATE INDEX IF NOT EXISTS cves_severity ON cves (severity, published DESC, num DESC);
CREATE INDEX IF NOT EXISTS cves_score    ON cves (score);

CREATE VIRTUAL TABLE IF NOT EXISTS cve_fts USING fts5(
    description, content='cves', content_rowid='rowid', tokenize='porter unicode61'
);
CREATE TRIGGER IF NOT EXISTS cves_fts_insert AFTER INSERT ON cves BEGIN
    INSERT INTO cve_fts (rowid, description) VALUES (new.rowid, new.description);
END;
CREATE TRIGGER IF NOT EXISTS cves_fts_delete AFTER DELETE ON cves BEGIN
    INSERT INTO cve_fts (cve_fts, rowid, description) VALUES ('delete', old.rowid, old.description);
END;
CREATE TRIGGER IF NOT EXISTS cves_fts_update AFTER UPDATE OF description ON cves BEGIN
    INSERT INTO cve_fts (cve_fts, rowid, description) VALUES ('delete', old.rowid, old.description);
    INSERT INTO cve_fts (rowid, description) VALUES (new.rowid, new.description);
END;

CREATE TABLE IF NOT EXISTS products (
    cve     TEXT NOT NULL,
    vendor  TEXT NOT NULL,
    product TEXT NOT NULL,
    PRIMARY KEY (cve, vendor, product)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS products_by_name ON products (vendor, product);
CREATE TABLE IF NOT EXISTS product_names (
    vendor  TEXT NOT NULL,
    product TEXT NOT NULL,
    PRIMARY KEY (vendor, product)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS weaknesses (
    cve TEXT NOT NULL,
    cwe TEXT NOT NULL,
    PRIMARY KEY (cve, cwe)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS weaknesses_by_cwe ON weaknesses (cwe, cve);

CREATE TABLE IF NOT EXISTS kev (
    cve        TEXT PRIMARY KEY,
    added      TEXT,
    due        TEXT,
    vendor     TEXT,
    product    TEXT,
    title      TEXT,
    ransomware INTEGER
);
CREATE TABLE IF NOT EXISTS nuclei (cve TEXT PRIMARY KEY, path TEXT);
-- Proof-of-concept repositories, asked per CVE and then remembered. The
-- answer is kept even when it is "none found", so a CVE nobody has written
-- an exploit for is not asked about on every visit.
CREATE TABLE IF NOT EXISTS pocs (
    cve     TEXT PRIMARY KEY,
    found   TEXT,
    fetched TEXT
);
CREATE TABLE IF NOT EXISTS epss (
    cve        TEXT PRIMARY KEY,
    score      REAL,
    percentile REAL
);
CREATE INDEX IF NOT EXISTS epss_by_score ON epss (score);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
-- Published exploits from the curated indexes (Exploit-DB, Metasploit,
-- Vulhub), replaced source by source once a day. See exploit_index.
CREATE TABLE IF NOT EXISTS exploits (
    cve       TEXT NOT NULL,
    source    TEXT NOT NULL,
    ref       TEXT NOT NULL,
    title     TEXT,
    url       TEXT,
    raw       TEXT,
    kind      TEXT,
    rank      INTEGER,
    published TEXT,
    PRIMARY KEY (cve, source, ref)
) WITHOUT ROWID;
-- Every CVE with at least one proof-of-concept repository on GitHub.
CREATE TABLE IF NOT EXISTS poc_index (cve TEXT PRIMARY KEY) WITHOUT ROWID;
-- Where a closed-source product can be had (see vendor_lookup), per product.
CREATE TABLE IF NOT EXISTS product_info (
    vendor  TEXT NOT NULL,
    product TEXT NOT NULL,
    found   TEXT,
    PRIMARY KEY (vendor, product)
) WITHOUT ROWID;
"""

# Columns the list view needs, plus the three badges, in one query.
_LIST_COLUMNS = """
    c.cve, c.published, c.severity, c.score, c.vendor,
    substr(c.description, 1, 400) AS description,
    (k.cve IS NOT NULL) AS kev, (n.cve IS NOT NULL) AS nuclei,
    e.score AS epss_score, e.percentile AS epss_percentile,
    EXISTS (SELECT 1 FROM exploits x WHERE x.cve = c.cve) AS exploit,
    EXISTS (SELECT 1 FROM poc_index p WHERE p.cve = c.cve) AS poc
"""
_LIST_JOINS = """
    LEFT JOIN kev k ON k.cve = c.cve
    LEFT JOIN nuclei n ON n.cve = c.cve
    LEFT JOIN epss e ON e.cve = c.cve
"""

# Enough CPE matches per CVE to be useful without storing NVD's longest lists
# (some Cisco records enumerate thousands of exact versions) in full.
MAX_AFFECTED = 300
MAX_PRODUCTS = 500

_CVE_NUM = re.compile(r"^CVE-(\d{4})-(\d+)$")


def cve_num(cve: str) -> int:
    """A sort key that orders CVE-2026-151563 after CVE-2026-99999."""
    match = _CVE_NUM.match(cve)
    return int(match[1]) * 10_000_000 + int(match[2]) if match else 0


_READERS = 4
_COUNT_TTL = 120.0


class CveDb:
    """The local store. Safe to use from the server's handler threads.

    One connection writes, under a lock. Reads share a small pool: the HTTP
    server starts a thread per request, and a connection per thread would mean
    every search starting on a cold page cache.
    """

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / ".web" / "cves" / "cves.db"
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._writer = self._open()
        self._pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue()
        self._opened = 0
        self._pool_lock = threading.Lock()
        # Counts are the slow half of a big search and do not change between
        # pages, so they are remembered until the next write.
        self._generation = 0
        self._counts: dict[tuple[Any, ...], tuple[int, float, int]] = {}
        with self._lock, self._writer:
            self._migrate(self._writer)

    def _open(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=60.0, check_same_thread=False)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute("PRAGMA cache_size=-32768")  # 32 MB each
        db.execute("PRAGMA temp_store=MEMORY")
        # Reads straight from the OS page cache, shared by every connection.
        db.execute("PRAGMA mmap_size=2147483648")
        return db

    @contextlib.contextmanager
    def _reader(self) -> Iterator[sqlite3.Connection]:
        try:
            db = self._pool.get_nowait()
        except queue.Empty:
            with self._pool_lock:
                self._opened += 1
            db = self._open()
        try:
            yield db
        finally:
            if self._pool.qsize() < _READERS:
                self._pool.put(db)
            else:
                db.close()

    def _wrote(self) -> None:
        self._generation += 1

    def _migrate(self, db: sqlite3.Connection) -> None:
        """Bring an older database up to this schema without losing its data."""
        existing = {r[1] for r in db.execute("PRAGMA table_info(cves)")}
        if existing and "num" not in existing:
            db.execute("ALTER TABLE cves ADD COLUMN num INTEGER NOT NULL DEFAULT 0")
        # The nuclei table held a bare list of CVEs before it held the path to
        # each template; the next feed cycle fills the column in.
        nuclei = {r[1] for r in db.execute("PRAGMA table_info(nuclei)")}
        if nuclei and "path" not in nuclei:
            db.execute("ALTER TABLE nuclei ADD COLUMN path TEXT")
        db.executescript(SCHEMA)
        version = db.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
        if not version or version[0] != SCHEMA_VERSION:
            for (cve,) in db.execute("SELECT cve FROM cves WHERE num = 0").fetchall():
                db.execute("UPDATE cves SET num = ? WHERE cve = ?", (cve_num(cve), cve))
            # Rows written before the full-text index existed.
            db.execute("INSERT INTO cve_fts (cve_fts) VALUES ('rebuild')")
            db.execute(
                "INSERT OR IGNORE INTO product_names (vendor, product) "
                "SELECT DISTINCT vendor, product FROM products"
            )
            db.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', ?)", (SCHEMA_VERSION,)
            )

    def _connect(self) -> sqlite3.Connection:
        """The writing connection; callers hold ``self._lock`` while they write."""
        return self._writer

    def close(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self._writer.close()
        while not self._pool.empty():
            with contextlib.suppress(sqlite3.Error):
                self._pool.get_nowait().close()

    # -- writing ---------------------------------------------------------------

    def store(self, records: Iterable[dict[str, Any]]) -> int:
        """Write CVE records, replacing any older copy of the same id."""
        rows = [r for r in records if r.get("cve")]
        if not rows:
            return 0
        now = datetime.now(UTC).isoformat(timespec="seconds")
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.executemany(
                """INSERT INTO cves
                   (cve, num, published, modified, status, description, score, severity,
                    vector, vendor, weaknesses, affected, refs, osv, fetched_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(cve) DO UPDATE SET
                     num=excluded.num, published=excluded.published,
                     modified=excluded.modified, status=excluded.status,
                     description=excluded.description, score=excluded.score,
                     severity=excluded.severity, vector=excluded.vector,
                     vendor=excluded.vendor, weaknesses=excluded.weaknesses,
                     affected=excluded.affected, refs=excluded.refs,
                     fetched_at=excluded.fetched_at,
                     -- A feed refresh carries no OSV data; keep what we have.
                     osv=COALESCE(excluded.osv, cves.osv)""",
                [
                    (
                        row["cve"],
                        cve_num(row["cve"]),
                        row.get("published"),
                        row.get("modified"),
                        row.get("status"),
                        row.get("description"),
                        row.get("score"),
                        row.get("severity"),
                        row.get("vector"),
                        row.get("vendor"),
                        json.dumps(row.get("weaknesses") or []),
                        json.dumps((row.get("affected") or [])[:MAX_AFFECTED]),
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
            pairs = [
                (row["cve"], vendor, product)
                for row in rows
                for vendor, product in _products_of(row)
            ]
            db.executemany(
                "INSERT OR IGNORE INTO products (cve, vendor, product) VALUES (?,?,?)", pairs
            )
            db.executemany(
                "INSERT OR IGNORE INTO product_names (vendor, product) VALUES (?,?)",
                {(vendor, product) for _, vendor, product in pairs},
            )
            db.executemany(
                "INSERT OR IGNORE INTO weaknesses (cve, cwe) VALUES (?,?)",
                [(row["cve"], cwe) for row in rows for cwe in row.get("weaknesses") or []],
            )
        return len(rows)

    def forget(self, cves: Iterable[str]) -> None:
        """Drop CVEs NVD has since rejected."""
        ids = [(c,) for c in cves]
        self._wrote()
        db = self._connect()
        with self._lock, db:
            for table in ("cves", "products", "weaknesses"):
                db.executemany(f"DELETE FROM {table} WHERE cve = ?", ids)  # noqa: S608

    def store_osv(self, cve: str, osv: dict[str, Any]) -> None:
        """Remember what OSV said, including that it had nothing."""
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.execute("UPDATE cves SET osv = ? WHERE cve = ?", (json.dumps(osv), cve))

    def store_kev(self, entries: Iterable[dict[str, Any]]) -> int:
        rows = [e for e in entries if e.get("cve")]
        self._wrote()
        db = self._connect()
        with self._lock, db:
            # Replaced, not appended: CISA does withdraw entries, and a stale
            # row would claim something is still being exploited.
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

    def store_nuclei(self, cves: Iterable[str] | Mapping[str, str]) -> int:
        """The CVEs nuclei ships a template for, and where each template is.

        A plain iterable still works (the path is then unknown): the feed used
        to hand over a bare set, and an old cache may still hold one.
        """
        paths = dict(cves) if isinstance(cves, Mapping) else {str(c): "" for c in cves}
        rows = sorted(
            {str(cve).upper(): str(path or "") for cve, path in paths.items() if cve}.items()
        )
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.execute("DELETE FROM nuclei")
            db.executemany("INSERT OR IGNORE INTO nuclei (cve, path) VALUES (?, ?)", rows)
        return len(rows)

    def nuclei_path(self, cve: str) -> str | None:
        """Where the template for this CVE lives, or None if there is none.

        An empty string means "there is a template but this database was
        written before the path was kept"; the caller still gets a truthy
        answer from :meth:`has_nuclei`.
        """
        db = self._connect()
        with self._lock:
            found = db.execute("SELECT path FROM nuclei WHERE cve = ?", (cve,)).fetchone()
        return str(found[0] or "") if found else None

    def pocs_for(self, cve: str) -> dict[str, Any] | None:
        """What was found last time proof-of-concept repos were looked for."""
        db = self._connect()
        with self._lock:
            found = db.execute(
                "SELECT found, fetched FROM pocs WHERE cve = ?", (cve,)
            ).fetchone()
        if not found:
            return None
        try:
            held = json.loads(found[0] or "[]")
        except ValueError:
            return None
        if isinstance(held, dict):
            # What exploit_index.lookup answers: repositories, files and notes.
            return {**held, "fetched": found[1] or ""}
        # An answer from before there was more than one source: shown, but
        # asked again at once (version 1 is always stale).
        return {"repos": held if isinstance(held, list) else [], "files": [], "notes": [],
                "v": 1, "fetched": found[1] or ""}  # fmt: skip

    def store_pocs(
        self, cve: str, repos: list[dict[str, Any]] | dict[str, Any], *, when: str
    ) -> None:
        found = repos if isinstance(repos, dict) else {"repos": repos, "files": [], "notes": []}
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.execute(
                "INSERT OR REPLACE INTO pocs (cve, found, fetched) VALUES (?, ?, ?)",
                (cve, json.dumps({**found, "v": 2}), when),
            )

    def replace_exploits(self, source: str, rows: list[dict[str, Any]]) -> int:
        """Swap in one curated index's rows (see exploit_index)."""
        fields = ("cve", "source", "ref", "title", "url", "raw", "kind", "rank", "published")
        values = [tuple(row.get(f) for f in fields) for row in rows if row.get("source") == source]
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.execute("DELETE FROM exploits WHERE source = ?", (source,))
            db.executemany(
                "INSERT OR REPLACE INTO exploits (cve, source, ref, title, url, raw, kind, rank, "
                "published) VALUES (?,?,?,?,?,?,?,?,?)",
                values,
            )
        return len(values)

    def exploits_for(self, cve: str) -> list[dict[str, Any]]:
        with self._reader() as db:
            rows = db.execute(
                "SELECT source, ref, title, url, raw, kind, rank, published FROM exploits "
                "WHERE cve = ?",
                (cve,),
            ).fetchall()
        return [dict(row) for row in rows]

    def replace_poc_index(self, cves: Iterable[str]) -> int:
        rows = sorted({(str(c).upper(),) for c in cves})
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.execute("DELETE FROM poc_index")
            db.executemany("INSERT OR IGNORE INTO poc_index (cve) VALUES (?)", rows)
        return len(rows)

    def in_poc_index(self, cve: str) -> bool:
        with self._reader() as db:
            found = db.execute("SELECT 1 FROM poc_index WHERE cve = ?", (cve,)).fetchone()
        return found is not None

    def product_info(self, vendor: str, product: str) -> dict[str, Any] | None:
        with self._reader() as db:
            row = db.execute(
                "SELECT found FROM product_info WHERE vendor = ? AND product = ?", (vendor, product)
            ).fetchone()
        if not row:
            return None
        try:
            found = json.loads(row[0] or "{}")
        except ValueError:
            return None
        return found if isinstance(found, dict) else None

    def store_product_info(self, vendor: str, product: str, found: dict[str, Any]) -> None:
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.execute(
                "INSERT OR REPLACE INTO product_info (vendor, product, found) VALUES (?, ?, ?)",
                (vendor, product, json.dumps(found)),
            )

    def store_epss(self, scores: dict[str, dict[str, float]]) -> int:
        """Add or update a handful of scores."""
        if not scores:
            return 0
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.executemany(
                "INSERT OR REPLACE INTO epss (cve, score, percentile) VALUES (?,?,?)",
                [(c, v["score"], v["percentile"]) for c, v in scores.items()],
            )
        return len(scores)

    def replace_epss(self, rows: list[tuple[str, float, float]]) -> int:
        """Swap in a whole day's scores at once."""
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.execute("DELETE FROM epss")
            db.executemany(
                "INSERT OR REPLACE INTO epss (cve, score, percentile) VALUES (?,?,?)", rows
            )
        return len(rows)

    def mark(self, key: str, value: str) -> None:
        self._wrote()
        db = self._connect()
        with self._lock, db:
            db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?,?)", (key, value))

    def marked(self, key: str) -> str:
        with self._reader() as db:
            row = db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else ""

    # -- reading ---------------------------------------------------------------

    def get(self, cve: str) -> dict[str, Any] | None:
        with self._reader() as db:
            row = db.execute("SELECT * FROM cves WHERE cve = ?", (cve,)).fetchone()
        return _record(row) if row else None

    def kev_entry(self, cve: str) -> dict[str, Any] | None:
        with self._reader() as db:
            row = db.execute("SELECT * FROM kev WHERE cve = ?", (cve,)).fetchone()
        if not row:
            return None
        entry = dict(row)
        entry["ransomware"] = bool(entry["ransomware"])
        return entry

    def has_nuclei(self, cve: str) -> bool:
        with self._reader() as db:
            found = db.execute("SELECT 1 FROM nuclei WHERE cve = ?", (cve,)).fetchone()
        return found is not None

    def epss_for(self, cves: list[str]) -> dict[str, dict[str, float]]:
        if not cves:
            return {}
        marks = ",".join("?" * len(cves))
        with self._reader() as db:
            rows = db.execute(
                f"SELECT cve, score, percentile FROM epss WHERE cve IN ({marks})",  # noqa: S608
                cves,
            ).fetchall()
        return {r["cve"]: {"score": r["score"], "percentile": r["percentile"]} for r in rows}

    def counts(self) -> dict[str, int]:
        with self._reader() as db:
            return {
                name: self._count(db, name, "", []) for name in ("cves", "kev", "nuclei", "epss")
            }

    def _count(self, db: sqlite3.Connection, table: str, clause: str, args: list[Any]) -> int:
        key = (table, clause, *args)
        hit = self._counts.get(key)
        now = time.monotonic()
        if hit and hit[0] == self._generation and now - hit[1] < _COUNT_TTL:
            return hit[2]
        alias = " c" if table == "cves" else ""
        sql = f"SELECT COUNT(*) FROM {table}{alias} {clause}"  # noqa: S608 - fixed names
        total = int(db.execute(sql, args).fetchone()[0])
        if len(self._counts) > 512:
            self._counts.clear()
        self._counts[key] = (self._generation, now, total)
        return total

    def search(self, where: Where, *, start: int = 0, size: int = 40) -> dict[str, Any]:
        """Filter the whole corpus, newest first. Every clause is optional."""
        clause, args = where.build()
        size, start = max(size, 1), max(start, 0)
        with self._reader() as db:
            if where.version and (where.product or where.vendor):
                return self._search_versions(db, where, clause, args, start, size)

            total = self._count(db, "cves", clause, args)
            if start >= total:
                return {"total": total, "rows": []}
            limit = min(size, total - start)
            # Past the middle, read from the oldest end: OFFSET walks every row
            # it skips, so the last page of everything would otherwise cost a
            # walk across the whole table.
            backwards = start > total // 2
            offset = total - start - limit if backwards else start
            order = "ASC" if backwards else "DESC"
            corpus = self._count(db, "cves", "", [])
            # Two ways to fill a page. Walk the newest-first index testing each
            # row, which visits about this many rows before the page is full;
            # or collect every match and sort them, which costs about `total`.
            # Dense filters (a CWE, a common word) walk; sparse ones (KEV,
            # one product) sort. Either costs roughly the same per row.
            walk = (offset + limit) * corpus / max(total, 1)
            hint = "INDEXED BY cves_newest" if not clause or walk < total else ""
            rows = db.execute(
                f"SELECT {_LIST_COLUMNS} FROM cves c {hint} {_LIST_JOINS} {clause} "  # noqa: S608
                f"ORDER BY c.published {order}, c.num {order} LIMIT ? OFFSET ?",
                [*args, limit, offset],
            ).fetchall()
        found = [_list_row(row) for row in rows]
        if backwards:
            found.reverse()
        return {"total": total, "rows": found}

    def _search_versions(
        self,
        db: sqlite3.Connection,
        where: Where,
        clause: str,
        args: list[Any],
        start: int,
        size: int,
    ) -> dict[str, Any]:
        # Version ranges are text like ">= 2.0 < 2.3.1": compare them here,
        # over the product-narrowed candidates.
        candidates = db.execute(
            f"SELECT c.cve, c.affected FROM cves c {clause} "  # noqa: S608
            "ORDER BY c.published DESC, c.num DESC",
            args,
        ).fetchall()
        hits = [
            row["cve"] for row in candidates if where.covers(json.loads(row["affected"] or "[]"))
        ]
        page = hits[start : start + size]
        if not page:
            return {"total": len(hits), "rows": []}
        marks = ",".join("?" * len(page))
        rows = db.execute(
            f"SELECT {_LIST_COLUMNS} FROM cves c {_LIST_JOINS} "  # noqa: S608
            f"WHERE c.cve IN ({marks})",
            page,
        ).fetchall()
        by_id = {row["cve"]: _list_row(row) for row in rows}
        return {"total": len(hits), "rows": [by_id[c] for c in page if c in by_id]}

    def product_suggestions(self, text: str, limit: int = 12) -> list[dict[str, str]]:
        """Product names for the filter's suggestions."""
        term = f"%{_name(text)}%"
        with self._reader() as db:
            rows = db.execute(
                "SELECT vendor, product FROM product_names WHERE product LIKE ? LIMIT ?",
                (term, limit),
            ).fetchall()
        return [dict(r) for r in rows]


class Where:
    """The filter clauses, built once and used for both the count and the page.

    Every value the caller supplies is bound through a placeholder; only fixed
    SQL fragments are ever put together as text.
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
        kev: bool = False,
        ransomware: bool = False,
        nuclei: bool = False,
        exploit: bool = False,
        since: str = "",
        min_score: float = 0.0,
        min_epss: float = 0.0,
    ) -> None:
        self.exploit = bool(exploit)
        self.text = " ".join(str(text or "").split())
        self.vendor = _name(vendor)
        self.product = _name(product)
        self.version = str(version or "").strip()[:40]
        self.severity = str(severity or "").strip().lower()
        self.cwe = str(cwe or "").strip().upper()
        self.kev = bool(kev)
        self.ransomware = bool(ransomware)
        self.nuclei = bool(nuclei)
        self.since = str(since or "").strip()[:10]
        self.min_score = float(min_score or 0.0)
        self.min_epss = float(min_epss or 0.0)

    def build(self) -> tuple[str, list[Any]]:  # noqa: PLR0912 - one branch per filter
        clauses: list[str] = []
        args: list[Any] = []

        text = self.text
        if re.fullmatch(r"(?i)cve-\d{4}-\d{4,7}", text):
            clauses.append("c.cve = ?")
            args.append(text.upper())
            text = ""
        elif re.fullmatch(r"(?i)cve-[\d-]*", text):
            # A partial id: "CVE-2021-44" lists everything it could be.
            # GLOB, not LIKE: it is case-sensitive, so it can use the key.
            clauses.append("c.cve GLOB ?")
            args.append(text.upper() + "*")
            text = ""
        if query := _fts_query(text):
            clauses.append("c.rowid IN (SELECT rowid FROM cve_fts WHERE cve_fts MATCH ?)")
            args.append(query)

        if self.product or self.vendor:
            names, name_args = [], []
            if self.product:
                names.append("product LIKE ?")
                name_args.append(f"%{self.product}%")
            if self.vendor:
                names.append("vendor LIKE ?")
                name_args.append(f"%{self.vendor}%")
            # ``names`` holds only the literal fragments above; the values are bound.
            # Match the name against the small table of distinct names, then
            # join to the CVEs: a LIKE straight over 1.4 million rows is not.
            matching = " AND ".join(f"n.{n}" for n in names)
            clauses.append(
                # CROSS JOIN fixes the order: names first, then their CVEs.
                "c.cve IN (SELECT p.cve FROM product_names n CROSS JOIN products p "  # noqa: S608
                "ON p.vendor = n.vendor AND p.product = n.product "
                f"WHERE {matching})"
            )
            args.extend(name_args)
        if self.cwe:
            clauses.append("c.cve IN (SELECT cve FROM weaknesses WHERE cwe = ?)")
            args.append(self.cwe)
        if self.ransomware:
            clauses.append("c.cve IN (SELECT cve FROM kev WHERE ransomware = 1)")
        elif self.kev:
            clauses.append("c.cve IN (SELECT cve FROM kev)")
        if self.nuclei:
            clauses.append("c.cve IN (SELECT cve FROM nuclei)")
        if self.exploit:
            clauses.append(
                "c.cve IN (SELECT cve FROM exploits UNION SELECT cve FROM poc_index)"
            )
        if self.min_epss > 0:
            clauses.append("c.cve IN (SELECT cve FROM epss WHERE score >= ?)")
            args.append(self.min_epss)
        if self.severity:
            clauses.append("c.severity = ?")
            args.append(self.severity)
        if self.min_score > 0:
            clauses.append("c.score >= ?")
            args.append(self.min_score)
        if self.since:
            clauses.append("c.published >= ?")
            args.append(self.since)

        return ("WHERE " + " AND ".join(clauses) if clauses else ""), args

    def covers(self, affected: list[dict[str, str]]) -> bool:
        """Whether any affected range of the filtered product includes the version."""
        for entry in affected:
            if self.product and self.product not in _name(str(entry.get("product", ""))):
                continue
            if self.vendor and self.vendor not in _name(str(entry.get("vendor", ""))):
                continue
            if version_in(self.version, str(entry.get("versions") or "")):
                return True
        return False


@functools.lru_cache(maxsize=65536)
def _name(raw: Any) -> str:
    """A vendor or product name as stored: lower case, spaces for underscores."""
    text = str(raw or "").lower().replace("_", " ")
    return " ".join(re.sub(r"[^a-z0-9.\-+ ]", " ", text).split())[:64]


def _fts_query(text: str) -> str:
    """Free text as an FTS5 query: every word must appear.

    The last word is matched as a prefix, so results follow typing ("deseri"
    finds deserialization); the others are whole words, which keeps a query
    like "sql injection" from also matching every "sqlite".
    """
    words = re.findall(r"[A-Za-z0-9]+", text)[:12]
    if not words:
        return ""
    *head, last = words
    tail = f'"{last}"*' if len(last) >= 3 else f'"{last}"'
    return " ".join([*(f'"{w}"' for w in head), tail])


def _products_of(row: dict[str, Any]) -> list[tuple[str, str]]:
    raw = row.get("products")
    if raw is None:
        raw = [(a.get("vendor", ""), a.get("product", "")) for a in row.get("affected") or []]
    seen: dict[tuple[str, str], None] = {}
    for vendor, product in raw:
        if product:
            seen[(_name(vendor), _name(product))] = None
    return list(seen)[:MAX_PRODUCTS]


# -- versions ------------------------------------------------------------------------

_VERSION_PART = re.compile(r"\d+|[a-z]+")


@functools.lru_cache(maxsize=65536)
def _vkey(version: str) -> tuple[tuple[int, int | str], ...]:
    """A comparable key: 2.10 sorts after 2.9, and 2.0-beta9 before 2.0."""
    # Pre-release words sort below any number in the same position.
    return tuple(
        (1, int(token)) if token.isdigit() else (0, token)
        for token in _VERSION_PART.findall(version.lower())
    )


def _cmp(a: str, b: str) -> int:
    ka, kb = _vkey(a), _vkey(b)
    width = max(len(ka), len(kb))
    pad: tuple[int, int | str] = (1, 0)
    ka = ka + (pad,) * (width - len(ka))
    kb = kb + (pad,) * (width - len(kb))
    return (ka > kb) - (ka < kb)


@functools.lru_cache(maxsize=262144)
def version_in(version: str, bounds: str) -> bool:
    """Whether ``version`` falls inside a range as the tracker renders it.

    ``bounds`` is one of: "all versions", an exact version, or one or two of
    ">= x", "> x", "<= y", "< y". NVD's "-" (not applicable) never matches.
    """
    version, bounds = version.strip(), bounds.strip()
    if not version or not bounds or bounds == "-":
        return False
    if bounds == "all versions":
        return True
    tokens = bounds.split()
    if len(tokens) == 1:
        return _cmp(version, tokens[0]) == 0
    ok = True
    for op, value in zip(tokens[0::2], tokens[1::2], strict=False):
        c = _cmp(version, value)
        ok &= {">=": c >= 0, ">": c > 0, "<=": c <= 0, "<": c < 0}.get(op, False)
    return ok


# -- rows ----------------------------------------------------------------------------


def _record(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data.pop("num", None)
    data["weaknesses"] = json.loads(data.get("weaknesses") or "[]")
    data["affected"] = json.loads(data.get("affected") or "[]")
    data["references"] = json.loads(data.pop("refs", None) or "[]")
    data["osv"] = json.loads(data["osv"]) if data.get("osv") else None
    return data


def _list_row(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    score = data.pop("epss_score", None)
    percentile = data.pop("epss_percentile", None)
    data["epss"] = {"score": score, "percentile": percentile} if score is not None else None
    data["kev"] = bool(data["kev"])
    data["nuclei"] = bool(data["nuclei"])
    data["exploit"] = bool(data.get("exploit"))
    data["poc"] = bool(data.get("poc"))
    return data
