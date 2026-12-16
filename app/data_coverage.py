"""Queryable data-coverage index for NVD and Exploit-DB (decision D1).

Decision D1 closes the two data-coverage sources on a built, validated index
rather than on the catalogue's ~486k human reads.  This module owns that index: one SQLite
file with an FTS5 table per source, a builder for each source, a search
surface, and a deterministic validation sample.

The NVD rows come from the official API 2.0 through ``app.nvd_feed`` (key,
pacing, 50/30s window, two-hour floor and lock all stay there).  The
Exploit-DB rows are read from the local ``searchsploit`` CSV copies, which is
the same data the binary searches; both CSVs are included, so the measured
index holds 46,990 exploits + 1,065 shellcodes = 48,055 rows.

Nothing here executes, generates or converts a row into a check.  A row is
searchable metadata: id, prose, severity/date, CPE or codes.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
from pathlib import Path
from typing import Callable, Iterable

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "data" / "coverage" / "coverage.db"
EDB_DIR = Path("/usr/share/exploitdb")
EDB_FILES = (("exploits", EDB_DIR / "files_exploits.csv"),
             ("shellcodes", EDB_DIR / "files_shellcodes.csv"))
PAGE_SIZE = 2000
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
CURL = "curl"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);
CREATE TABLE IF NOT EXISTS nvd (
  id TEXT PRIMARY KEY,
  description TEXT NOT NULL,
  published TEXT,
  last_modified TEXT,
  severity TEXT,
  cvss REAL,
  cpe TEXT,
  references_json TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS nvd_fts USING fts5(
  id UNINDEXED, description, cpe, tokenize='porter unicode61'
);
CREATE TABLE IF NOT EXISTS exploits (
  uid TEXT PRIMARY KEY,
  id INTEGER NOT NULL,
  source TEXT NOT NULL,
  title TEXT NOT NULL,
  date_published TEXT,
  author TEXT,
  kind TEXT,
  platform TEXT,
  path TEXT,
  codes TEXT,
  tags TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS exploits_fts USING fts5(
  uid UNINDEXED, title, codes, tags, platform,
  tokenize='porter unicode61'
);
"""


def connect(path: str | Path = DEFAULT_DB) -> sqlite3.Connection:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(target)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.executescript(SCHEMA)
    return db


def _text(value) -> str:
    return " ".join(str(value or "").split())


def _english_description(cve: dict) -> str:
    descriptions = cve.get("descriptions") or []
    for item in descriptions:
        if str(item.get("lang") or "").lower() == "en":
            return _text(item.get("value"))
    return _text(descriptions[0].get("value")) if descriptions else ""


def _metric(cve: dict) -> tuple[str, float | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key) or []
        if not items:
            continue
        data = items[0].get("cvssData") or {}
        severity = data.get("baseSeverity") or items[0].get("baseSeverity")
        score = data.get("baseScore")
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None
        return (str(severity or ""), score)
    return ("", None)


def _cpe(cve: dict) -> str:
    values: list[str] = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria")
                if criteria:
                    values.append(str(criteria))
    return " ".join(values)


def _weakness(cve: dict) -> str:
    values: list[str] = []
    for item in cve.get("weaknesses") or []:
        for description in item.get("description") or []:
            value = description.get("value")
            if value:
                values.append(str(value))
    return " ".join(dict.fromkeys(values))


def _references(cve: dict) -> str:
    urls = [str(ref.get("url")) for ref in cve.get("references") or []
            if ref.get("url")]
    return json.dumps(urls[:20], ensure_ascii=False)


def _cve_row(item: dict) -> tuple:
    cve = item.get("cve") or {}
    cve_id = _text(cve.get("id")).upper()
    severity, score = _metric(cve)
    return (cve_id, _english_description(cve), _text(cve.get("published")),
            _text(cve.get("lastModified")), severity, score, _cpe(cve),
            _references(cve))


def _curl_config(headers: dict) -> str:
    """Curl ``-K`` config, so an API key never appears in argv."""
    lines = []
    for key, value in headers.items():
        safe = str(value).replace("\\", "\\\\").replace('"', '\\"')
        safe = " ".join(safe.splitlines())
        lines.append(f'header = "{key}: {safe}"')
    return "\n".join(lines) + "\n"


def curl_transport(url: str, headers: dict, timeout: int) -> dict:
    """NVD transport via curl, for pages where urllib stalls.

    The request still comes from ``NvdClient``, so the key, 6 s pacing, 50/30s
    window and file lock are unchanged.  Only the HTTP exchange moves to curl;
    the key is written to a 0600 config file and never to the command line.
    """
    handle, name = tempfile.mkstemp(prefix="udjat-curl-", suffix=".conf")
    os.close(handle)
    config = Path(name)
    try:
        config.write_text(_curl_config(headers), encoding="utf-8")
        os.chmod(config, 0o600)
        proc = subprocess.run(
            [CURL, "-sS", "-m", str(max(1, int(timeout))), "-K", str(config),
             "-w", "\n%{http_code}", url],
            capture_output=True, check=False)
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", "replace").strip()
            raise OSError(detail or f"curl exited {proc.returncode}")
        body, _, status = proc.stdout.rpartition(b"\n")
        code = int(status or b"0")
        if code >= 400:
            raise urllib.error.HTTPError(url, code, f"HTTP {code}", None, None)
        return json.loads(body.decode("utf-8", "replace"))
    finally:
        config.unlink(missing_ok=True)


def build_fts(db: sqlite3.Connection, *, optimize: bool = True) -> int:
    """Rebuild the NVD FTS table from the canonical rows."""
    db.execute("DELETE FROM nvd_fts")
    db.execute("INSERT INTO nvd_fts(id, description, cpe) "
               "SELECT id, description, cpe FROM nvd")
    db.commit()
    if optimize:
        db.execute("INSERT INTO nvd_fts(nvd_fts) VALUES('optimize')")
        db.commit()
    return db.execute("SELECT COUNT(*) FROM nvd_fts").fetchone()[0]


def rebuild_fts_local(path: str | Path = DEFAULT_DB, *,
                      workdir: str | Path | None = None,
                      optimize: bool = True) -> dict:
    """Build FTS on a local copy, then atomically replace the database.

    A database on a shared folder makes SQLite's FTS writes crawl; the copy is
    built on local disk and copied back in one step.  The caller must not run
    another writer while this replaces the file.
    """
    path = Path(path)
    with tempfile.TemporaryDirectory(dir=workdir) as folder:
        copy = Path(folder) / "coverage.db"
        source = sqlite3.connect(path)
        target = sqlite3.connect(copy)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        local = sqlite3.connect(copy)
        local.row_factory = sqlite3.Row
        try:
            rows = build_fts(local, optimize=optimize)
        finally:
            local.close()
        staged = path.with_name(path.name + ".fts-new")
        try:
            shutil.copy2(copy, staged)
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)
    return {"path": str(path), "fts_rows": rows}


def build_nvd(db: sqlite3.Connection, client=None, *,
              page_size: int = PAGE_SIZE, max_pages: int | None = None,
              resume: bool = False, transport: Callable | None = curl_transport,
              progress: Callable[[str], None] | None = None) -> dict:
    """Load the full NVD corpus through the official API, page by page.

    A transport timeout must not throw away 20 minutes of pages: with
    ``resume=True`` the build starts at the number of rows already stored and
    keeps the two-hour/one-key rules in ``nvd_feed``.  The API returns CVE ids
    in a stable order, so the stored count is the next ``startIndex``.
    """
    if client is None:
        from app import nvd_feed
        client = nvd_feed.client()
        if transport is not None:
            client.transport = transport
    progress = progress or (lambda line: None)
    if resume:
        start = db.execute("SELECT COUNT(*) FROM nvd").fetchone()[0]
        progress(f"nvd resume at {start}")
    else:
        db.execute("DELETE FROM nvd")
        db.execute("DELETE FROM nvd_fts")
        db.commit()
        start = 0
    pages = 0
    total = None
    inserted = start
    while True:
        payload = None
        for attempt in range(4):
            try:
                payload = client.get({"resultsPerPage": page_size,
                                      "startIndex": start})
                break
            except Exception as exc:  # noqa: BLE001 - transport retry
                if attempt == 3:
                    _meta(db, nvd_next_index=start)
                    progress(f"nvd stopped at {start}: {exc}")
                    raise
                wait = 10 * (attempt + 1)
                progress(f"nvd retry {attempt + 1} at {start} after {wait}s: {exc}")
                time.sleep(wait)
        if payload is None:
            raise RuntimeError("NVD page could not be fetched")
        total = int(payload.get("totalResults") or 0)
        items = payload.get("vulnerabilities") or []
        rows = [_cve_row(item) for item in items]
        rows = [row for row in rows if row[0] and row[1]]
        db.executemany(
            "INSERT OR REPLACE INTO nvd(id, description, published, last_modified,"
            " severity, cvss, cpe, references_json) VALUES (?,?,?,?,?,?,?,?)", rows)
        db.commit()
        inserted = start + len(rows)
        pages += 1
        start += len(items)
        _meta(db, nvd_next_index=start)
        progress(f"nvd page {pages}: {inserted}/{total} rows")
        if not items or start >= total:
            break
        if max_pages and pages >= max_pages:
            progress(f"nvd stopped at the page cap ({max_pages})")
            break
    fts_rows = build_fts(db)
    result = {"source": "nvd", "rows": inserted, "total_results": total,
              "pages": pages, "fts_rows": fts_rows,
              "capped": bool(max_pages and pages >= max_pages)}
    _meta(db, nvd_rows=inserted, nvd_total=total, nvd_pages=pages,
          nvd_next_index=0)
    return result


def _edb_row(row: dict, source: str, seq: int) -> tuple | None:
    raw_id = str(row.get("id") or "").strip()
    title = _text(row.get("description"))
    if not raw_id.isdigit() or not title:
        return None
    # One Exploit-DB id can name several files (472 such rows in the CSV), so
    # the primary key is the row's position, not the id.
    return (f"{source}:{seq}", int(raw_id), source, title,
            _text(row.get("date_published")),
            _text(row.get("author")), _text(row.get("type")),
            _text(row.get("platform")), _text(row.get("file")),
            _text(row.get("codes")), _text(row.get("tags")))


def build_edb(db: sqlite3.Connection, files: Iterable[tuple[str, Path]] = EDB_FILES,
              progress: Callable[[str], None] | None = None) -> dict:
    """Load the local searchsploit CSV copies (exploits + shellcodes)."""
    progress = progress or (lambda line: None)
    db.execute("DELETE FROM exploits")
    db.execute("DELETE FROM exploits_fts")
    db.commit()
    inserted = 0
    per_source: dict[str, int] = {}
    for source, path in files:
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"searchsploit CSV not found: {path}")
        count = 0
        with path.open("r", encoding="utf-8", newline="") as handle:
            for seq, row in enumerate(csv.DictReader(handle), 1):
                values = _edb_row(row, source, seq)
                if values is None:
                    continue
                db.execute(
                    "INSERT OR REPLACE INTO exploits(uid, id, source, title,"
                    " date_published, author, kind, platform, path, codes, tags)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?)", values)
                count += 1
        db.commit()
        per_source[source] = count
        inserted += count
        progress(f"edb {source}: {count} rows")
    db.execute("INSERT INTO exploits_fts(uid, title, codes, tags, platform) "
               "SELECT uid, title, codes, tags, platform FROM exploits")
    db.commit()
    result = {"source": "exploit-db", "rows": inserted,
              "per_source": per_source}
    _meta(db, edb_rows=inserted, edb_exploits=per_source.get("exploits", 0),
          edb_shellcodes=per_source.get("shellcodes", 0))
    return result


def _meta(db: sqlite3.Connection, **values) -> None:
    for key, value in values.items():
        db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                   (key, str(value)))
    db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('built_at', ?)",
               (_now(),))
    db.commit()


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fts_query(query: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9][A-Za-z0-9_.:-]{1,}", query or "")
    tokens = [token for token in tokens if token.lower() not in
              ("and", "or", "not", "near")]
    if not tokens:
        return ""
    return " AND ".join('"' + token.replace('"', '""') + '"'
                        for token in tokens[:8])


def search(db: sqlite3.Connection, query: str, *, source: str = "all",
           limit: int = 20) -> list[dict]:
    """Search the index.  A query is prose, a CVE id, a platform or a code."""
    limit = max(1, min(int(limit), 200))
    results: list[dict] = []
    if source in ("all", "nvd"):
        seen: set[str] = set()
        # A CVE id is an exact identifier; FTS5's tokenizer splits the hyphens
        # into a phrase, which misses some stems, so the id is looked up first.
        exact = query.strip().upper()
        if CVE_RE.match(exact):
            row = db.execute(
                "SELECT id, description, severity, cvss, published, cpe"
                " FROM nvd WHERE id = ?", (exact,)).fetchone()
            if row is not None:
                results.append({"source": "nvd", "id": row["id"],
                                "title": row["description"][:240],
                                "severity": row["severity"], "cvss": row["cvss"],
                                "date": row["published"], "cpe": row["cpe"][:240]})
                seen.add(row["id"])
        match = _fts_query(query)
        if match:
            try:
                rows = db.execute(
                    "SELECT n.id, n.description, n.severity, n.cvss, n.published,"
                    " n.cpe FROM nvd_fts f JOIN nvd n ON n.id = f.id"
                    " WHERE nvd_fts MATCH ? ORDER BY rank LIMIT ?",
                    (match, limit)).fetchall()
            except sqlite3.OperationalError:
                rows = []
            for row in rows:
                if row["id"] in seen:
                    continue
                results.append({"source": "nvd", "id": row["id"],
                                "title": row["description"][:240],
                                "severity": row["severity"], "cvss": row["cvss"],
                                "date": row["published"], "cpe": row["cpe"][:240]})
    if source in ("all", "exploit-db"):
        like = f"%{query.strip()}%"
        rows = db.execute(
            "SELECT uid, id, source, title, date_published, platform, path, codes"
            " FROM exploits WHERE title LIKE ? OR codes LIKE ? OR tags LIKE ?"
            " OR platform LIKE ? ORDER BY date_published DESC, id DESC LIMIT ?",
            (like, like, like, like, limit)).fetchall()
        for row in rows:
            results.append({"source": f"exploit-db:{row['source']}",
                            "uid": row["uid"], "id": row["id"],
                            "title": row["title"],
                            "date": row["date_published"],
                            "platform": row["platform"], "path": row["path"],
                            "codes": row["codes"]})
    return results[:limit]


def status(db: sqlite3.Connection | None = None, path: str | Path = DEFAULT_DB) -> dict:
    own = db is None
    db = db or connect(path)
    try:
        meta = {row["key"]: row["value"] for row in
                db.execute("SELECT key, value FROM meta")}
        nvd = db.execute("SELECT COUNT(*) FROM nvd").fetchone()[0]
        edb = db.execute("SELECT COUNT(*) FROM exploits").fetchone()[0]
        return {"db": str(path), "bytes": Path(path).stat().st_size
                if Path(path).exists() else 0,
                "nvd_rows": nvd, "exploit_rows": edb, "total_rows": nvd + edb,
                "meta": meta}
    finally:
        if own:
            db.close()


def validate(db: sqlite3.Connection | None = None, *, sample: int = 500,
             path: str | Path = DEFAULT_DB) -> dict:
    """Deterministic cross-check of the index against its own source fields.

    The sample is spread across each table by rowid; every sampled row must
    have its required fields and must be reachable through the same search
    surface a scan uses (NVD by CVE id, Exploit-DB by title).
    """
    own = db is None
    db = db or connect(path)
    try:
        nvd_total = db.execute("SELECT COUNT(*) FROM nvd").fetchone()[0]
        edb_total = db.execute("SELECT COUNT(*) FROM exploits").fetchone()[0]
        grand = nvd_total + edb_total
        if not grand:
            return {"checked": 0, "passed": 0, "failures": ["index is empty"],
                    "nvd_total": 0, "exploit_total": 0, "sample": sample}
        nvd_sample = min(nvd_total, round(sample * nvd_total / grand))
        edb_sample = min(edb_total, sample - nvd_sample)
        failures: list[str] = []
        checked = 0
        passed = 0

        def check(rows, kind):
            nonlocal checked, passed
            for row in rows:
                checked += 1
                problem = ""
                if kind == "nvd":
                    cve_id = row["id"]
                    if not CVE_RE.match(cve_id or ""):
                        problem = f"bad id {cve_id!r}"
                    elif len(row["description"] or "") < 20:
                        problem = f"{cve_id}: description too short"
                    elif not row["published"]:
                        problem = f"{cve_id}: no published date"
                    else:
                        found = {hit["id"] for hit in search(
                            db, cve_id, source="nvd", limit=5)}
                        if cve_id not in found:
                            problem = f"{cve_id}: not found by its own id"
                else:
                    if not str(row["title"] or "").strip():
                        problem = f"EDB {row['uid']}: empty title"
                    elif not str(row["path"] or "").strip():
                        problem = f"EDB {row['uid']}: empty path"
                    else:
                        found = {str(hit.get("uid")) for hit in search(
                            db, str(row["title"])[:80], source="exploit-db", limit=5)}
                        if str(row["uid"]) not in found:
                            problem = f"EDB {row['uid']}: not found by its title"
                if problem:
                    failures.append(problem)
                else:
                    passed += 1

        if nvd_sample:
            step = max(1, nvd_total // nvd_sample)
            check(db.execute(
                "SELECT id, description, published FROM nvd"
                " WHERE rowid % ? = 0 LIMIT ?", (step, nvd_sample)).fetchall(), "nvd")
        if edb_sample:
            step = max(1, edb_total // edb_sample)
            check(db.execute(
                "SELECT uid, id, title, path FROM exploits"
                " WHERE rowid % ? = 0 LIMIT ?", (step, edb_sample)).fetchall(), "edb")
        return {"checked": checked, "passed": passed,
                "failed": len(failures), "failures": failures[:20],
                "nvd_total": nvd_total, "exploit_total": edb_total,
                "nvd_sample": nvd_sample, "exploit_sample": edb_sample,
                "sample": sample}
    finally:
        if own:
            db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "status", "search", "validate",
                                           "fts"))
    parser.add_argument("query", nargs="?")
    parser.add_argument("--source", choices=("all", "nvd", "edb"),
                        default="all")
    parser.add_argument("--db", default=str(DEFAULT_DB))
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--sample", type=int, default=500)
    parser.add_argument("--page-size", type=int, default=PAGE_SIZE)
    parser.add_argument("--max-pages", type=int)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    db = connect(args.db)
    try:
        if args.action == "build":
            out = {}
            if args.source in ("all", "edb"):
                out["edb"] = build_edb(db, progress=print)
            if args.source in ("all", "nvd"):
                out["nvd"] = build_nvd(db, page_size=args.page_size,
                                       max_pages=args.max_pages,
                                       resume=args.resume, progress=print)
            print(json.dumps(out, indent=2))
        elif args.action == "status":
            print(json.dumps(status(db, args.db), indent=2))
        elif args.action == "search":
            if not args.query:
                parser.error("search needs a query")
            print(json.dumps(search(db, args.query, source=args.source,
                                    limit=args.limit), indent=2, ensure_ascii=False))
        elif args.action == "fts":
            db.close()
            print(json.dumps(rebuild_fts_local(args.db), indent=2))
            return 0
        else:
            print(json.dumps(validate(db, sample=args.sample, path=args.db),
                             indent=2))
    finally:
        db.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
