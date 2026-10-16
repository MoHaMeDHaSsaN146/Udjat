"""Global watchlist store: one tiny SQLite file for ALL projects.

Answers "has anything new come out for software I've seen before, on ANY past
engagement" without opening every project's database. Schema is exactly the
one in AGENTS.md, plus two UNIQUE guards that make re-syncs idempotent:
- one tech row per (project_name, host, software_name) — re-scans update the
  version instead of duplicating;
- one alert per (tech_watchlist_id, source, identifier) — re-syncs never
  duplicate an alert.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.config import WATCHLIST_DIR

WATCHLIST_DB = WATCHLIST_DIR / "watchlist.db"

_INITED: set[str] = set()

SCHEMA = """
CREATE TABLE IF NOT EXISTS tech_watchlist (
  id INTEGER PRIMARY KEY,
  project_name TEXT NOT NULL,
  host TEXT NOT NULL,
  software_name TEXT NOT NULL,
  version TEXT,
  cpe TEXT,
  first_seen TEXT NOT NULL,
  last_checked TEXT,
  UNIQUE(project_name, host, software_name)
);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY,
  tech_watchlist_id INTEGER REFERENCES tech_watchlist(id),
  source TEXT NOT NULL,
  identifier TEXT NOT NULL,
  title TEXT,
  severity TEXT,
  is_kev BOOLEAN DEFAULT 0,
  epss REAL,                 -- 14.5: EPSS probability (0..1), NULL = unfetched
  epss_percentile REAL,      -- 14.5: EPSS percentile (0..1), NULL = unfetched
  found_at TEXT NOT NULL,
  acknowledged BOOLEAN DEFAULT 0,
  UNIQUE(tech_watchlist_id, source, identifier)
);
"""

_ALTERED: set[str] = set()


def set_epss(identifier: str, epss: float, percentile: float | None,
             db_path: Path | None = None) -> int:
    """Stamp EPSS enrichment on every alert carrying this CVE id.

    Keyed by identifier (EPSS is CVE-scoped) across all sources — an OSV
    GHSA row is untouched, an NVD/OSV CVE row gains its triage signal.
    Returns rows updated. Never raises on bad input (logs + 0).
    """
    try:
        score = float(epss)
        pct = float(percentile) if percentile is not None else None
    except (TypeError, ValueError):
        return 0
    if not (0.0 <= score <= 1.0):
        return 0
    if pct is not None and not (0.0 <= pct <= 1.0):
        pct = None
    ident = (identifier or "").strip().upper()
    if not ident.startswith("CVE-"):
        return 0
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "UPDATE alerts SET epss=?, epss_percentile=? "
            "WHERE UPPER(identifier)=?",
            (score, pct, ident))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_conn(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or WATCHLIST_DB
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    if str(path) not in _INITED:
        conn.executescript(SCHEMA)
        conn.commit()
        _INITED.add(str(path))
    key = "alertcols:" + str(path)
    if key not in _ALTERED:
        # Guarded ALTERs for pre-14.5 watchlist DBs (same pattern as db.py).
        for ddl in (
            "ALTER TABLE alerts ADD COLUMN epss REAL",
            "ALTER TABLE alerts ADD COLUMN epss_percentile REAL",
        ):
            try:
                conn.execute(ddl)
                conn.commit()
            except sqlite3.OperationalError as exc:
                if "duplicate column" not in str(exc).lower():
                    raise
        _ALTERED.add(key)
    return conn


def init_db(db_path: Path | None = None) -> Path:
    path = db_path or WATCHLIST_DB
    conn = get_conn(path)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()
    return path


def upsert_tech(project_name: str, host: str, software_name: str,
                version: str | None, cpe: str | None = None,
                db_path: Path | None = None) -> int:
    """Insert or refresh one fingerprint. Returns the tech_watchlist id."""
    conn = get_conn(db_path)
    try:
        conn.execute(
            "INSERT INTO tech_watchlist(project_name, host, software_name, "
            "version, cpe, first_seen) VALUES(?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(project_name, host, software_name) DO UPDATE SET "
            "version=excluded.version, cpe=excluded.cpe",
            (project_name, host, software_name.strip()[:200],
             (version or "").strip()[:100] or None, cpe, now_iso()),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id FROM tech_watchlist WHERE project_name=? AND host=? "
            "AND software_name=?",
            (project_name, host, software_name.strip()[:200]),
        ).fetchone()
        return int(row["id"])
    finally:
        conn.close()


def list_tech(db_path: Path | None = None) -> list[dict]:
    conn = get_conn(db_path)
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM tech_watchlist ORDER BY project_name, host, software_name")]
    finally:
        conn.close()


def mark_checked(tech_id: int, db_path: Path | None = None) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute("UPDATE tech_watchlist SET last_checked=? WHERE id=?",
                     (now_iso(), tech_id))
        conn.commit()
    finally:
        conn.close()


def add_alert(tech_id: int, source: str, identifier: str, title: str | None,
              severity: str | None, db_path: Path | None = None) -> int | None:
    """Insert an alert. None = already known (idempotent re-syncs)."""
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT OR IGNORE INTO alerts(tech_watchlist_id, source, identifier, "
            "title, severity, found_at) VALUES(?, ?, ?, ?, ?, ?)",
            (tech_id, source, identifier.strip()[:200],
             (title or "").strip()[:500] or None,
             (severity or "").strip()[:50] or None, now_iso()),
        )
        conn.commit()
        return int(cur.lastrowid) if cur.rowcount else None
    finally:
        conn.close()


def mark_kev(tech_id: int, identifier: str, db_path: Path | None = None) -> int:
    """Flag matching alerts as actively exploited. Returns rows updated."""
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "UPDATE alerts SET is_kev=1 WHERE tech_watchlist_id=? AND identifier=? AND is_kev=0",
            (tech_id, identifier),
        )
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def list_alerts(acknowledged: bool | None = None,
                db_path: Path | None = None) -> list[dict]:
    sql = (
        "SELECT a.id, a.source, a.identifier, a.title, a.severity, a.is_kev, "
        "a.epss, a.epss_percentile, "
        "a.found_at, a.acknowledged, t.project_name, t.host, t.software_name, "
        "t.version FROM alerts a "
        "JOIN tech_watchlist t ON t.id=a.tech_watchlist_id"
    )
    args: list = []
    if acknowledged is not None:
        sql += " WHERE a.acknowledged=?"
        args.append(1 if acknowledged else 0)
    sql += " ORDER BY a.is_kev DESC, a.acknowledged ASC, a.found_at DESC LIMIT 1000"
    conn = get_conn(db_path)
    try:
        return [dict(r) for r in conn.execute(sql, args)]
    finally:
        conn.close()


def acknowledge(alert_id: int, db_path: Path | None = None) -> bool:
    conn = get_conn(db_path)
    try:
        cur = conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def counts(db_path: Path | None = None) -> dict:
    conn = get_conn(db_path)
    try:
        tech = conn.execute("SELECT COUNT(*) AS n FROM tech_watchlist").fetchone()
        unack = conn.execute(
            "SELECT COUNT(*) AS n FROM alerts WHERE acknowledged=0").fetchone()
        kev = conn.execute(
            "SELECT COUNT(*) AS n FROM alerts WHERE acknowledged=0 AND is_kev=1"
        ).fetchone()
        return {"tech": int(tech["n"]), "unacknowledged": int(unack["n"]),
                "kev_unack": int(kev["n"])}
    finally:
        conn.close()


def upsert_project_tech(project_name: str, project_db: Path,
                        since_iso: str | None = None,
                        db_path: Path | None = None) -> int:
    """Copy a project's tech_stack rows into the global watchlist.

    Called at the end of every scan (best-effort — its failure never fails
    the scan). `since_iso` limits to rows detected during this scan.
    """
    import sqlite3 as _sqlite3

    conn = _sqlite3.connect(str(project_db))
    conn.row_factory = _sqlite3.Row
    try:
        try:
            if since_iso:
                rows = conn.execute(
                    "SELECT h.hostname, t.software_name, t.version FROM tech_stack t "
                    "JOIN hosts h ON h.id=t.host_id WHERE t.detected_at >= ?",
                    (since_iso,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT h.hostname, t.software_name, t.version FROM tech_stack t "
                    "JOIN hosts h ON h.id=t.host_id").fetchall()
        except _sqlite3.Error as exc:
            import logging
            logging.getLogger(__name__).warning(
                "watchlist read of %s failed: %s", project_db, exc)
            return 0
    finally:
        conn.close()
    n = 0
    for r in rows:
        try:
            upsert_tech(project_name, r["hostname"], r["software_name"],
                        r["version"], db_path=db_path)
            n += 1
        except (OSError, ValueError, _sqlite3.Error) as exc:
            # One bad row must not block the rest.
            import logging
            logging.getLogger(__name__).warning("watchlist upsert failed: %s", exc)
    return n
