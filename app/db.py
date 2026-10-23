"""SQLite helpers — one file per project. Explicit, boring, stdlib only."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS project_meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY,
  hostname TEXT NOT NULL UNIQUE,
  parent_domain TEXT NOT NULL,
  is_root BOOLEAN DEFAULT 0,
  status TEXT,
  first_seen_scan_id INTEGER REFERENCES scans(id),
  last_seen_scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS endpoints (
  id INTEGER PRIMARY KEY,
  host_id INTEGER REFERENCES hosts(id),
  path TEXT NOT NULL,
  method TEXT,
  source TEXT,
  first_seen_scan_id INTEGER REFERENCES scans(id),
  last_seen_scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS tech_stack (
  id INTEGER PRIMARY KEY,
  host_id INTEGER REFERENCES hosts(id),
  software_name TEXT NOT NULL,
  version TEXT,
  cpe TEXT,
  detection_source TEXT,
  detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  host_id INTEGER REFERENCES hosts(id),
  endpoint_id INTEGER REFERENCES endpoints(id),
  category TEXT NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  raw_json TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relationships (
  id INTEGER PRIMARY KEY,
  source_host_id INTEGER REFERENCES hosts(id),
  target_host_id INTEGER REFERENCES hosts(id),
  relation_kind TEXT NOT NULL,
  evidence TEXT,
  scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS playbook_matches (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER REFERENCES findings(id),
  playbook_id TEXT NOT NULL,
  status TEXT NOT NULL,
  approved_by TEXT,
  approved_at TEXT,
  result TEXT,
  tech_snapshot TEXT              -- 16.2: host tech signature at execution (dedup)
);

CREATE TABLE IF NOT EXISTS scan_diffs (
  id INTEGER PRIMARY KEY,
  finding_value TEXT NOT NULL,
  change_type TEXT NOT NULL,            -- new | changed | gone
  detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fuzz_jobs (
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  mode TEXT NOT NULL,                   -- single | cluster
  keyword1 TEXT NOT NULL,               -- FUZZ
  keyword2 TEXT,                        -- FUZZ2 or NULL
  lists1 TEXT NOT NULL,                 -- JSON array of library names merged
  lists2 TEXT,                          -- JSON array or NULL
  rate INTEGER NOT NULL,
  engine TEXT,                          -- ffuf | python-fallback
  status TEXT NOT NULL,                 -- running | done | failed
  approved_by TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  hits INTEGER DEFAULT 0,
  suggestions INTEGER DEFAULT 0,
  recursion_depth INTEGER NOT NULL DEFAULT 2,
  content_check TEXT
);

CREATE TABLE IF NOT EXISTS crawl_mode_diffs (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  url TEXT NOT NULL,
  classification TEXT NOT NULL,   -- auth-gated | auth-diff | anon-only | auth-blocked | same | uncompared | unreachable
  anon_json TEXT,                 -- {status, final_url, title, length, headers}
  auth_json TEXT,                 -- same shape; NULL when no session was bound
  session_name TEXT,              -- provenance only, never cookies
  role TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(scan_id, host, path)
);

CREATE TABLE IF NOT EXISTS scan_checkpoints (
  scan_id INTEGER NOT NULL REFERENCES scans(id),
  collector_name TEXT NOT NULL,
  status TEXT NOT NULL,                 -- done
  started_at TEXT,                      -- Phase 10: set at tier submit (nullable for old rows)
  finished_at TEXT NOT NULL,
  UNIQUE(scan_id, collector_name)
);

-- 16.2 skill feedback (per-project — never queried cross-project, same
-- reason the watchlist exists as a separate global index).
CREATE TABLE IF NOT EXISTS playbook_stats (
  playbook_id TEXT NOT NULL,
  tech_key TEXT NOT NULL DEFAULT 'overall',
  suggested INTEGER NOT NULL DEFAULT 0,
  executed INTEGER NOT NULL DEFAULT 0,
  confirmed INTEGER NOT NULL DEFAULT 0,
  rejected INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT,
  PRIMARY KEY (playbook_id, tech_key)
);

CREATE TABLE IF NOT EXISTS playbook_experience (
  id INTEGER PRIMARY KEY,
  playbook_id TEXT NOT NULL,
  tech TEXT,
  marker TEXT,                          -- from REDACTED evidence only, capped
  first_seen TEXT NOT NULL,
  times INTEGER NOT NULL DEFAULT 1
);
"""

# 17.10 retest lifecycle + report assessments. Append-only history: the current
# finding state is always the newest finding_lifecycle row; rows are never
# rewritten, so evidence survives every claim, retest and closure.
_LIFECYCLE_SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_lifecycle (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL REFERENCES findings(id),
  state TEXT NOT NULL,                  -- open|claimed-fixed|retest-pending|verified-closed|reopened
  actor TEXT,
  note TEXT,
  evidence_ref TEXT,                    -- retest:<id> | match:<id> | scan:<id>
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS retests (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL REFERENCES findings(id),
  playbook_id TEXT NOT NULL,
  service_id INTEGER,                   -- planned service (NULL = unresolved)
  service_url TEXT,                     -- planned source, re-read at run time
  inputs_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL,                 -- planned|running|passed|failed|inconclusive|error
  result_json TEXT,
  operator TEXT,
  created_at TEXT NOT NULL,
  finished_at TEXT
);

CREATE TABLE IF NOT EXISTS finding_assessments (
  finding_id INTEGER PRIMARY KEY REFERENCES findings(id),
  cvss_version TEXT, cvss_vector TEXT, cvss_score TEXT, cvss_justification TEXT,
  wstg_id TEXT, wstg_version TEXT,
  impact TEXT, reproduction TEXT, constraints TEXT,
  updated_at TEXT NOT NULL,
  updated_by TEXT
);
"""

_ALTERED: set[str] = set()
_ENSURED: set[str] = set()


def ensure_scan_checkpoints_started(db_path: Path) -> None:
    """Guarded ALTER for pre-Phase-10 project DBs (same pattern as the
    schema-ensure in get_project_or_404). Once per process per path."""
    key = str(db_path)
    if key in _ALTERED:
        return
    conn = get_conn(db_path)
    try:
        try:
            conn.execute("ALTER TABLE scan_checkpoints ADD COLUMN started_at TEXT")
            conn.commit()
        except sqlite3.OperationalError as exc:
            if "duplicate column" not in str(exc).lower():
                raise
        _ALTERED.add(key)
    finally:
        conn.close()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_conn(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def init_project_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = get_conn(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.executescript(_LIFECYCLE_SCHEMA)
        conn.commit()
    finally:
        conn.close()
    ensure_scan_checkpoints_started(db_path)
    from app.services import migrate
    migrate(db_path)


def set_meta(db_path: Path, key: str, value: str) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute(
            "INSERT INTO project_meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
        conn.commit()
    finally:
        conn.close()


def create_scan(db_path: Path) -> int:
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO scans(started_at, status) VALUES(?, 'running')", (now_iso(),)
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def finish_scan(db_path: Path, scan_id: int, status: str) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE scans SET finished_at=?, status=? WHERE id=?",
            (now_iso(), status, scan_id),
        )
        conn.commit()
    finally:
        conn.close()


def upsert_host(
    db_path: Path,
    hostname: str,
    parent_domain: str,
    scan_id: int,
    is_root: bool = False,
    status: str | None = None,
) -> int:
    # Thread-safe under concurrent collectors: two threads can SELECT-miss
    # the same hostname and race the INSERT (UNIQUE on hostname). The loser
    # retries as an update instead of crashing the scan.
    for _attempt in range(2):
        conn = get_conn(db_path)
        try:
            row = conn.execute(
                "SELECT id, status FROM hosts WHERE hostname=?", (hostname,)
            ).fetchone()
            if row is None:
                try:
                    cur = conn.execute(
                        "INSERT INTO hosts(hostname, parent_domain, is_root, status, "
                        "first_seen_scan_id, last_seen_scan_id) VALUES(?, ?, ?, ?, ?, ?)",
                        (hostname, parent_domain, 1 if is_root else 0, status, scan_id, scan_id),
                    )
                    conn.commit()
                    return int(cur.lastrowid)
                except sqlite3.IntegrityError:
                    conn.rollback()
                    continue  # lost the race — fall through to update path
            host_id = int(row["id"])
            new_status = status if status is not None else row["status"]
            conn.execute(
                "UPDATE hosts SET last_seen_scan_id=?, status=?, parent_domain=? WHERE id=?",
                (scan_id, new_status, parent_domain, host_id),
            )
            conn.commit()
            return host_id
        finally:
            conn.close()
    raise RuntimeError(f"upsert_host raced twice on {hostname!r}")


def set_host_status(db_path: Path, hostname: str, status: str, scan_id: int) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE hosts SET status=?, last_seen_scan_id=? WHERE hostname=?",
            (status, scan_id, hostname),
        )
        conn.commit()
    finally:
        conn.close()


def list_hostnames(db_path: Path) -> list[str]:
    conn = get_conn(db_path)
    try:
        hosts = [r["hostname"] for r in conn.execute("SELECT hostname FROM hosts")]
        from app.runtime import current
        from app.scope import host_is_candidate
        ctx = current.get()
        if ctx and ctx["project"].db_path == db_path:
            hosts = [h for h in hosts if host_is_candidate(h, ctx["scope"])]
        return hosts
    finally:
        conn.close()


def add_endpoint(db_path: Path, host_id: int, path: str, scan_id: int,
                 source: str | None = None, method: str | None = None,
                 url: str | None = None, service_id: int | None = None) -> int:
    from app.services import add_endpoint as service_endpoint
    return service_endpoint(db_path,host_id,path,scan_id,source,method,url,service_id)


def add_tech(
    db_path: Path,
    host_id: int,
    software_name: str,
    version: str | None,
    source: str | None,
    service_id: int | None = None,
) -> int:
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO tech_stack(host_id, software_name, version, cpe, "
            "detection_source, detected_at, service_id) VALUES(?, ?, ?, NULL, ?, ?, ?)",
            (host_id, software_name, version, source, now_iso(), service_id),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def add_finding(
    db_path: Path,
    scan_id: int,
    host_id: int,
    endpoint_id: int | None,
    category: str,
    kind: str,
    value: str,
    raw_json: str | None,
    service_id: int | None = None,
) -> int:
    conn = get_conn(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        if endpoint_id is not None and service_id is None:
            endpoint = conn.execute("SELECT service_id FROM endpoints WHERE id=?",(endpoint_id,)).fetchone()
            service_id = endpoint[0] if endpoint else None
        if kind in ("endpoint", "wayback_url") and endpoint_id is not None:
            incoming_source = kind
            kind = "endpoint"
            row = conn.execute("SELECT id, raw_json FROM findings WHERE scan_id=? AND host_id=? AND endpoint_id=? AND kind='endpoint'", (scan_id, host_id, endpoint_id)).fetchone()
            try:
                payload = json.loads(raw_json or '{}')
            except ValueError:
                payload = {}
            sources = set(payload.get('sources', [])) | {incoming_source}
            if row:
                try:
                    previous = json.loads(row['raw_json'] or '{}')
                except ValueError:
                    previous = {}
                sources.update(previous.get('sources', []))
                previous['sources'] = sorted(sources)
                observation = {k:v for k,v in payload.items() if k not in ('sources', 'observations')}
                if observation:
                    observations = previous.setdefault('observations', [])
                    if observation not in observations:
                        observations.append(observation)
                conn.execute('UPDATE findings SET raw_json=? WHERE id=?', (json.dumps(previous), row['id']))
                conn.commit()
                return int(row['id'])
            payload['sources'] = sorted(sources)
            raw_json = json.dumps(payload)
        else:
            row = conn.execute("SELECT id FROM findings WHERE scan_id=? AND host_id=? AND COALESCE(endpoint_id,-1)=COALESCE(?,-1) AND kind=? AND value=? AND service_id IS ?", (scan_id, host_id, endpoint_id, kind, value, service_id)).fetchone()
            if row:
                conn.commit()
                return int(row['id'])
        cur = conn.execute(
            "INSERT INTO findings(scan_id, host_id, endpoint_id, category, kind, "
            "value, raw_json, created_at, service_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, host_id, endpoint_id, category, kind, value, raw_json, now_iso(), service_id),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def count_table(db_path: Path, table: str) -> int:
    if table not in (
        "hosts", "endpoints", "tech_stack", "findings", "scans",
        "relationships", "playbook_matches",
    ):
        raise ValueError(f"refusing to count unknown table {table!r}")
    conn = get_conn(db_path)
    try:
        row = conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()
        return int(row["n"])
    finally:
        conn.close()


def tech_rows_for_test(db_path: Path) -> list[dict]:
    """Small helper used by manual verification, not by scans."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT h.hostname, t.software_name, t.version, t.detection_source "
            "FROM tech_stack t JOIN hosts h ON h.id=t.host_id"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_scan_findings(db_path: Path, scan_id: int) -> list[dict]:
    """All findings of one scan, with hostname + endpoint path joined in."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT f.id, f.service_id, h.hostname, e.method AS endpoint_method, e.path || CASE WHEN e.query!='' THEN '?'||e.query ELSE '' END AS endpoint_path, f.category, "
            "f.kind, f.value, f.raw_json "
            "FROM findings f JOIN hosts h ON h.id=f.host_id "
            "LEFT JOIN endpoints e ON e.id=f.endpoint_id "
            "WHERE f.scan_id=? ORDER BY f.id",
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_match(
    db_path: Path,
    finding_id: int,
    playbook_id: str,
    status: str,
    result: str | None = None,
    approved_by: str | None = None,
) -> int:
    conn = get_conn(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute("SELECT id FROM playbook_matches WHERE finding_id=? AND playbook_id=?", (finding_id, playbook_id)).fetchone()
        if existing:
            return int(existing["id"])
        cur = conn.execute(
            "INSERT INTO playbook_matches(finding_id, playbook_id, status, "
            "approved_by, approved_at, result) VALUES(?, ?, ?, ?, NULL, ?)",
            (finding_id, playbook_id, status, approved_by, result),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_suggestions_for_scan(db_path: Path, scan_id: int) -> list[dict]:
    """Suggested matches of one scan, for CLI/terminal display (Phase 2)."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT m.id AS match_id, m.playbook_id, m.status, m.result, "
            "f.id AS finding_id, h.hostname, f.kind, f.value AS finding_value "
            "FROM playbook_matches m "
            "JOIN findings f ON f.id=m.finding_id "
            "JOIN hosts h ON h.id=f.host_id "
            "WHERE f.scan_id=? AND m.status='suggested' ORDER BY m.id",
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ---- Phase 3: dashboard helpers ----

def get_meta(db_path: Path, key: str) -> str | None:
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT value FROM project_meta WHERE key=?", (key,)
        ).fetchone()
        return str(row["value"]) if row else None
    finally:
        conn.close()


def endpoint_findings(db_path: Path, scan_id: int) -> list[dict]:
    """Endpoint findings of one scan with their resolved path (for enrichment)."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT f.id, f.raw_json, h.hostname, "
            "e.path || CASE WHEN e.query!='' THEN '?'||e.query ELSE '' END AS path "
            "FROM findings f JOIN hosts h ON h.id=f.host_id "
            "LEFT JOIN endpoints e ON e.id=f.endpoint_id "
            "WHERE f.scan_id=? AND f.kind='endpoint' ORDER BY f.id",
            (scan_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def set_finding_raw(db_path: Path, finding_id: int, raw_json: str) -> None:
    """Replace one finding's raw_json (response evidence enrichment)."""
    conn = get_conn(db_path)
    try:
        conn.execute("UPDATE findings SET raw_json=? WHERE id=?",
                     (raw_json, finding_id))
        conn.commit()
    finally:
        conn.close()


def replace_crawl_modes(db_path: Path, scan_id: int, host: str,
                        rows: list[dict]) -> int:
    """Persist one scan+host's dual-mode comparison (idempotent per host)."""
    conn = get_conn(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM crawl_mode_diffs WHERE scan_id=? AND host=?",
                     (scan_id, host))
        stamp = datetime.now(timezone.utc).isoformat()
        conn.executemany(
            "INSERT INTO crawl_mode_diffs(scan_id, host, path, url, "
            "classification, anon_json, auth_json, session_name, role, "
            "created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            [(scan_id, host, row.get("path", ""), row.get("url", ""),
              row.get("classification", "uncompared"),
              json.dumps(row.get("anon")) if row.get("anon") is not None else None,
              json.dumps(row.get("auth")) if row.get("auth") is not None else None,
              row.get("session_name"), row.get("role"), stamp)
             for row in rows])
        conn.commit()
        return len(rows)
    finally:
        conn.close()


def list_crawl_modes(db_path: Path, scan_id: int | None = None) -> list[dict]:
    """Dual-mode comparison rows, newest scan first; parsed anon/auth blobs."""
    conn = get_conn(db_path)
    try:
        if scan_id is None:
            row = conn.execute("SELECT MAX(id) AS id FROM scans").fetchone()
            scan_id = row["id"] if row else None
        if scan_id is None:
            return []
        rows = conn.execute(
            "SELECT * FROM crawl_mode_diffs WHERE scan_id=? "
            "ORDER BY classification, host, path", (scan_id,)).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            for side in ("anon", "auth"):
                raw = item.pop(f"{side}_json")
                item[side] = json.loads(raw) if raw else None
            out.append(item)
        return out
    finally:
        conn.close()


def list_scans(db_path: Path, limit: int = 50) -> list[dict]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT id, started_at, finished_at, status FROM scans "
            "ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_scan(db_path: Path, scan_id: int) -> dict | None:
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT id, started_at, finished_at, status FROM scans WHERE id=?",
            (scan_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_finding(db_path: Path, finding_id: int) -> dict | None:
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT f.id, f.service_id, f.scan_id, h.hostname, e.method AS endpoint_method, e.path || CASE WHEN e.query!='' THEN '?'||e.query ELSE '' END AS endpoint_path, "
            "f.category, f.kind, f.value, f.raw_json, f.created_at "
            "FROM findings f JOIN hosts h ON h.id=f.host_id "
            "LEFT JOIN endpoints e ON e.id=f.endpoint_id "
            "WHERE f.id=?",
            (finding_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def query_findings(
    db_path: Path,
    category: str | None = None,
    kind: str | None = None,
    scan_id: int | None = None,
    q: str | None = None,
    limit: int = 500,
) -> list[dict]:
    sql = (
        "SELECT f.id, f.service_id, f.scan_id, h.hostname, e.method AS endpoint_method, e.path || CASE WHEN e.query!='' THEN '?'||e.query ELSE '' END AS endpoint_path, "
        "f.category, f.kind, f.value, f.raw_json, f.created_at "
        "FROM findings f JOIN hosts h ON h.id=f.host_id "
        "LEFT JOIN endpoints e ON e.id=f.endpoint_id WHERE 1=1"
    )
    args: list = []
    if category:
        sql += " AND f.category=?"
        args.append(category)
    if kind:
        sql += " AND f.kind=?"
        args.append(kind)
    if scan_id:
        sql += " AND f.scan_id=?"
        args.append(scan_id)
    if q:
        sql += " AND f.value LIKE ?"
        args.append(f"%{q}%")
    sql += " ORDER BY h.hostname, f.id LIMIT ?"
    args.append(limit)
    conn = get_conn(db_path)
    try:
        return [dict(r) for r in conn.execute(sql, args)]
    finally:
        conn.close()


def list_endpoints_for_host(db_path: Path, hostname: str) -> list[dict]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT e.path, e.query, e.method, e.service_id, e.resolution, e.source FROM endpoints e "
            "JOIN hosts h ON h.id=e.host_id WHERE h.hostname=? AND e.resolution NOT IN ('legacy-split','legacy-merged') "
            "ORDER BY e.path LIMIT 200",
            (hostname,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_endpoints_for_scan(db_path: Path, scan_id: int) -> list[dict]:
    """Endpoints first seen in one scan (for the live-scan tabs)."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT h.hostname, e.path, e.query, e.service_id, e.resolution, e.method, e.source FROM endpoints e "
            "JOIN hosts h ON h.id=e.host_id "
            "WHERE e.first_seen_scan_id=? AND e.resolution NOT IN ('legacy-split','legacy-merged') ORDER BY h.hostname, e.path LIMIT 1000",
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_matches(db_path: Path, status: str | None = None) -> list[dict]:
    sql = (
        "SELECT m.id AS match_id, m.playbook_id, m.status, m.result, "
        "m.approved_by, m.approved_at, f.id AS finding_id, f.service_id, f.scan_id, "
        "h.hostname, f.kind, f.value AS finding_value "
        "FROM playbook_matches m "
        "JOIN findings f ON f.id=m.finding_id "
        "JOIN hosts h ON h.id=f.host_id"
    )
    args: list = []
    if status:
        sql += " WHERE m.status=?"
        args.append(status)
    sql += " ORDER BY m.id DESC LIMIT 500"
    conn = get_conn(db_path)
    try:
        return [dict(r) for r in conn.execute(sql, args)]
    finally:
        conn.close()


def get_match(db_path: Path, match_id: int) -> dict | None:
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT m.id AS match_id, m.playbook_id, m.status, m.result, "
            "m.approved_by, m.approved_at, f.id AS finding_id, f.service_id, f.scan_id, "
            "h.hostname, e.method AS endpoint_method, e.path || CASE WHEN e.query!='' THEN '?'||e.query ELSE '' END AS endpoint_path, f.category, f.kind, "
            "f.value AS finding_value, f.raw_json "
            "FROM playbook_matches m "
            "JOIN findings f ON f.id=m.finding_id "
            "JOIN hosts h ON h.id=f.host_id "
            "LEFT JOIN endpoints e ON e.id=f.endpoint_id "
            "WHERE m.id=?",
            (match_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def set_match_approved(db_path: Path, match_id: int, approved_by: str) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE playbook_matches SET status='approved', approved_by=?, "
            "approved_at=? WHERE id=?",
            (approved_by, now_iso(), match_id),
        )
        conn.commit()
    finally:
        conn.close()


def set_match_rejected(db_path: Path, match_id: int, approved_by: str) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE playbook_matches SET status='rejected', approved_by=?, "
            "approved_at=? WHERE id=?",
            (approved_by, now_iso(), match_id),
        )
        conn.commit()
    finally:
        conn.close()


def set_match_executed(db_path: Path, match_id: int, result: str) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE playbook_matches SET status='executed', result=? WHERE id=?",
            (result, match_id),
        )
        conn.commit()
    finally:
        conn.close()


def approved_playbook_kinds(db_path: Path) -> set[tuple[str, str]]:
    """A-23 force-list: (playbook_id, finding kind) pairs this project has
    already approved/executed. Once the operator approved a playbook for a
    finding kind, keyword drift must not hide it from the queue again."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT DISTINCT m.playbook_id, f.kind FROM playbook_matches m "
            "JOIN findings f ON f.id = m.finding_id "
            "WHERE m.status IN ('approved', 'executed') AND f.kind IS NOT NULL"
        ).fetchall()
        return {(str(r["playbook_id"]), str(r["kind"])) for r in rows}
    finally:
        conn.close()


def append_match_note(db_path: Path, match_id: int, note: str) -> None:
    """Append to result WITHOUT changing status — for blocked (never-ran) checks."""
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE playbook_matches SET result=COALESCE(result,'') || ? WHERE id=?",
            (note[:1000], match_id),
        )
        conn.commit()
    finally:
        conn.close()


# ---- 16.2 skill feedback (per-project counters + experience) ----

_STAT_FIELDS = ("suggested", "executed", "confirmed", "rejected")


def _ensure_skill_tables(db_path: Path) -> None:
    """New tables (IF NOT EXISTS via SCHEMA on init) + guarded ALTER for the
    tech_snapshot column on pre-16.2 project DBs. Once per process per path."""
    key = "skill:" + str(db_path)
    if key in _ALTERED:
        return
    conn = get_conn(db_path)
    try:
        conn.executescript(
            "CREATE TABLE IF NOT EXISTS playbook_stats ("
            "  playbook_id TEXT NOT NULL,"
            "  tech_key TEXT NOT NULL DEFAULT 'overall',"
            "  suggested INTEGER NOT NULL DEFAULT 0,"
            "  executed INTEGER NOT NULL DEFAULT 0,"
            "  confirmed INTEGER NOT NULL DEFAULT 0,"
            "  rejected INTEGER NOT NULL DEFAULT 0,"
            "  updated_at TEXT,"
            "  PRIMARY KEY (playbook_id, tech_key));"
            "CREATE TABLE IF NOT EXISTS playbook_experience ("
            "  id INTEGER PRIMARY KEY,"
            "  playbook_id TEXT NOT NULL,"
            "  tech TEXT,"
            "  marker TEXT,"
            "  first_seen TEXT NOT NULL,"
            "  times INTEGER NOT NULL DEFAULT 1);")
        conn.commit()
        try:
            conn.execute("ALTER TABLE playbook_matches ADD COLUMN tech_snapshot TEXT")
            conn.commit()
        except sqlite3.OperationalError as exc:
            if "duplicate column" not in str(exc).lower():
                raise
        _ALTERED.add(key)
    finally:
        conn.close()


def bump_playbook_stat(db_path: Path, playbook_id: str, tech_key: str,
                       field: str) -> None:
    """Increment one counter (only on real transitions — never on render)."""
    if field not in _STAT_FIELDS:
        raise ValueError(f"bad stat field {field!r}")
    _ensure_skill_tables(db_path)
    conn = get_conn(db_path)
    try:
        conn.execute(
            f"INSERT INTO playbook_stats(playbook_id, tech_key, {field}, updated_at)"
            " VALUES(?, ?, 1, ?) "
            f"ON CONFLICT(playbook_id, tech_key) DO UPDATE SET {field}={field}+1,"
            " updated_at=excluded.updated_at",
            (playbook_id, tech_key[:100], now_iso()),
        )
        conn.commit()
    finally:
        conn.close()


def get_playbook_stats(db_path: Path, playbook_id: str) -> dict[str, dict]:
    """tech_key -> {suggested, executed, confirmed, rejected} for one playbook."""
    _ensure_skill_tables(db_path)
    conn = get_conn(db_path)
    try:
        return {r["tech_key"]: {"suggested": r["suggested"], "executed": r["executed"],
                                "confirmed": r["confirmed"], "rejected": r["rejected"]}
                for r in conn.execute(
                    "SELECT * FROM playbook_stats WHERE playbook_id=?", (playbook_id,))}
    finally:
        conn.close()


def get_all_playbook_stats(db_path: Path) -> dict[tuple[str, str], dict]:
    """One query for the matcher: (playbook_id, tech_key) -> counts."""
    _ensure_skill_tables(db_path)
    conn = get_conn(db_path)
    try:
        result = {((r["playbook_id"], r["tech_key"])):
                {"suggested": r["suggested"], "executed": r["executed"],
                 "confirmed": r["confirmed"], "rejected": r["rejected"]}
                for r in conn.execute("SELECT * FROM playbook_stats")}
        for r in conn.execute("SELECT * FROM service_playbook_stats"):
            result[(r["playbook_id"], f"service:{r['service_id']}:{r['tech_key']}")] = dict(r)
        return result
    finally:
        conn.close()


def add_playbook_experience(db_path: Path, playbook_id: str, tech: str,
                            marker: str) -> None:
    """Fingerprint from a CONFIRMED check (marker already redacted + capped)."""
    _ensure_skill_tables(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT id, times FROM playbook_experience WHERE playbook_id=? "
            "AND tech=? AND marker=?",
            (playbook_id, (tech or "")[:200], (marker or "")[:200])).fetchone()
        if row:
            conn.execute("UPDATE playbook_experience SET times=times+1 WHERE id=?",
                         (row["id"],))
        else:
            conn.execute(
                "INSERT INTO playbook_experience(playbook_id, tech, marker, "
                "first_seen, times) VALUES(?, ?, ?, ?, 1)",
                (playbook_id, (tech or "")[:200], (marker or "")[:200], now_iso()))
        conn.commit()
    finally:
        conn.close()


def set_match_tech_snapshot(db_path: Path, match_id: int, snapshot: str, service_id=None) -> None:
    _ensure_skill_tables(db_path)
    conn = get_conn(db_path)
    try:
        conn.execute("UPDATE playbook_matches SET tech_snapshot=?,service_id=?,snapshot_version=? WHERE id=?",
                     ((snapshot or "")[:500], service_id, 3 if service_id is not None else 2, match_id))
        conn.commit()
    finally:
        conn.close()


def prior_executions(db_path: Path, hostname: str, playbook_id: str, service_id=None) -> list[dict]:
    """Executed rows for one host×playbook (verdict lives in the audit text)."""
    _ensure_skill_tables(db_path)
    conn = get_conn(db_path)
    try:
        return [dict(r) for r in conn.execute(
            "SELECT m.result, m.tech_snapshot FROM playbook_matches m "
            "JOIN findings f ON f.id=m.finding_id "
            "JOIN hosts h ON h.id=f.host_id "
            "WHERE (? IS NOT NULL OR h.hostname=?) AND m.playbook_id=? AND m.status='executed' "
            "AND (? IS NULL OR (m.service_id=? AND m.snapshot_version=3))",
            (service_id, hostname, playbook_id, service_id, service_id))]
    finally:
        conn.close()


def match_exists(db_path: Path, finding_id: int, playbook_id: str) -> bool:
    """True when a match row already exists (keeps suggested++ idempotent)."""
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT id FROM playbook_matches WHERE finding_id=? AND playbook_id=?",
            (finding_id, playbook_id)).fetchone()
        return row is not None
    finally:
        conn.close()


# ---- Fuzz presets (named, reusable, auto-runnable modes) ----

PRESETS_SCHEMA = """
CREATE TABLE IF NOT EXISTS fuzz_presets (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  target_template TEXT NOT NULL,        -- full URL with FUZZ, or "AUTO"
  mode TEXT NOT NULL,                   -- single | cluster
  lists1 TEXT NOT NULL,                 -- JSON array of library names
  lists2 TEXT,                          -- JSON array or NULL
  rate INTEGER NOT NULL,
  recursion_depth INTEGER NOT NULL DEFAULT 2,
  content_check TEXT,                   -- NULL or "lfi"
  created_at TEXT NOT NULL
);
"""


def _ensure_fuzz_columns(db_path: Path) -> None:
    """Guarded ALTERs for pre-Phase-12 fuzz tables (same pattern as
    ensure_scan_checkpoints_started). Once per process per path."""
    _ensure_presets(db_path)
    key = "fuzzcols:" + str(db_path)
    if key in _ALTERED:
        return
    conn = get_conn(db_path)
    try:
        for table, column, ddl in (
            ("fuzz_jobs", "recursion_depth",
             "ALTER TABLE fuzz_jobs ADD COLUMN recursion_depth INTEGER NOT NULL DEFAULT 2"),
            ("fuzz_jobs", "content_check",
             "ALTER TABLE fuzz_jobs ADD COLUMN content_check TEXT"),
            ("fuzz_presets", "recursion_depth",
             "ALTER TABLE fuzz_presets ADD COLUMN recursion_depth INTEGER NOT NULL DEFAULT 2"),
            ("fuzz_presets", "content_check",
             "ALTER TABLE fuzz_presets ADD COLUMN content_check TEXT"),
            # 14.4: one JSON blob for method/post/headers/proxy/calibration/
            # filters (explicit columns would need a migration per option).
            ("fuzz_jobs", "options",
             "ALTER TABLE fuzz_jobs ADD COLUMN options TEXT"),
            ("fuzz_presets", "options",
             "ALTER TABLE fuzz_presets ADD COLUMN options TEXT"),
        ):
            try:
                conn.execute(ddl)
                conn.commit()
            except sqlite3.OperationalError as exc:
                if "duplicate column" not in str(exc).lower():
                    raise
        _ALTERED.add(key)
    finally:
        conn.close()


def _ensure_presets(db_path: Path) -> None:
    conn = get_conn(db_path)
    try:
        conn.executescript(PRESETS_SCHEMA)
        conn.commit()
    finally:
        conn.close()


def create_preset(db_path: Path, name: str, target_template: str, mode: str,
                   lists1: list[str], lists2: list[str] | None, rate: int,
                   recursion_depth: int = 2,
                   content_check: str | None = None,
                   options: dict | None = None) -> int:
    import json as _json

    _ensure_presets(db_path)
    _ensure_fuzz_columns(db_path)
    name = name.strip()[:60]
    if not name:
        raise ValueError("preset needs a name")
    if mode not in ("single", "cluster"):
        raise ValueError(f"bad mode {mode!r}")
    opts = options or {}
    opts_method = str(opts.get("method", "GET")).upper()
    opts_body = str(opts.get("post_data", ""))
    has_marker = (target_template == "AUTO" or "FUZZ" in target_template
                  or (opts_method == "POST" and "FUZZ" in opts_body))
    if not has_marker:
        raise ValueError("template must contain FUZZ (URL or POST body) or be AUTO")
    depth = max(0, min(5, int(recursion_depth)))
    if content_check not in (None, "lfi"):
        raise ValueError(f"bad content_check {content_check!r}")
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO fuzz_presets(name, target_template, mode, lists1, "
            "lists2, rate, recursion_depth, content_check, options, created_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (name, target_template, mode, _json.dumps(lists1),
             _json.dumps(lists2) if lists2 is not None else None,
             max(1, int(rate)), depth, content_check,
             _json.dumps(options) if options else None, now_iso()),
        )
        conn.commit()
        return int(cur.lastrowid)
    except sqlite3.IntegrityError:
        raise ValueError(f"preset {name!r} already exists")
    finally:
        conn.close()


def list_presets(db_path: Path) -> list[dict]:
    _ensure_presets(db_path)
    conn = get_conn(db_path)
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM fuzz_presets ORDER BY id")]
    finally:
        conn.close()


def get_preset(db_path: Path, preset_id: int) -> dict | None:
    _ensure_presets(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute("SELECT * FROM fuzz_presets WHERE id=?",
                           (preset_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def delete_preset(db_path: Path, preset_id: int) -> bool:
    _ensure_presets(db_path)
    conn = get_conn(db_path)
    try:
        cur = conn.execute("DELETE FROM fuzz_presets WHERE id=?", (preset_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def tech_for_host(db_path: Path, hostname: str) -> list[dict]:
    """Tech rows of one host — checks cross-reference these (e.g. OpenSSL)."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT t.software_name, t.version, t.detection_source "
            "FROM tech_stack t JOIN hosts h ON h.id=t.host_id "
            "WHERE h.hostname=?",
            (hostname,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ---- Phase 4: attack-surface graph helpers ----

def current_scan_id(db_path: Path) -> int | None:
    from app.runtime import current
    ctx = current.get()
    if ctx and ctx["project"].db_path == db_path:
        return ctx["scan_id"]
    conn = get_conn(db_path)
    try:
        row = conn.execute("SELECT MAX(id) AS m FROM scans").fetchone()
        return int(row["m"]) if row and row["m"] is not None else None
    finally:
        conn.close()


def list_endpoints(db_path: Path, limit: int = 300) -> list[dict]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT h.hostname, e.path, e.query, e.method, e.service_id, e.resolution, e.source, s.scheme, s.port FROM endpoints e "
            "JOIN hosts h ON h.id=e.host_id LEFT JOIN services s ON s.id=e.service_id "
            "WHERE e.resolution NOT IN ('legacy-split','legacy-merged') ORDER BY h.hostname, e.path LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def upsert_unconfirmed_host(db_path: Path, hostname: str, scan_id: int | None) -> int:
    """Hard Rule 6: off-domain references become 'unknown' hosts, never silent."""
    parts = hostname.lower().split(".")
    parent = ".".join(parts[-2:]) if len(parts) >= 2 else hostname.lower()
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT id, status FROM hosts WHERE hostname=?", (hostname.lower(),)
        ).fetchone()
        if row is None:
            cur = conn.execute(
                "INSERT INTO hosts(hostname, parent_domain, is_root, status, "
                "first_seen_scan_id, last_seen_scan_id) VALUES(?, ?, 0, 'unknown', ?, ?)",
                (hostname.lower(), parent, scan_id, scan_id),
            )
            conn.commit()
            return int(cur.lastrowid)
        # Never overwrite a known alive/dead verdict with 'unknown'.
        return int(row["id"])
    finally:
        conn.close()


def add_relationship(
    db_path: Path, source_host_id: int, target_host_id: int | None,
    kind: str, evidence: str | None, scan_id: int | None,
    source_service_id: int | None = None, target_service_id: int | None = None,
) -> int | None:
    """Persist a service-attributed edge without guessing legacy identities."""
    if kind not in ("calls_api", "links_to", "cors_allows", "possible_origin_of"):
        raise ValueError(f"bad relation_kind {kind!r}")
    conn = get_conn(db_path)
    try:
        conn.execute('BEGIN IMMEDIATE')
        for hid, sid in ((source_host_id, source_service_id), (target_host_id, target_service_id)):
            if sid is not None:
                row = conn.execute('SELECT host_id FROM services WHERE id=?', (sid,)).fetchone()
                if row is None or row[0] != hid:
                    raise ValueError('relationship service does not belong to its host')
        duplicate = conn.execute(
            'SELECT id FROM relationships WHERE source_host_id=? AND target_host_id IS ? '
            'AND relation_kind=? AND scan_id IS ? AND source_service_id IS ? AND target_service_id IS ?',
            (source_host_id,target_host_id,kind,scan_id,source_service_id,target_service_id)).fetchone()
        if duplicate:
            return None
        cursor = conn.execute(
            'INSERT INTO relationships(source_host_id,target_host_id,relation_kind,evidence,scan_id,'
            'source_service_id,target_service_id) VALUES(?,?,?,?,?,?,?)',
            (source_host_id,target_host_id,kind,evidence,scan_id,source_service_id,target_service_id))
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def list_relationships(db_path: Path) -> list[dict]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT r.id, r.source_host_id, r.target_host_id, r.source_service_id, r.target_service_id, r.relation_kind, "
            "r.evidence, r.scan_id, s.hostname AS source_host, "
            "t.hostname AS target_host "
            "FROM relationships r "
            "JOIN hosts s ON s.id=r.source_host_id "
            "LEFT JOIN hosts t ON t.id=r.target_host_id "
            "ORDER BY r.id LIMIT 2000"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def host_finding_summary(db_path: Path) -> list[dict]:
    """One row per host: status + finding count per WSTG category (for graph)."""
    conn = get_conn(db_path)
    try:
        hosts = conn.execute(
            "SELECT id, hostname, status FROM hosts ORDER BY hostname"
        ).fetchall()
        out: list[dict] = []
        for h in hosts:
            cats = conn.execute(
                "SELECT category, COUNT(*) AS n FROM findings "
                "WHERE host_id=? GROUP BY category", (h["id"],)
            ).fetchall()
            out.append({
                "id": int(h["id"]), "hostname": h["hostname"],
                "status": h["status"],
                "categories": {c["category"]: int(c["n"]) for c in cats},
            })
        return out
    finally:
        conn.close()


# ---- Phase 6: fuzz jobs ----

def create_fuzz_job(db_path: Path, target: str, mode: str, keyword1: str,
                     keyword2: str | None, lists_1: list[str], lists_2: list[str] | None,
                     rate: int, approved_by: str, recursion_depth: int = 2,
                     content_check: str | None = None,
                     options: dict | None = None) -> int:
    import json as _json

    _ensure_fuzz_columns(db_path)
    depth = max(0, min(5, int(recursion_depth)))
    if content_check not in (None, "lfi"):
        raise ValueError(f"bad content_check {content_check!r}")
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO fuzz_jobs(target, mode, keyword1, keyword2, lists1, "
            "lists2, rate, status, approved_by, started_at, recursion_depth, "
            "content_check, options) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)",
            (target, mode, keyword1, keyword2, _json.dumps(lists_1),
             _json.dumps(lists_2) if lists_2 is not None else None,
             rate, approved_by, now_iso(), depth, content_check,
             _json.dumps(options) if options else None),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_fuzz_job(db_path: Path, job_id: int) -> dict | None:
    _ensure_fuzz_columns(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute("SELECT * FROM fuzz_jobs WHERE id=?", (job_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_fuzz_jobs(db_path: Path, limit: int = 50) -> list[dict]:
    conn = get_conn(db_path)
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM fuzz_jobs ORDER BY id DESC LIMIT ?", (limit,))]
    finally:
        conn.close()


def finish_fuzz_job(db_path: Path, job_id: int, status: str, engine: str,
                    hits: int, suggestions: int) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE fuzz_jobs SET status=?, engine=?, hits=?, suggestions=?, "
            "finished_at=? WHERE id=?",
            (status, engine, hits, suggestions, now_iso(), job_id),
        )
        conn.commit()
    finally:
        conn.close()


# ---- Phase 8.5: scan checkpoints (resumption) ----

def mark_checkpoint_done(db_path: Path, scan_id: int, collector_name: str) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute(
            "INSERT INTO scan_checkpoints(scan_id, collector_name, status, "
            "finished_at) VALUES(?, ?, 'done', ?) "
            "ON CONFLICT(scan_id, collector_name) DO UPDATE SET "
            "status='done', finished_at=excluded.finished_at",
            (scan_id, collector_name, now_iso()),
        )
        conn.commit()
    finally:
        conn.close()


def checkpoint_done(db_path: Path, scan_id: int) -> set[str]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT collector_name FROM scan_checkpoints "
            "WHERE scan_id=? AND status='done'", (scan_id,)).fetchall()
        return {str(r["collector_name"]) for r in rows}
    finally:
        conn.close()


def mark_checkpoint_started(db_path: Path, scan_id: int, collector_name: str) -> None:
    """Record started_at when a tier is submitted. Refreshes the timestamp on
    a re-submitted (non-done) row so resumed runs measure the actual re-run,
    never the dead time since the interrupt; never touches done rows.

    NOTE: finished_at is NOT NULL in this table (pre-Phase-10 schema), so a
    fresh row is seeded with finished_at == started_at as a placeholder. It
    is always overwritten by mark_checkpoint_done, and the ETA query only
    ever reads status='done' rows — a placeholder on a non-done row can never
    leak into an estimate.
    """
    now = now_iso()
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "UPDATE scan_checkpoints SET started_at=?, status='running' "
            "WHERE scan_id=? AND collector_name=? AND status != 'done'",
            (now, scan_id, collector_name),
        )
        if cur.rowcount == 0:
            conn.execute(
                "INSERT OR IGNORE INTO scan_checkpoints(scan_id, collector_name, "
                "status, started_at, finished_at) VALUES(?, ?, 'running', ?, ?)",
                (scan_id, collector_name, now, now),
            )
        conn.commit()
    finally:
        conn.close()


def collector_duration_estimate(db_path: Path, collector_name: str) -> float | None:
    """Average seconds for one collector over the SAME project's last 5
    completed scans. None when there's no history (caller falls back to seed
    guesses). finished_at-started_at only; rows predating started_at are
    ignored, never averaged as zero."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT (julianday(c.finished_at) - julianday(c.started_at)) * 86400.0 AS secs "
            "FROM scan_checkpoints c JOIN scans s ON s.id=c.scan_id "
            "WHERE c.collector_name=? AND c.status='done' "
            "AND c.started_at IS NOT NULL AND c.finished_at IS NOT NULL "
            "AND s.status='done' "
            "ORDER BY s.id DESC LIMIT 5",
            (collector_name,),
        ).fetchall()
        secs = [float(r["secs"]) for r in rows
                if r["secs"] is not None and float(r["secs"]) >= 0]
        if not secs:
            return None
        return sum(secs) / len(secs)
    finally:
        conn.close()


def mark_checkpoint_result(db_path: Path, scan_id: int, collector_name: str, status: str) -> None:
    """Record done/partial/failed without claiming incomplete collectors succeeded."""
    conn = get_conn(db_path)
    try:
        conn.execute("UPDATE scan_checkpoints SET status=?, finished_at=? WHERE scan_id=? AND collector_name=?", (status, now_iso(), scan_id, collector_name))
        conn.commit()
    finally:
        conn.close()


# ---- Phase 17.10: retest lifecycle + finding assessments ----

def ensure_lifecycle_schema(db_path: Path) -> None:
    """Idempotent CREATE for project DBs made before 17.10 (once per path)."""
    key = str(db_path)
    if key in _ENSURED:
        return
    conn = get_conn(db_path)
    try:
        conn.executescript(_LIFECYCLE_SCHEMA)
        conn.commit()
        _ENSURED.add(key)
    finally:
        conn.close()


def finding_detail_row(db_path: Path, finding_id: int) -> dict | None:
    """One finding with its host/endpoint context (finding detail page)."""
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT f.id, f.service_id, f.scan_id, f.category, f.kind, f.value, "
            "f.raw_json, f.created_at, h.id AS host_id, h.hostname, "
            "e.method AS endpoint_method, "
            "e.path || CASE WHEN e.query!='' THEN '?'||e.query ELSE '' END AS endpoint_path "
            "FROM findings f JOIN hosts h ON h.id=f.host_id "
            "LEFT JOIN endpoints e ON e.id=f.endpoint_id WHERE f.id=?",
            (finding_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def matches_for_finding(db_path: Path, finding_id: int) -> list[dict]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT id AS match_id, playbook_id, status, result, approved_by, "
            "approved_at FROM playbook_matches WHERE finding_id=? ORDER BY id",
            (finding_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_lifecycle_row(db_path: Path, finding_id: int, state: str,
                      actor: str, note: str, evidence_ref: str | None) -> int:
    """Append one lifecycle event. Never updates or deletes prior rows."""
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "INSERT INTO finding_lifecycle(finding_id, state, actor, note, "
            "evidence_ref, created_at) VALUES(?, ?, ?, ?, ?, ?)",
            (finding_id, state, actor, note, evidence_ref, now_iso()),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_lifecycle(db_path: Path, finding_id: int) -> list[dict]:
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT id, finding_id, state, actor, note, evidence_ref, created_at "
            "FROM finding_lifecycle WHERE finding_id=? ORDER BY id",
            (finding_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def latest_lifecycle_states(db_path: Path) -> dict[int, str]:
    """{finding_id: newest state} — findings without history stay 'open'."""
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT l.finding_id, l.state FROM finding_lifecycle l "
            "JOIN (SELECT finding_id, MAX(id) AS mid FROM finding_lifecycle "
            "GROUP BY finding_id) m ON m.mid=l.id"
        ).fetchall()
        return {int(r["finding_id"]): str(r["state"]) for r in rows}
    finally:
        conn.close()


def add_retest(db_path: Path, finding_id: int, playbook_id: str,
               service_id: int | None, service_url: str | None,
               inputs_json: str, operator: str) -> int:
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO retests(finding_id, playbook_id, service_id, service_url, "
            "inputs_json, status, operator, created_at) "
            "VALUES(?, ?, ?, ?, ?, 'planned', ?, ?)",
            (finding_id, playbook_id, service_id, service_url, inputs_json,
             operator, now_iso()),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_retest(db_path: Path, retest_id: int) -> dict | None:
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM retests WHERE id=?", (retest_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_retests(db_path: Path, finding_id: int | None = None,
                 limit: int = 500) -> list[dict]:
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        if finding_id is None:
            rows = conn.execute(
                "SELECT * FROM retests ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM retests WHERE finding_id=? ORDER BY id",
                (finding_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def claim_retest_running(db_path: Path, retest_id: int) -> bool:
    """planned -> running under one immediate transaction. False when the row
    is gone or was already claimed (a second run would double-count stats)."""
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "UPDATE retests SET status='running' WHERE id=? AND status='planned'",
            (retest_id,))
        conn.commit()
        return cur.rowcount == 1
    finally:
        conn.close()


def finish_retest(db_path: Path, retest_id: int, status: str,
                  result_json: str, service_url: str | None) -> None:
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE retests SET status=?, result_json=?, service_url=COALESCE(?, service_url), "
            "finished_at=? WHERE id=?",
            (status, result_json, service_url, now_iso(), retest_id))
        conn.commit()
    finally:
        conn.close()


def save_assessment(db_path: Path, finding_id: int, fields: dict,
                    updated_by: str) -> None:
    """Operator-authored report fields. Score is text (validated by caller)."""
    ensure_lifecycle_schema(db_path)
    keys = ("cvss_version", "cvss_vector", "cvss_score", "cvss_justification",
            "wstg_id", "wstg_version", "impact", "reproduction", "constraints")
    values = [str(fields.get(k) or "") for k in keys]
    conn = get_conn(db_path)
    try:
        conn.execute(
            "INSERT INTO finding_assessments(finding_id, cvss_version, cvss_vector, "
            "cvss_score, cvss_justification, wstg_id, wstg_version, impact, "
            "reproduction, constraints, updated_at, updated_by) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(finding_id) DO UPDATE SET cvss_version=excluded.cvss_version, "
            "cvss_vector=excluded.cvss_vector, cvss_score=excluded.cvss_score, "
            "cvss_justification=excluded.cvss_justification, wstg_id=excluded.wstg_id, "
            "wstg_version=excluded.wstg_version, impact=excluded.impact, "
            "reproduction=excluded.reproduction, constraints=excluded.constraints, "
            "updated_at=excluded.updated_at, updated_by=excluded.updated_by",
            (finding_id, *values, now_iso(), updated_by),
        )
        conn.commit()
    finally:
        conn.close()


def get_assessment(db_path: Path, finding_id: int) -> dict | None:
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM finding_assessments WHERE finding_id=?",
            (finding_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def service_source(db_path: Path, service_id: int) -> str | None:
    """Resolved source of one service (scheme://host:port), None when the
    service row is gone — retest uses this to detect a moved/changed source."""
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT sv.scheme, sv.port, h.hostname FROM services sv "
            "JOIN hosts h ON h.id=sv.host_id WHERE sv.id=?",
            (service_id,)).fetchone()
        if row is None:
            return None
        authority = f"[{row['hostname']}]" if ":" in row["hostname"] else row["hostname"]
        return f"{row['scheme']}://{authority}:{row['port']}"
    finally:
        conn.close()


def list_assessments(db_path: Path) -> dict[int, dict]:
    ensure_lifecycle_schema(db_path)
    conn = get_conn(db_path)
    try:
        rows = conn.execute("SELECT * FROM finding_assessments").fetchall()
        return {int(r["finding_id"]): dict(r) for r in rows}
    finally:
        conn.close()
