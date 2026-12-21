"""SQLite helpers — one file per project. Explicit, boring, stdlib only."""

from __future__ import annotations

import json
import os
import sqlite3
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

#: How long a stored endpoint capture stays authoritative (G-29). A capture
#: older than this is re-taken on the next scan, so evidence does not outlive
#: the page it describes. Override with UDJAT_CAPTURE_TTL_SECONDS
#: (0 = always re-capture, which is the refresh-every-scan behaviour).
CAPTURE_TTL_SECONDS = float(os.environ.get('UDJAT_CAPTURE_TTL_SECONDS',
                                           7 * 24 * 3600))

#: Filesystems whose locking cannot be trusted for a live SQLite file. The
#: Kali checkout is a VMware shared folder: measured 2026-11-01, a scan died
#: at ~90s with ``sqlite3.OperationalError: disk I/O error`` inside
#: ``BEGIN IMMEDIATE`` while every read still worked.
SHARED_FSTYPES = {"vmhgfs", "fuse.vmhgfs-fuse", "vboxsf", "9p", "cifs",
                  "smbfs", "nfs", "nfs4"}


def on_shared_mount(path) -> bool:
    """True when ``path`` lives on a network/VM share (SQLite read-only)."""
    target = str(Path(path).resolve())
    try:
        mounts = Path("/proc/mounts").read_text(encoding="utf-8",
                                                errors="replace").splitlines()
    except OSError:
        return False
    best, fstype = "", ""
    for line in mounts:
        parts = line.split()
        if len(parts) < 3:
            continue
        point = parts[1].replace("\040", " ")
        if target == point or target.startswith(point.rstrip("/") + "/"):
            if len(point) >= len(best):
                best, fstype = point, parts[2]
    return fstype in SHARED_FSTYPES


def _local_root() -> Path:
    override = os.environ.get("UDJAT_DB_DIR")
    if override:
        return Path(override)
    return Path.home() / ".local" / "share" / "udjat" / "projects"


def local_state_root() -> Path:
    """Local directory for runtime state that must not live on a share.

    SQLite on hgfs/vboxsf/cifs corrupts under concurrent writes and a single
    failed lock aborts the whole scan, so anything written per request belongs
    on local disk even when the sources are on a shared folder.
    """
    root = _local_root().parent
    root.mkdir(parents=True, exist_ok=True)
    return root


def db_path_for(project_dir, name: str | None = None) -> Path:
    """The DB a project should actually write to.

    Shared folders keep the project files (settings, scope, reports) but the
    live SQLite database moves to local disk, because a single failed lock
    there aborts the whole scan. Set ``UDJAT_DB_DIR`` to choose another root.
    """
    project_dir = Path(project_dir)
    legacy = project_dir / "project.db"
    root = _local_root()
    if os.environ.get("UDJAT_DB_DIR") is None and not on_shared_mount(project_dir):
        return legacy
    local = root / (name or project_dir.name) / "project.db"
    if not local.exists() and legacy.is_file():
        try:
            local.parent.mkdir(parents=True, exist_ok=True)
            src = sqlite3.connect(f"file:{legacy}?mode=ro", uri=True, timeout=30)
            try:
                dst = sqlite3.connect(str(local), timeout=30)
                try:
                    src.backup(dst)
                finally:
                    dst.close()
            finally:
                src.close()
        except sqlite3.Error:
            local.unlink(missing_ok=True)
    return local


def project_db_exists(project_dir) -> bool:
    return db_path_for(project_dir).exists()


SCHEMA = """
CREATE TABLE IF NOT EXISTS project_meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL,
  target TEXT,                  -- scan root (multi-target projects)
  owner_pid INTEGER,             -- process that owns this run (liveness)
  heartbeat_at TEXT              -- last proof that owner is still alive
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
  content_diff_json TEXT,         -- {title_changed, added_links, ...}; never a body
  session_name TEXT,              -- provenance only, never cookies
  role TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(scan_id, host, path)
);

CREATE TABLE IF NOT EXISTS endpoint_captures (
  endpoint_id INTEGER PRIMARY KEY REFERENCES endpoints(id),
  scan_id INTEGER REFERENCES scans(id),
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  url TEXT NOT NULL,
  status TEXT NOT NULL,            -- pending | captured | skipped | error
  classification TEXT,             -- same labels as crawl_mode_diffs
  anon_json TEXT,                  -- redacted observation, never the body
  auth_json TEXT,
  error TEXT,
  captured_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoint_forms (
  id INTEGER PRIMARY KEY,
  endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
  action TEXT NOT NULL,
  action_path TEXT NOT NULL,
  method TEXT NOT NULL,
  fields_json TEXT NOT NULL,
  buttons_json TEXT NOT NULL DEFAULT '[]',  -- submit-button NAMES only
  source_mode TEXT NOT NULL,          -- anon | auth | both
  seen_at TEXT NOT NULL,
  UNIQUE(endpoint_id, action, method)
);

CREATE TABLE IF NOT EXISTS endpoint_params (
  id INTEGER PRIMARY KEY,
  endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
  name TEXT NOT NULL,
  source_mode TEXT NOT NULL,          -- anon | auth | both
  seen_at TEXT NOT NULL,
  UNIQUE(endpoint_id, name)
);

-- Page -> page edges.  `relationships` stays host-level; this table answers
-- the different question "which exact endpoint/page led to which endpoint".
-- target_endpoint_id is nullable because a link can name a URL that has not
-- been registered as an endpoint yet.  target_url is query-free on purpose:
-- query strings may carry tokens and are not needed to identify the edge.
CREATE TABLE IF NOT EXISTS endpoint_edges (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  source_endpoint_id INTEGER REFERENCES endpoints(id),
  source_url TEXT NOT NULL,
  target_endpoint_id INTEGER REFERENCES endpoints(id),
  target_url TEXT NOT NULL,
  relation_kind TEXT NOT NULL,        -- links_to | calls_api | form_submit | redirect | websocket
  method TEXT,
  evidence TEXT,
  source_mode TEXT,                   -- anon | auth | both | unknown
  first_seen_scan_id INTEGER,
  last_seen_scan_id INTEGER,
  seen_at TEXT NOT NULL
);

-- Per-input provenance.  endpoint_forms/endpoint_params keep the input itself;
-- this table keeps WHO discovered it, and allows more than one source for the
-- same parameter/form (the old source_mode column cannot represent that).
CREATE TABLE IF NOT EXISTS endpoint_input_sources (
  id INTEGER PRIMARY KEY,
  endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
  input_kind TEXT NOT NULL,           -- param | form | form_field
  name TEXT NOT NULL,
  action TEXT,
  method TEXT,
  discovery_source TEXT NOT NULL,
  source_mode TEXT,
  first_seen_scan_id INTEGER,
  last_seen_scan_id INTEGER,
  seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS endpoint_forms_endpoint ON endpoint_forms(endpoint_id);
CREATE INDEX IF NOT EXISTS endpoint_params_endpoint ON endpoint_params(endpoint_id);
CREATE INDEX IF NOT EXISTS endpoint_edges_source ON endpoint_edges(source_endpoint_id);
CREATE INDEX IF NOT EXISTS endpoint_edges_target ON endpoint_edges(target_endpoint_id);
CREATE INDEX IF NOT EXISTS endpoint_input_sources_endpoint
  ON endpoint_input_sources(endpoint_id, input_kind, name);
CREATE UNIQUE INDEX IF NOT EXISTS endpoint_edges_identity
  ON endpoint_edges(COALESCE(source_endpoint_id, 0), target_url,
                    relation_kind, COALESCE(method, ''), COALESCE(source_mode, ''));
CREATE UNIQUE INDEX IF NOT EXISTS endpoint_input_sources_identity
  ON endpoint_input_sources(endpoint_id, input_kind, name,
                            COALESCE(action, ''), COALESCE(method, ''),
                            discovery_source, COALESCE(source_mode, ''));

-- Per-check execution history for the bounded active_web collector.  One row
-- per selected family per scan/manual run; no request bodies or tokens.
CREATE TABLE IF NOT EXISTS active_web_runs (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  check_id TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'scan',     -- scan | manual
  status TEXT NOT NULL,                    -- finding|clean|blocked|error
  safe_default BOOLEAN NOT NULL DEFAULT 0,
  findings INTEGER NOT NULL DEFAULT 0,
  requests INTEGER NOT NULL DEFAULT 0,
  detail TEXT,
  checked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS active_web_runs_check
  ON active_web_runs(check_id, checked_at);

-- Object identifiers observed in authenticated GET responses. Each row binds
-- one generic id-shaped value to the exact route and the session that
-- received it, so the read-only authz matrix can replay it under a peer
-- session. Ambient names, emails and full bodies are never stored here.
CREATE TABLE IF NOT EXISTS object_ids (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  endpoint_id INTEGER REFERENCES endpoints(id),
  host TEXT NOT NULL,
  route TEXT NOT NULL,
  url TEXT NOT NULL,
  session TEXT NOT NULL,
  field TEXT NOT NULL,
  object_type TEXT,
  value TEXT NOT NULL,
  source TEXT NOT NULL,                 -- body | path
  seen_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS object_ids_observation
  ON object_ids(COALESCE(scan_id, 0), host, route, field, value, session);
CREATE INDEX IF NOT EXISTS object_ids_session ON object_ids(session, route);
CREATE INDEX IF NOT EXISTS object_ids_scan ON object_ids(scan_id);

-- One authorized onboarding POST per named action and session. The claim row
-- is written BEFORE the request, so a crash cannot turn one attempt into two.
CREATE TABLE IF NOT EXISTS onboarding_actions (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  session TEXT NOT NULL,
  status TEXT NOT NULL,                 -- posting | existing | verified | posted | failed | error
  post_status INTEGER,
  verify_status INTEGER,
  detail TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(name, session)
);

CREATE TABLE IF NOT EXISTS scan_checkpoints (
  scan_id INTEGER NOT NULL REFERENCES scans(id),
  collector_name TEXT NOT NULL,
  status TEXT NOT NULL,                 -- done
  started_at TEXT,                      -- Phase 10: set at tier submit (nullable for old rows)
  finished_at TEXT NOT NULL,
  detail TEXT,                          -- blocking reasons why a row is partial/failed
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

# Hot-path indexes, kept in one place so both a new project (init_project_db)
# and an existing one (the lazy ensure in get_conn) receive exactly the same
# set.  The dedupe query in add_finding() filters on
# (scan_id, host_id, kind, value); the old plan used finding_service
# (service_id) with almost no selectivity.  At 5k findings, 300 lookups took
# 0.211s before this index and 0.007s after it (30x), and the plan stays
# stable as the project grows.
QUERY_INDEXES = """
CREATE INDEX IF NOT EXISTS findings_dedupe
  ON findings(scan_id, host_id, kind, value, endpoint_id);
CREATE INDEX IF NOT EXISTS endpoints_scan ON endpoints(first_seen_scan_id);
CREATE INDEX IF NOT EXISTS endpoints_host_path ON endpoints(host_id, path);
CREATE INDEX IF NOT EXISTS matches_finding
  ON playbook_matches(finding_id, playbook_id);
"""

SCHEMA += QUERY_INDEXES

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
    # Tagged key: this cache is shared with the other guarded ALTERs, and a
    # bare path made the first of them mark the database as "already
    # altered" for all the rest (measured 2026-10-31: every scan POST on a
    # pre-ownership project DB returned 500 because this function ran
    # first and the scan-owner ALTER was skipped).
    key = "checkpoints:" + str(db_path)
    if key in _ALTERED:
        return
    conn = get_conn(db_path)
    try:
        for statement in (
            "ALTER TABLE scan_checkpoints ADD COLUMN started_at TEXT",
            "ALTER TABLE scan_checkpoints ADD COLUMN detail TEXT",
        ):
            try:
                conn.execute(statement)
                conn.commit()
            except sqlite3.OperationalError as exc:
                if "duplicate column" not in str(exc).lower():
                    raise
        _ALTERED.add(key)
    finally:
        conn.close()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# A database file keeps its journal mode, so one successful pragma per file per
# process is enough. Re-asserting it on every connection is a write while an
# index page holds hundreds of connections: /projects took 27.6s for 237
# projects over the Kali box's VMware share, one connection at a time.
_WAL_ENSURED: set[str] = set()
#: A project created before QUERY_INDEXES existed gets them on its first
#: connection in this process.  The set keeps that to one write per DB path;
#: a read-only DB keeps working (the index write fails, the read does not).
_INDEX_ENSURED: set[str] = set()


def _ensure_query_indexes(conn: sqlite3.Connection, key: str) -> None:
    if key in _INDEX_ENSURED:
        return
    try:
        conn.executescript(QUERY_INDEXES)
        conn.commit()
    except sqlite3.Error:
        return
    _INDEX_ENSURED.add(key)


def _enable_wal(conn: sqlite3.Connection) -> bool:
    """Readers must not block writers (G-40).

    In the default rollback journal a writer waits for every reader and a
    reader waits for the writer, so collectors running side by side on one
    project DB produced 'database is locked' even with a 30s busy timeout
    (measured 2026-11-01 on demo.example.test: tech_fingerprint died at 89s
    while crawl_modes was persisting 286 rows). WAL lets readers proceed
    during a write, which is exactly the shape of this workload.

    Applied per connection because the setting is per database file and older
    project files were created before it. A file that cannot take the pragma
    (read-only, corrupt) keeps its old behaviour and reports the real error on
    the operation the caller actually wanted.
    """
    try:
        conn.execute('PRAGMA journal_mode=WAL')
        return True
    except sqlite3.Error:
        return False


class WriteBlocked(RuntimeError):
    """The project database rejects writes, so a scan must not pretend to run."""


def _repair_permissions(db_path: Path) -> bool:
    """Give the SQLite files owner-write once. True when something changed."""
    changed = False
    for suffix in ("", "-wal", "-shm"):
        path = Path(str(db_path) + suffix)
        try:
            if path.exists() and not path.stat().st_mode & 0o200:
                path.chmod(0o644)
                changed = True
        except OSError:
            return changed
    return changed


def probe_write(db_path: Path) -> None:
    """Fail early when the project DB cannot be written.

    A read-only `-wal` (or a database a share maps read-only) does not stop a
    scan: every write fails, each capture is logged as one warning, and the run
    still ends as though it had done the work. Measured 2026-11-01 on
    demo.example.test: 248 capture writes failed with "attempt to write a
    readonly database" in a single scan, all of them while it reported
    `running`.
    """
    blocked = ""
    for attempt in (0, 1):
        conn = get_conn(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT OR REPLACE INTO project_meta(key, value) "
                         "VALUES('__write_probe__', 'x')")
            conn.execute("DELETE FROM project_meta WHERE key='__write_probe__'")
            conn.commit()
            return
        except sqlite3.OperationalError as exc:
            blocked = str(exc)
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
        finally:
            conn.close()
        if attempt or not _repair_permissions(db_path):
            break
    raise WriteBlocked(
        f"project database {db_path} rejects writes ({blocked}); a read-only "
        "-wal or a read-only mount makes every finding and capture fail. Fix "
        "the permissions of the db, -wal and -shm files or move the project off "
        "the read-only share, then start the scan again.")


def get_conn(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    key = str(db_path)
    if key not in _WAL_ENSURED and _enable_wal(conn):
        _WAL_ENSURED.add(key)
    _ensure_query_indexes(conn, key)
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
    ensure_scan_target_column(db_path)
    ensure_target_model_schema(db_path)


_ACTIVE_WEB_READY: set[str] = set()


def ensure_active_web_schema(db_path: Path) -> None:
    """Create the per-check history table in project DBs made before it."""
    key = str(db_path)
    if key in _ACTIVE_WEB_READY:
        return
    conn = get_conn(db_path)
    try:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS active_web_runs (
          id INTEGER PRIMARY KEY,
          scan_id INTEGER REFERENCES scans(id),
          check_id TEXT NOT NULL,
          source TEXT NOT NULL DEFAULT 'scan',
          status TEXT NOT NULL,
          safe_default BOOLEAN NOT NULL DEFAULT 0,
          findings INTEGER NOT NULL DEFAULT 0,
          requests INTEGER NOT NULL DEFAULT 0,
          detail TEXT,
          checked_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS active_web_runs_check
          ON active_web_runs(check_id, checked_at);
        """)
        conn.commit()
        _ACTIVE_WEB_READY.add(key)
    finally:
        conn.close()


def add_active_web_run(db_path: Path, *, check_id: str, status: str,
                       safe_default: bool = False, findings: int = 0,
                       requests: int = 0, detail: str = "",
                       scan_id: int | None = None, source: str = "scan",
                       checked_at: str | None = None) -> int:
    """Append one check outcome.  Never stores a body, token or credential."""
    ensure_active_web_schema(db_path)
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO active_web_runs(scan_id, check_id, source, status, "
            "safe_default, findings, requests, detail, checked_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (scan_id, str(check_id), str(source), str(status),
             1 if safe_default else 0, int(findings), int(requests),
             str(detail or "")[:500], checked_at or now_iso()))
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_active_web_runs(db_path: Path, limit: int = 100,
                         check_id: str | None = None,
                         scan_id: int | None = None) -> list[dict]:
    """Newest per-check history, bounded and read-only."""
    ensure_active_web_schema(db_path)
    sql = ("SELECT id, scan_id, check_id, source, status, safe_default, "
           "findings, requests, detail, checked_at FROM active_web_runs")
    where: list[str] = []
    params: list = []
    if check_id:
        where.append("check_id=?")
        params.append(str(check_id))
    if scan_id is not None:
        where.append("scan_id=?")
        params.append(int(scan_id))
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 1000)))
    conn = get_conn(db_path)
    try:
        return [dict(row) for row in conn.execute(sql, params)]
    finally:
        conn.close()


_OBJECT_IDS_READY: set[str] = set()


_OBJECT_IDS_COLUMNS = (
    "id, scan_id, endpoint_id, host, route, url, session, field, "
    "object_type, value, source, seen_at")


def ensure_object_ids_schema(db_path: Path) -> None:
    """Create the identifier table and migrate the pre-scan-scoped form.

    The first layout keyed uniqueness on host/route/field/value/session, so a
    later scan that observed the same object again inserted nothing and its
    rows looked empty. Observations belong to the scan that made them, so the
    key includes scan_id (NULL treated as one bucket) and a legacy table is
    rebuilt in place with its rows preserved.
    """
    key = str(db_path)
    if key in _OBJECT_IDS_READY:
        return
    conn = get_conn(db_path)
    try:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS object_ids (
          id INTEGER PRIMARY KEY,
          scan_id INTEGER REFERENCES scans(id),
          endpoint_id INTEGER REFERENCES endpoints(id),
          host TEXT NOT NULL,
          route TEXT NOT NULL,
          url TEXT NOT NULL,
          session TEXT NOT NULL,
          field TEXT NOT NULL,
          object_type TEXT,
          value TEXT NOT NULL,
          source TEXT NOT NULL,
          seen_at TEXT NOT NULL
        );
        """)
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND "
            "name='object_ids'").fetchone()
        legacy = bool(row and "unique(host, route, field, value, session)"
                      in " ".join(str(row[0] or "").lower().split()))
        if legacy:
            conn.executescript(f"""
            ALTER TABLE object_ids RENAME TO object_ids_legacy;
            CREATE TABLE object_ids (
              id INTEGER PRIMARY KEY,
              scan_id INTEGER REFERENCES scans(id),
              endpoint_id INTEGER REFERENCES endpoints(id),
              host TEXT NOT NULL,
              route TEXT NOT NULL,
              url TEXT NOT NULL,
              session TEXT NOT NULL,
              field TEXT NOT NULL,
              object_type TEXT,
              value TEXT NOT NULL,
              source TEXT NOT NULL,
              seen_at TEXT NOT NULL
            );
            INSERT OR IGNORE INTO object_ids({_OBJECT_IDS_COLUMNS})
              SELECT {_OBJECT_IDS_COLUMNS} FROM object_ids_legacy;
            DROP TABLE object_ids_legacy;
            """)
        conn.executescript("""
        CREATE UNIQUE INDEX IF NOT EXISTS object_ids_observation
          ON object_ids(COALESCE(scan_id, 0), host, route, field, value,
                        session);
        CREATE INDEX IF NOT EXISTS object_ids_session
          ON object_ids(session, route);
        CREATE INDEX IF NOT EXISTS object_ids_scan ON object_ids(scan_id);
        """)
        conn.commit()
        _OBJECT_IDS_READY.add(key)
    finally:
        conn.close()


def add_object_id(db_path: Path, *, session: str, route: str, url: str,
                  field: str, value: str, host: str = "",
                  object_type: str = "", source: str = "body",
                  scan_id: int | None = None,
                  endpoint_id: int | None = None) -> int:
    """Insert one extracted identifier; duplicates in one scan are ignored.

    The value is the only target data stored on purpose: the matrix cannot
    replay an object it cannot name. Bodies, tokens and credentials never
    reach this table. The same object observed again in a later scan is a new
    observation with that scan's id, not a discarded duplicate.
    """
    ensure_object_ids_schema(db_path)
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT OR IGNORE INTO object_ids(scan_id, endpoint_id, host, "
            "route, url, session, field, object_type, value, source, seen_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (scan_id, endpoint_id, str(host or "")[:255], str(route)[:2000],
             str(url)[:4000], str(session)[:80], str(field)[:80],
             str(object_type or "")[:80], str(value)[:128],
             str(source or "body")[:16], now_iso()))
        conn.commit()
        return int(cur.lastrowid or 0)
    finally:
        conn.close()


def list_object_ids(db_path: Path, *, session: str | None = None,
                    scan_id: int | None = None, route: str | None = None,
                    limit: int = 200) -> list[dict]:
    """Newest stored identifiers, filtered and bounded (read-only)."""
    ensure_object_ids_schema(db_path)
    sql = ("SELECT id, scan_id, endpoint_id, host, route, url, session, field, "
           "object_type, value, source, seen_at FROM object_ids")
    where: list[str] = []
    params: list = []
    if session:
        where.append("session=?")
        params.append(str(session))
    if scan_id is not None:
        where.append("scan_id=?")
        params.append(int(scan_id))
    if route:
        where.append("route=?")
        params.append(str(route))
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 2000)))
    conn = get_conn(db_path)
    try:
        return [dict(row) for row in conn.execute(sql, params)]
    finally:
        conn.close()


_ONBOARDING_READY: set[str] = set()


def ensure_onboarding_schema(db_path: Path) -> None:
    """Create the once-per-action/session gate table in older project DBs."""
    key = str(db_path)
    if key in _ONBOARDING_READY:
        return
    conn = get_conn(db_path)
    try:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS onboarding_actions (
          id INTEGER PRIMARY KEY,
          name TEXT NOT NULL,
          session TEXT NOT NULL,
          status TEXT NOT NULL,
          post_status INTEGER,
          verify_status INTEGER,
          detail TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          UNIQUE(name, session)
        );
        """)
        conn.commit()
        _ONBOARDING_READY.add(key)
    finally:
        conn.close()


def claim_onboarding_action(db_path: Path, *, name: str, session: str) -> bool:
    """Reserve the single attempt before it is sent; False if already claimed."""
    ensure_onboarding_schema(db_path)
    conn = get_conn(db_path)
    try:
        stamp = now_iso()
        cur = conn.execute(
            "INSERT OR IGNORE INTO onboarding_actions(name, session, status, "
            "created_at, updated_at) VALUES(?,?,?,?,?)",
            (str(name)[:80], str(session)[:80], "posting", stamp, stamp))
        conn.commit()
        return bool(cur.rowcount)
    finally:
        conn.close()


def get_onboarding_action(db_path: Path, *, name: str,
                          session: str) -> dict | None:
    ensure_onboarding_schema(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT id, name, session, status, post_status, verify_status, "
            "detail, created_at, updated_at FROM onboarding_actions "
            "WHERE name=? AND session=?",
            (str(name)[:80], str(session)[:80])).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def finish_onboarding_action(db_path: Path, *, name: str, session: str,
                             status: str, post_status: int | None = None,
                             verify_status: int | None = None,
                             detail: str = "") -> None:
    ensure_onboarding_schema(db_path)
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE onboarding_actions SET status=?, post_status=?, "
            "verify_status=?, detail=?, updated_at=? WHERE name=? AND session=?",
            (str(status)[:40], post_status, verify_status, str(detail)[:300],
             now_iso(), str(name)[:80], str(session)[:80]))
        conn.commit()
    finally:
        conn.close()


def list_get_endpoints(db_path: Path, limit: int = 1000) -> list[dict]:
    """GET-capable endpoints with their host, for read-only replay stages."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT e.id, e.host_id, e.path, e.query, e.method, e.service_id, "
            "e.source, h.hostname FROM endpoints e "
            "JOIN hosts h ON h.id=e.host_id "
            "WHERE (e.method IS NULL OR upper(e.method)='GET') "
            "AND e.resolution NOT IN ('legacy-split','legacy-merged') "
            "ORDER BY e.id DESC LIMIT ?",
            (max(1, min(int(limit), 10000)),)).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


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


def ensure_scan_owner_columns(db_path: Path) -> None:
    """Guarded ALTER for project DBs created before scan ownership existed.

    Same one-shot pattern as `ensure_scan_checkpoints_started`: an old row has
    no owner, which the reconcile path treats as "unknown", never as alive.
    """
    key = "scanowner:" + str(db_path)
    if key in _ALTERED:
        return
    conn = get_conn(db_path)
    try:
        for column, ddl in (("owner_pid", "ALTER TABLE scans ADD COLUMN owner_pid INTEGER"),
                            ("heartbeat_at", "ALTER TABLE scans ADD COLUMN heartbeat_at TEXT")):
            try:
                conn.execute(ddl)
                conn.commit()
            except sqlite3.OperationalError as exc:
                if "duplicate column" not in str(exc).lower():
                    raise
        _ALTERED.add(key)
    finally:
        conn.close()


def ensure_scan_target_column(db_path: Path) -> None:
    """Guarded ALTER for project DBs created before multi-target scans."""
    key = "scantarget:" + str(db_path)
    if key in _ALTERED:
        return
    conn = get_conn(db_path)
    try:
        try:
            conn.execute("ALTER TABLE scans ADD COLUMN target TEXT")
            conn.commit()
        except sqlite3.OperationalError as exc:
            if "duplicate column" not in str(exc).lower():
                raise
        _ALTERED.add(key)
    finally:
        conn.close()


def create_scan(db_path: Path, target: str | None = None) -> int:
    ensure_scan_owner_columns(db_path)
    ensure_scan_target_column(db_path)
    import os
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO scans(started_at, status, target, owner_pid, heartbeat_at) "
            "VALUES(?, 'running', ?, ?, ?)",
            (now_iso(), target, os.getpid(), now_iso())
        )
        conn.commit()
        scan_id = int(cur.lastrowid)
        # ids are reused (INTEGER PRIMARY KEY without AUTOINCREMENT), but both
        # scan_config:<id> and scan_checkpoints are keyed by that id. Without
        # this cleanup a brand-new scan inherited the previous run's saved
        # collectors and was rejected as a "resume with different collectors"
        # (measured 2026-11-02: three failures in one session), and inherited
        # checkpoint rows would silently skip collectors altogether.
        conn.execute("DELETE FROM project_meta WHERE key=?", (f"scan_config:{scan_id}",))
        conn.execute("DELETE FROM scan_checkpoints WHERE scan_id=?", (scan_id,))
        conn.commit()
        return scan_id
    finally:
        conn.close()


def set_scan_owner(db_path: Path, scan_id: int, pid: int) -> None:
    """Claim a scan row for this process (also used when resuming one)."""
    ensure_scan_owner_columns(db_path)
    conn = get_conn(db_path)
    try:
        conn.execute("UPDATE scans SET owner_pid=?, heartbeat_at=? WHERE id=?",
                     (int(pid), now_iso(), scan_id))
        conn.commit()
    finally:
        conn.close()
    # A claim starts a new run of this id; any marker left by the previous one
    # describes a run that is over. Scan ids are reused (INTEGER PRIMARY KEY
    # without AUTOINCREMENT), so without this the old marker fails the fresh
    # run from second zero — measured 2026-11-02 on demo.example.test, scan 11
    # was reported failed while its thread was still crawling.
    clear_failure_marker(db_path, scan_id)


def touch_scan_heartbeat(db_path: Path, scan_id: int) -> None:
    """Prove the owning process is still working on this scan."""
    ensure_scan_owner_columns(db_path)
    conn = get_conn(db_path)
    try:
        conn.execute("UPDATE scans SET heartbeat_at=? WHERE id=?", (now_iso(), scan_id))
        conn.commit()
    finally:
        conn.close()


def scan_liveness(db_path: Path, scan_id: int) -> dict | None:
    """(status, owner_pid, heartbeat_at, started_at) for the reconcile check."""
    ensure_scan_owner_columns(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT status, owner_pid, heartbeat_at, started_at FROM scans WHERE id=?",
            (scan_id,)).fetchone()
        return dict(row) if row else None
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


def host_parent_domain(db_path: Path, hostname: str) -> str | None:
    """The parent already recorded for a host, if it was seen before."""
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT parent_domain FROM hosts WHERE hostname=?", (hostname,)
        ).fetchone()
        return row["parent_domain"] if row else None
    finally:
        conn.close()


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


def scan_hostnames(project, scan_id: int | None = None) -> list[str]:
    """P3: hosts a collector may use for this scan's target only."""
    from app.scan_targets import scan_hostnames as _impl
    return _impl(project, scan_id)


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


def update_finding_raw_json(db_path: Path, finding_id: int,
                            raw_json: str) -> None:
    """Replace one finding's evidence JSON (verify_claims writes here).

    The row itself is never deleted or re-classified: a finding whose
    evidence no longer reproduces keeps its history and gets an
    ``unverified`` lifecycle row instead.
    """
    conn = get_conn(db_path)
    try:
        conn.execute("UPDATE findings SET raw_json=? WHERE id=?",
                     (raw_json, finding_id))
        conn.commit()
    finally:
        conn.close()


def failure_marker_path(db_path: Path, scan_id: int) -> Path:
    """Sidecar next to the DB: `<project>/scan-<id>.failed.json`."""
    return Path(db_path).parent / f"scan-{scan_id}.failed.json"


def write_failure_marker(db_path: Path, scan_id: int, reason: str) -> Path:
    """Record a failure outside SQLite, so a locked/read-only DB still shows it."""
    import json as _json
    from datetime import datetime, timezone

    path = failure_marker_path(db_path, scan_id)
    payload = {"scan_id": scan_id, "status": "failed",
               "reason": str(reason)[:500],
               "closed_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(_json.dumps(payload), encoding="utf-8")
    os.replace(tmp, path)
    return path


def read_failure_marker(db_path: Path, scan_id: int) -> dict | None:
    import json as _json

    try:
        data = _json.loads(failure_marker_path(db_path, scan_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("status") == "failed" else None


def clear_failure_marker(db_path: Path, scan_id: int) -> bool:
    """Drop the marker for `scan_id`; True when one was removed.

    Best effort by design: callers already compare the marker's close time
    against the run's start, so a marker that cannot be deleted is ignored
    rather than trusted.
    """
    try:
        failure_marker_path(db_path, scan_id).unlink()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def project_index_row(db_path: Path) -> dict:
    """Everything the projects index shows, from one connection.

    The index is the first page an operator sees, and on a mature install it
    walks every project directory. Asking the per-table helpers cost five
    connections per project; over the Kali box's share that was 27.6s for 237
    projects (measured 2026-11-01, control: a single-project API call 1.19s).
    The counts are capped at 500 like `list_matches` so the number on screen
    keeps meaning what it meant before.
    """
    conn = get_conn(db_path)
    try:
        last = conn.execute(
            "SELECT id, started_at, finished_at, status FROM scans "
            "ORDER BY id DESC LIMIT 1").fetchone()
        meta = conn.execute(
            "SELECT value FROM project_meta WHERE key='root_target'").fetchone()
        scans = conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"]
        findings = conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"]
        suggested = conn.execute(
            "SELECT COUNT(*) AS n FROM ("
            "  SELECT m.id FROM playbook_matches m"
            "  JOIN findings f ON f.id=m.finding_id"
            "  JOIN hosts h ON h.id=f.host_id"
            "  WHERE m.status='suggested' ORDER BY m.id DESC LIMIT 500)").fetchone()["n"]
        return {
            "target": str(meta["value"]) if meta else None,
            "scans": int(scans),
            "findings": int(findings),
            "suggested": int(suggested),
            "last_scan": last["started_at"] if last else None,
            "last_status": last["status"] if last else None,
        }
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
            "SELECT f.id, f.service_id, f.endpoint_id, h.hostname, e.method AS endpoint_method, e.path || CASE WHEN e.query!='' THEN '?'||e.query ELSE '' END AS endpoint_path, f.category, "
            "f.kind, f.value, f.raw_json "
            "FROM findings f JOIN hosts h ON h.id=f.host_id "
            "LEFT JOIN endpoints e ON e.id=f.endpoint_id "
            "WHERE f.scan_id=? ORDER BY f.id",
            (scan_id,),
        ).fetchall()
        out = [dict(r) for r in rows]
    finally:
        conn.close()
    # Registration-layer captures are evidence for EVERY discovery source
    # (crawler, fuzzer, wayback, JS analysis, HAR import, ...): a finding whose
    # writer did not attach a response block gets the one stored at endpoint
    # registration. crawl_modes' own (richer) block always wins.
    ids = [r["endpoint_id"] for r in out
           if r.get("endpoint_id") and r.get("kind") == "endpoint"]
    if ids:
        from app.endpoint_capture import evidence_map
        evidence = evidence_map(db_path, ids)
        for row in out:
            block = evidence.get(row.get("endpoint_id"))
            if not block or row.get("kind") != "endpoint":
                continue
            try:
                raw = json.loads(row.get("raw_json") or "{}")
            except (TypeError, ValueError):
                raw = {}
            if not isinstance(raw, dict) or "response" in raw:
                continue
            raw["response"] = block
            row["raw_json"] = json.dumps(raw, sort_keys=True)
    return out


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


def match_for_endpoint_input(db_path: Path, endpoint_id: int,
                             playbook_id: str, param: str = "") -> dict | None:
    """The existing match for one (endpoint, playbook, parameter) triple.

    add_match() dedupes per (finding_id, playbook_id); the operator-request
    path creates a FRESH finding every time, so pressing "Request test" twice
    used to add a second suggestion for the same slot. The identity of an
    endpoint-input suggestion is the endpoint + playbook + parameter, which
    only the finding's raw_json carries (endpoint_id is a column).
    """
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT m.id, m.status, f.raw_json FROM playbook_matches m "
            "JOIN findings f ON f.id=m.finding_id "
            "WHERE f.endpoint_id=? AND m.playbook_id=? ORDER BY m.id DESC",
            (endpoint_id, playbook_id)).fetchall()
    finally:
        conn.close()
    wanted = str(param or "").strip()
    for row in rows:
        try:
            raw = json.loads(row["raw_json"] or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(raw, dict):
            continue
        if str(raw.get("param") or "").strip() == wanted:
            return {"id": int(row["id"]), "status": str(row["status"])}
    return None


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
            "SELECT f.id, f.endpoint_id, f.raw_json, h.hostname, "
            "e.source AS endpoint_source, "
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
    ensure_target_model_schema(db_path)
    conn = get_conn(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM crawl_mode_diffs WHERE scan_id=? AND host=?",
                     (scan_id, host))
        stamp = datetime.now(timezone.utc).isoformat()
        conn.executemany(
            "INSERT INTO crawl_mode_diffs(scan_id, host, path, url, "
            "classification, anon_json, auth_json, content_diff_json, "
            "session_name, role, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            [(scan_id, host, row.get("path", ""), row.get("url", ""),
              row.get("classification", "uncompared"),
              json.dumps(row.get("anon")) if row.get("anon") is not None else None,
              json.dumps(row.get("auth")) if row.get("auth") is not None else None,
              json.dumps(row.get("content_diff"))
              if row.get("content_diff") is not None else None,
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
            raw_diff = item.pop("content_diff_json", None)
            item["content_diff"] = json.loads(raw_diff) if raw_diff else None
            out.append(item)
        return out
    finally:
        conn.close()


def list_scans(db_path: Path, limit: int = 50) -> list[dict]:
    ensure_scan_target_column(db_path)
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT id, started_at, finished_at, status, target FROM scans "
            "ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_scan(db_path: Path, scan_id: int) -> dict | None:
    ensure_scan_target_column(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT id, started_at, finished_at, status, target FROM scans WHERE id=?",
            (scan_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def target_breakdown(db_path: Path) -> list[dict]:
    """Hosts and findings grouped by their scan root (multi-target view)."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT COALESCE(h.parent_domain, h.hostname) AS target, "
            "COUNT(DISTINCT h.id) AS hosts, COUNT(f.id) AS findings "
            "FROM hosts h LEFT JOIN findings f ON f.host_id = h.id "
            "GROUP BY COALESCE(h.parent_domain, h.hostname) "
            "ORDER BY findings DESC, target"
        ).fetchall()
        return [dict(r) for r in rows]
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


def finding_subject(db_path: Path, finding_id: int) -> dict | None:
    """Scope ids for a finding: where a confirmed result must be recorded.

    A promoted finding has to sit at the SAME place as the evidence that
    earned it (same scan/host/endpoint/service), otherwise the confirmed row
    and its evidence would describe two different subjects.
    """
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT scan_id, host_id, endpoint_id, service_id, category, kind, value "
            "FROM findings WHERE id=?", (finding_id,)).fetchone()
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


def get_endpoint(db_path: Path, endpoint_id: int) -> dict | None:
    """One endpoint with the host and resolved service origin."""
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT e.id, e.host_id, e.path, e.query, e.method, e.source, "
            "e.service_id, h.hostname, sv.scheme, sv.port "
            "FROM endpoints e JOIN hosts h ON h.id=e.host_id "
            "LEFT JOIN services sv ON sv.id=e.service_id WHERE e.id=?",
            (endpoint_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def queue_endpoint_capture(db_path: Path, endpoint_id: int, scan_id: int | None,
                           host: str, path: str, url: str,
                           ttl_seconds: float | None = None,
                           force_unauth: bool = False) -> bool:
    """Reserve a capture for this endpoint; False when one is already current.

    The PK on endpoint_id keeps ONE row per endpoint, so a rediscovery never
    costs a second fetch — but a row that never expires means a later scan
    scores against the first scan's evidence, even after the site changed
    (G-29). A capture older than the TTL is therefore re-reserved: status goes
    back to 'pending', the row moves to the current scan, and the previous
    observation is cleared, because a fresh status next to a stale observation
    is worse than no observation.

    A row already 'pending' is never re-reserved — it is in flight, and two
    workers fetching the same endpoint is the one thing this table prevents.

    ``force_unauth`` closes the one gap TTL cannot: a capture taken by an
    anonymous scan has an empty ``auth_json``, or an auth side that only
    stored an error, so its classification can only be ``uncompared`` or
    a misleading ``auth-blocked``. A fresh TTL then makes the tool *reuse*
    that anonymous observation on every later session-bound scan, and no
    amount of operator-supplied credentials produces a single compared
    row. With the flag set (the caller has a session), a stored row
    without an authenticated observation is re-reserved immediately,
    whatever its age.
    """
    ttl = CAPTURE_TTL_SECONDS if ttl_seconds is None else float(ttl_seconds)
    now = datetime.now(timezone.utc)
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT status, captured_at, anon_json, auth_json "
            "FROM endpoint_captures WHERE endpoint_id=?",
            (endpoint_id,)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO endpoint_captures(endpoint_id, scan_id, host, path, "
                "url, status, captured_at) VALUES(?,?,?,?,?,'pending',?)",
                (endpoint_id, scan_id, host, path, url, now.isoformat()))
            conn.commit()
            return True
        if row["status"] == "pending":
            return False
        captured = str(row["captured_at"] or "")
        cutoff = (now - timedelta(seconds=ttl)).isoformat()
        # ISO-8601 UTC strings in one format compare lexicographically; an
        # unparseable/empty stamp is treated as expired, which re-captures
        # rather than trusting a value nobody can date.
        anon_stored = str(row["anon_json"] or "")
        auth_stored = str(row["auth_json"] or "")
        # An error object is not an observation: that side failed (expired
        # session, host binding, transport) and reusing it would pin the
        # endpoint to a meaningless label for the whole TTL. A failed anon
        # side is just as incomplete — without its body no form is ever
        # registered, so the route cannot be matched.
        incomplete = ((not auth_stored) or ('"error"' in auth_stored)
                      or ('"error"' in anon_stored))
        if captured and captured > cutoff:
            if not (force_unauth and incomplete):
                return False
        updated = conn.execute(
            "UPDATE endpoint_captures SET scan_id=?, host=?, path=?, url=?, "
            "status='pending', classification=NULL, anon_json=NULL, "
            "auth_json=NULL, error=NULL, captured_at=? "
            "WHERE endpoint_id=? AND captured_at=?",
            (scan_id, host, path, url, now.isoformat(),
             endpoint_id, row["captured_at"])).rowcount
        conn.commit()
        return bool(updated)
    finally:
        conn.close()


def finish_endpoint_capture(db_path: Path, endpoint_id: int, status: str,
                            classification: str | None = None,
                            anon: dict | None = None, auth: dict | None = None,
                            error: str | None = None) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE endpoint_captures SET status=?, classification=?, anon_json=?,"
            " auth_json=?, error=?, captured_at=? WHERE endpoint_id=?",
            (status, classification,
             json.dumps(anon) if anon is not None else None,
             json.dumps(auth) if auth is not None else None,
             (error or "")[:500], datetime.now(timezone.utc).isoformat(),
             endpoint_id))
        conn.commit()
    finally:
        conn.close()


def endpoint_captures(db_path: Path, endpoint_ids: list[int]) -> dict[int, dict]:
    """endpoint_id -> stored capture row (JSON columns kept as text)."""
    ids = sorted({int(i) for i in endpoint_ids if i is not None})
    if not ids:
        return {}
    conn = get_conn(db_path)
    try:
        marks = ",".join("?" for _ in ids)
        try:
            rows = conn.execute(
                f"SELECT * FROM endpoint_captures WHERE endpoint_id IN ({marks})",
                ids).fetchall()
        except sqlite3.OperationalError:
            # A project DB that has not been through init_project_db yet.
            return {}
        return {int(row["endpoint_id"]): dict(row) for row in rows}
    finally:
        conn.close()


def list_endpoints_by_path(db_path: Path, match: str = "",
                           limit: int = 25) -> list[dict]:
    """Endpoints whose path contains ``match``, oldest ids first."""
    conn = get_conn(db_path)
    try:
        sql = ("SELECT e.*, h.hostname, sv.scheme, sv.port "
               "FROM endpoints e JOIN hosts h ON h.id=e.host_id "
               "LEFT JOIN services sv ON sv.id=e.service_id")
        params: list = []
        if match:
            sql += " WHERE e.path LIKE ?"
            params.append(f"%{match}%")
        sql += " ORDER BY e.id LIMIT ?"
        params.append(int(limit))
        return [dict(row) for row in conn.execute(sql, params)]
    finally:
        conn.close()


def capture_rows(db_path: Path, path_like: str = "",
                 limit: int = 50) -> list[dict]:
    """Read-only view of endpoint captures, newest ids first.

    Status and the anonymous/authenticated presence are all the operator needs
    to answer "did the session actually reach this route", which the run log
    (on the server) was previously the only place to see.
    """
    conn = get_conn(db_path)
    try:
        sql = ("SELECT c.endpoint_id, e.path, e.method, c.status, "
               "c.classification, c.captured_at, c.error, "
               "c.anon_json IS NOT NULL AS has_anon, "
               "c.auth_json IS NOT NULL AS has_auth, c.url "
               "FROM endpoint_captures c JOIN endpoints e ON e.id=c.endpoint_id")
        params: list = []
        if path_like:
            sql += " WHERE e.path LIKE ?"
            params.append(f"%{path_like}%")
        sql += " ORDER BY c.endpoint_id ASC LIMIT ?"
        params.append(int(limit))
        try:
            return [dict(row) for row in conn.execute(sql, params)]
        except sqlite3.OperationalError:
            return []
    finally:
        conn.close()


def _ensure_input_tables(conn) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS endpoint_forms (
      id INTEGER PRIMARY KEY,
      endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
      action TEXT NOT NULL, action_path TEXT NOT NULL, method TEXT NOT NULL,
      fields_json TEXT NOT NULL, buttons_json TEXT NOT NULL DEFAULT '[]',
      source_mode TEXT NOT NULL, seen_at TEXT NOT NULL,
      UNIQUE(endpoint_id, action, method));
    CREATE TABLE IF NOT EXISTS endpoint_params (
      id INTEGER PRIMARY KEY,
      endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
      name TEXT NOT NULL, source_mode TEXT NOT NULL, seen_at TEXT NOT NULL,
      UNIQUE(endpoint_id, name));
    """)
    # Existing projects predate the POST-body prefill (P4). Adding the column
    # in place keeps their stored forms usable without a rebuild.
    columns = {str(r[1]) for r in conn.execute("PRAGMA table_info(endpoint_forms)")}
    if "buttons_json" not in columns:
        conn.execute("ALTER TABLE endpoint_forms ADD COLUMN buttons_json "
                     "TEXT NOT NULL DEFAULT '[]'")
    conn.commit()


_TARGET_MODEL_READY: set[str] = set()


def _source_tokens(value: str | None) -> list[str]:
    """One endpoint.source string -> distinct discovery source names."""
    parts = sorted({part.strip().lower() for part in str(value or "").split(",")
                    if part.strip()})
    return parts or ["legacy"]


def _backfill_input_sources(conn) -> None:
    """Give rows that predate provenance a truthful legacy source.

    The old endpoint.source column is the only discovery provenance these
    rows have.  It is copied here once instead of guessing per capture.
    """
    try:
        forms = conn.execute(
            "SELECT f.endpoint_id, f.action, f.action_path, f.method, "
            "f.fields_json, f.source_mode, f.seen_at, e.source, "
            "e.first_seen_scan_id, e.last_seen_scan_id "
            "FROM endpoint_forms f JOIN endpoints e ON e.id=f.endpoint_id")
    except sqlite3.OperationalError:
        forms = ()
    for row in forms:
        sources = _source_tokens(row["source"])
        try:
            fields = json.loads(row["fields_json"] or "[]")
        except (TypeError, ValueError):
            fields = []
        names = [("form", row["action_path"] or row["action"] or "/")]
        names += [("form_field", str(field.get("name") or ""))
                  for field in fields if isinstance(field, dict)]
        for kind, name in names:
            if not name:
                continue
            for source in sources:
                conn.execute(
                    "INSERT OR IGNORE INTO endpoint_input_sources("
                    "endpoint_id, input_kind, name, action, method, "
                    "discovery_source, source_mode, first_seen_scan_id, "
                    "last_seen_scan_id, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (row["endpoint_id"], kind, str(name)[:500],
                     row["action"], str(row["method"] or "").upper(),
                     source, row["source_mode"] or "unknown",
                     row["first_seen_scan_id"], row["last_seen_scan_id"],
                     row["seen_at"] or now_iso()))
    try:
        params = conn.execute(
            "SELECT p.endpoint_id, p.name, p.source_mode, p.seen_at, "
            "e.source, e.first_seen_scan_id, e.last_seen_scan_id "
            "FROM endpoint_params p JOIN endpoints e ON e.id=p.endpoint_id")
    except sqlite3.OperationalError:
        params = ()
    for row in params:
        for source in _source_tokens(row["source"]):
            conn.execute(
                "INSERT OR IGNORE INTO endpoint_input_sources("
                "endpoint_id, input_kind, name, action, method, "
                "discovery_source, source_mode, first_seen_scan_id, "
                "last_seen_scan_id, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (row["endpoint_id"], "param", str(row["name"])[:200],
                 "", "", source, row["source_mode"] or "unknown",
                 row["first_seen_scan_id"], row["last_seen_scan_id"],
                 row["seen_at"] or now_iso()))


def ensure_target_model_schema(db_path: Path) -> None:
    """Create the page-edge and input-provenance tables in older DBs.

    `SCHEMA` creates them for a new project; this is the lazy path for an
    existing project.  It also adds the content-diff column and backfills
    input sources from the endpoint.source values that already exist.
    """
    key = str(db_path)
    if key in _TARGET_MODEL_READY:
        return
    conn = get_conn(db_path)
    try:
        _ensure_input_tables(conn)
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS endpoint_edges (
          id INTEGER PRIMARY KEY,
          scan_id INTEGER REFERENCES scans(id),
          source_endpoint_id INTEGER REFERENCES endpoints(id),
          source_url TEXT NOT NULL,
          target_endpoint_id INTEGER REFERENCES endpoints(id),
          target_url TEXT NOT NULL,
          relation_kind TEXT NOT NULL,
          method TEXT,
          evidence TEXT,
          source_mode TEXT,
          first_seen_scan_id INTEGER,
          last_seen_scan_id INTEGER,
          seen_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS endpoint_input_sources (
          id INTEGER PRIMARY KEY,
          endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
          input_kind TEXT NOT NULL,
          name TEXT NOT NULL,
          action TEXT,
          method TEXT,
          discovery_source TEXT NOT NULL,
          source_mode TEXT,
          first_seen_scan_id INTEGER,
          last_seen_scan_id INTEGER,
          seen_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS endpoint_edges_source
          ON endpoint_edges(source_endpoint_id);
        CREATE INDEX IF NOT EXISTS endpoint_edges_target
          ON endpoint_edges(target_endpoint_id);
        CREATE INDEX IF NOT EXISTS endpoint_input_sources_endpoint
          ON endpoint_input_sources(endpoint_id, input_kind, name);
        CREATE UNIQUE INDEX IF NOT EXISTS endpoint_edges_identity
          ON endpoint_edges(COALESCE(source_endpoint_id, 0), target_url,
                            relation_kind, COALESCE(method, ''),
                            COALESCE(source_mode, ''));
        CREATE UNIQUE INDEX IF NOT EXISTS endpoint_input_sources_identity
          ON endpoint_input_sources(endpoint_id, input_kind, name,
                                    COALESCE(action, ''), COALESCE(method, ''),
                                    discovery_source, COALESCE(source_mode, ''));
        """)
        columns = {str(row[1]) for row in
                   conn.execute("PRAGMA table_info(crawl_mode_diffs)")}
        if "content_diff_json" not in columns:
            conn.execute("ALTER TABLE crawl_mode_diffs ADD COLUMN "
                         "content_diff_json TEXT")
        _backfill_input_sources(conn)
        conn.commit()
        _TARGET_MODEL_READY.add(key)
    finally:
        conn.close()


def add_endpoint_input_source(db_path: Path, endpoint_id: int, *,
                              input_kind: str, name: str, action: str = "",
                              method: str = "", discovery_source: str = "legacy",
                              source_mode: str = "unknown",
                              scan_id: int | None = None) -> None:
    """Record one discovery provenance row, idempotently."""
    name = str(name or "").strip()
    if not name:
        return
    ensure_target_model_schema(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT first_seen_scan_id FROM endpoints WHERE id=?",
            (int(endpoint_id),)).fetchone()
        first = row[0] if row else scan_id
        conn.execute(
            "INSERT OR IGNORE INTO endpoint_input_sources("
            "endpoint_id, input_kind, name, action, method, discovery_source, "
            "source_mode, first_seen_scan_id, last_seen_scan_id, seen_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (int(endpoint_id), str(input_kind)[:20], name[:500],
             str(action or "")[:2000], str(method or "").upper()[:20],
             str(discovery_source or "legacy")[:80],
             str(source_mode or "unknown")[:16], first, scan_id, now_iso()))
        conn.execute(
            "UPDATE endpoint_input_sources SET last_seen_scan_id=? "
            "WHERE endpoint_id=? AND input_kind=? AND name=? "
            "AND COALESCE(action,'')=? AND COALESCE(method,'')=? "
            "AND discovery_source=?",
            (scan_id, int(endpoint_id), str(input_kind)[:20], name[:500],
             str(action or "")[:2000], str(method or "").upper()[:20],
             str(discovery_source or "legacy")[:80]))
        conn.commit()
    finally:
        conn.close()


def add_endpoint_param(db_path: Path, endpoint_id: int, name: str, *,
                       discovery_source: str = "legacy",
                       source_mode: str = "unknown",
                       scan_id: int | None = None) -> None:
    """Add one parameter to the inventory and its provenance."""
    name = str(name or "").strip()
    if not name:
        return
    ensure_target_model_schema(db_path)
    conn = get_conn(db_path)
    try:
        existing = conn.execute(
            "SELECT source_mode FROM endpoint_params WHERE endpoint_id=? "
            "AND name=?", (int(endpoint_id), name[:200])).fetchone()
        mode = str(source_mode or "unknown")[:16]
        if existing:
            previous = str(existing[0] or "unknown")
            if previous != mode:
                if mode == "unknown":
                    mode = previous
                elif previous == "unknown":
                    pass
                else:
                    mode = "both"
        conn.execute(
            "INSERT INTO endpoint_params(endpoint_id, name, source_mode, seen_at) "
            "VALUES(?,?,?,?) ON CONFLICT(endpoint_id, name) DO UPDATE SET "
            "source_mode=excluded.source_mode, seen_at=excluded.seen_at",
            (int(endpoint_id), name[:200], mode, now_iso()))
        conn.commit()
    finally:
        conn.close()
    add_endpoint_input_source(
        db_path, endpoint_id, input_kind="param", name=name,
        discovery_source=discovery_source, source_mode=source_mode,
        scan_id=scan_id)


def _edge_url(value: str) -> str:
    """Query-free absolute URL for an edge, or "" when not usable."""
    try:
        parts = urllib.parse.urlsplit(str(value or "").strip())
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc,
                                    parts.path or "/", "", ""))


def _resolve_edge_endpoint(conn, url: str, method: str = "") -> int | None:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if not host:
        return None
    sql = ("SELECT e.id FROM endpoints e JOIN hosts h ON h.id=e.host_id "
           "WHERE lower(h.hostname)=? AND e.path=? "
           "AND e.resolution NOT IN ('legacy-split','legacy-merged')")
    params: list = [host, parts.path or "/"]
    if method:
        sql += " AND upper(COALESCE(e.method,''))=?"
        params.append(str(method).upper())
    sql += " ORDER BY e.id LIMIT 1"
    row = conn.execute(sql, params).fetchone()
    return int(row[0]) if row else None


def add_endpoint_edge(db_path: Path, *, source_url: str, target_url: str,
                      relation_kind: str, source_endpoint_id: int | None = None,
                      target_endpoint_id: int | None = None,
                      method: str = "", evidence: str = "",
                      source_mode: str = "unknown",
                      scan_id: int | None = None) -> int:
    """Persist one page-level edge; duplicate observations update last_seen."""
    source = _edge_url(source_url)
    target = _edge_url(target_url)
    kind = str(relation_kind or "").strip().lower()
    if not source or not target or source == target:
        return 0
    if kind not in ("links_to", "calls_api", "form_submit", "redirect",
                    "websocket"):
        raise ValueError(f"bad endpoint relation_kind {kind!r}")
    ensure_target_model_schema(db_path)
    conn = get_conn(db_path)
    try:
        if source_endpoint_id is None:
            source_endpoint_id = _resolve_edge_endpoint(conn, source)
        if target_endpoint_id is None:
            target_endpoint_id = _resolve_edge_endpoint(conn, target, method)
        cur = conn.execute(
            "INSERT OR IGNORE INTO endpoint_edges(scan_id, source_endpoint_id, "
            "source_url, target_endpoint_id, target_url, relation_kind, method, "
            "evidence, source_mode, first_seen_scan_id, last_seen_scan_id, "
            "seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (scan_id, source_endpoint_id, source, target_endpoint_id, target,
             kind, str(method or "").upper()[:20], str(evidence or "")[:500],
             str(source_mode or "unknown")[:16], scan_id, scan_id, now_iso()))
        if not cur.rowcount:
            conn.execute(
                "UPDATE endpoint_edges SET last_seen_scan_id=?, "
                "target_endpoint_id=COALESCE(target_endpoint_id, ?), "
                "evidence=CASE WHEN ?<>'' THEN ? ELSE evidence END "
                "WHERE COALESCE(source_endpoint_id,0)=COALESCE(?,0) "
                "AND target_url=? AND relation_kind=? "
                "AND COALESCE(method,'')=? AND COALESCE(source_mode,'')=?",
                (scan_id, target_endpoint_id, str(evidence or "")[:500],
                 str(evidence or "")[:500], source_endpoint_id, target, kind,
                 str(method or "").upper()[:20], str(source_mode or "unknown")[:16]))
        conn.commit()
        row = conn.execute(
            "SELECT id FROM endpoint_edges WHERE "
            "COALESCE(source_endpoint_id,0)=COALESCE(?,0) AND target_url=? "
            "AND relation_kind=? AND COALESCE(method,'')=? "
            "AND COALESCE(source_mode,'')=?",
            (source_endpoint_id, target, kind,
             str(method or "").upper()[:20],
             str(source_mode or "unknown")[:16])).fetchone()
        return int(row[0]) if row else 0
    finally:
        conn.close()


def list_endpoint_edges(db_path: Path) -> list[dict]:
    """All stored page-level edges, oldest first; bounded for a huge program."""
    ensure_target_model_schema(db_path)
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT id, scan_id, source_endpoint_id, source_url, "
            "target_endpoint_id, target_url, relation_kind, method, evidence, "
            "source_mode, first_seen_scan_id, last_seen_scan_id, seen_at "
            "FROM endpoint_edges ORDER BY id LIMIT 50000").fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def replace_endpoint_inputs(db_path: Path, endpoint_id: int,
                            observations: dict[str, dict | None],
                            *, discovery_source: str = "") -> None:
    """Persist the union of forms/params seen in anon and auth modes.

    `observations` maps "anon"/"auth" to a capture dict carrying `forms` and
    `params`. Field values are never part of the input; only name/type.
    """
    ensure_target_model_schema(db_path)
    forms: dict[tuple[str, str], dict] = {}
    params: dict[str, set[str]] = {}
    for mode in ("anon", "auth"):
        entry = observations.get(mode)
        if not isinstance(entry, dict):
            continue
        for form in entry.get("forms") or ():
            action = str(form.get("action") or "")
            method = str(form.get("method") or "get").lower()
            if not action:
                continue
            key = (action, method)
            row = forms.setdefault(key, {
                "action_path": str(form.get("action_path") or "/"),
                "fields": {}, "buttons": {}, "modes": set()})
            row["modes"].add(mode)
            for field in form.get("fields") or ():
                name = str(field.get("name") or "")
                if name:
                    row["fields"][(name, str(field.get("type") or "text"))] = True
            for name in form.get("buttons") or ():
                name = str(name or "")
                if name:
                    row["buttons"][name] = True
        for name in entry.get("params") or ():
            name = str(name or "")
            if name:
                params.setdefault(name, set()).add(mode)
    now = datetime.now(timezone.utc).isoformat()
    conn = get_conn(db_path)
    try:
        _ensure_input_tables(conn)
        endpoint_row = conn.execute(
            "SELECT source, first_seen_scan_id, last_seen_scan_id "
            "FROM endpoints WHERE id=?", (endpoint_id,)).fetchone()
        sources = _source_tokens(discovery_source or
                                 (endpoint_row[0] if endpoint_row else ""))
        first_seen = endpoint_row[1] if endpoint_row else None
        last_seen = endpoint_row[2] if endpoint_row else None
        conn.execute("DELETE FROM endpoint_forms WHERE endpoint_id=?", (endpoint_id,))
        conn.execute("DELETE FROM endpoint_params WHERE endpoint_id=?", (endpoint_id,))
        conn.executemany(
            "INSERT INTO endpoint_forms(endpoint_id, action, action_path, method, "
            "fields_json, buttons_json, source_mode, seen_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            [(endpoint_id, action, row["action_path"], method,
              json.dumps([{"name": n, "type": t} for n, t in row["fields"]],
                         sort_keys=True),
              json.dumps(sorted(row["buttons"]), sort_keys=True),
              "both" if len(row["modes"]) > 1 else next(iter(row["modes"])), now)
             for (action, method), row in forms.items()])
        conn.executemany(
            "INSERT INTO endpoint_params(endpoint_id, name, source_mode, seen_at) "
            "VALUES(?,?,?,?)",
            [(endpoint_id, name,
              "both" if len(modes) > 1 else next(iter(modes)), now)
             for name, modes in params.items()])
        for (action, method), row in forms.items():
            for source in sources:
                conn.execute(
                    "INSERT OR IGNORE INTO endpoint_input_sources("
                    "endpoint_id, input_kind, name, action, method, "
                    "discovery_source, source_mode, first_seen_scan_id, "
                    "last_seen_scan_id, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (endpoint_id, "form", row["action_path"] or action,
                     action, method.upper(), source,
                     "both" if len(row["modes"]) > 1 else next(iter(row["modes"])),
                     first_seen, last_seen, now))
                for name, _type in row["fields"]:
                    conn.execute(
                        "INSERT OR IGNORE INTO endpoint_input_sources("
                        "endpoint_id, input_kind, name, action, method, "
                        "discovery_source, source_mode, first_seen_scan_id, "
                        "last_seen_scan_id, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (endpoint_id, "form_field", name, action, method.upper(),
                         source, "both" if len(row["modes"]) > 1
                         else next(iter(row["modes"])), first_seen, last_seen,
                         now))
        for name, modes in params.items():
            for source in sources:
                conn.execute(
                    "INSERT OR IGNORE INTO endpoint_input_sources("
                    "endpoint_id, input_kind, name, action, method, "
                    "discovery_source, source_mode, first_seen_scan_id, "
                    "last_seen_scan_id, seen_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (endpoint_id, "param", name, "", "", source,
                     "both" if len(modes) > 1 else next(iter(modes)),
                     first_seen, last_seen, now))
        conn.commit()
    finally:
        conn.close()


def finding_for_endpoint(db_path: Path, endpoint_id: int,
                         scan_id: int | None = None) -> dict | None:
    """The endpoint finding of one scan (latest when scan_id is None)."""
    conn = get_conn(db_path)
    try:
        if scan_id is None:
            row = conn.execute("SELECT MAX(id) AS id FROM scans").fetchone()
            scan_id = row["id"] if row else None
        if scan_id is None:
            return None
        row = conn.execute(
            "SELECT * FROM findings WHERE scan_id=? AND endpoint_id=? "
            "AND kind='endpoint' ORDER BY id LIMIT 1",
            (scan_id, endpoint_id)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def count_unique_endpoints(db_path: Path) -> int:
    """Distinct (host, path) endpoints; the same number the explorer shows."""
    conn = get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM (SELECT 1 FROM endpoints "
            "WHERE resolution NOT IN ('legacy-split','legacy-merged') "
            "GROUP BY host_id, rtrim(path, '/'))").fetchone()
        return int(row["n"]) if row else 0
    finally:
        conn.close()


def list_endpoint_inventory(db_path: Path, scan_id: int | None = None) -> list[dict]:
    """EVERY discovered endpoint with modes, forms, params and matches.

    No LIMIT and no filtering by "interesting": the page exists to show the
    whole discovered surface, suggested or not.

    Rows that describe the same endpoint (same host and path) are merged into
    one entry: http/https services, query-string variants and repeated crawl
    hits collapse together and keep every source tool, port, form, parameter,
    match and finding count. The canonical row is the lowest id (empty query
    sorts first), so `/path` wins over `/path?cachebuster=...`.
    """
    conn = get_conn(db_path)
    try:
        if scan_id is None:
            row = conn.execute("SELECT MAX(id) AS id FROM scans").fetchone()
            scan_id = row["id"] if row else None
        endpoints = [dict(r) for r in conn.execute(
            "SELECT e.id, e.host_id, e.path, e.query, e.method, e.source, "
            "e.service_id, e.resolution, h.hostname, sv.scheme, sv.port "
            "FROM endpoints e JOIN hosts h ON h.id=e.host_id "
            "LEFT JOIN services sv ON sv.id=e.service_id "
            "WHERE e.resolution NOT IN ('legacy-split','legacy-merged') "
            "ORDER BY h.hostname, e.path, e.query")]
        by_id = {int(e["id"]): e for e in endpoints}
        forms: dict[int, list] = {}
        try:
            for row in conn.execute(
                    "SELECT * FROM endpoint_forms ORDER BY action, method"):
                if int(row["endpoint_id"]) in by_id:
                    # `buttons_json` is added by _ensure_input_tables when an
                    # older project is first written; read it defensively so a
                    # pre-migration DB never crashes the inventory page.
                    buttons = (json.loads(row["buttons_json"] or "[]")
                               if "buttons_json" in row.keys() else [])
                    forms.setdefault(int(row["endpoint_id"]), []).append({
                        "action": row["action"],
                        "action_path": row["action_path"],
                        "method": row["method"],
                        "fields": json.loads(row["fields_json"] or "[]"),
                        "buttons": buttons,
                        "source_mode": row["source_mode"],
                    })
        except sqlite3.OperationalError:
            pass
        params: dict[int, list] = {}
        try:
            for row in conn.execute(
                    "SELECT * FROM endpoint_params ORDER BY name"):
                if int(row["endpoint_id"]) in by_id:
                    params.setdefault(int(row["endpoint_id"]), []).append({
                        "name": row["name"],
                        "source_mode": row["source_mode"],
                    })
        except sqlite3.OperationalError:
            pass
        # Per-input provenance.  Kept separate from the input rows so one
        # parameter/form can honestly name every collector that saw it.
        form_sources: dict[tuple[int, str], set[str]] = {}
        field_sources: dict[tuple[int, str, str, str], set[str]] = {}
        param_sources: dict[tuple[int, str], set[str]] = {}
        try:
            for row in conn.execute(
                    "SELECT endpoint_id, input_kind, name, action, method, "
                    "discovery_source FROM endpoint_input_sources"):
                eid = int(row["endpoint_id"])
                kind = str(row["input_kind"] or "")
                name = str(row["name"] or "")
                source = str(row["discovery_source"] or "legacy")
                if kind == "form":
                    form_sources.setdefault((eid, name), set()).add(source)
                elif kind == "form_field":
                    key = (eid, name, str(row["action"] or ""),
                           str(row["method"] or "").upper())
                    field_sources.setdefault(key, set()).add(source)
                elif kind == "param":
                    param_sources.setdefault((eid, name), set()).add(source)
        except sqlite3.OperationalError:
            pass
        for eid, rows in forms.items():
            for form in rows:
                action = str(form.get("action") or "")
                action_path = str(form.get("action_path") or "")
                method = str(form.get("method") or "").lower()
                sources = set(form_sources.get((eid, action_path), set()))
                sources.update(form_sources.get((eid, action), set()))
                form["discovery_sources"] = sorted(sources)
                for field in form.get("fields") or []:
                    field["discovery_sources"] = sorted(
                        field_sources.get((eid, str(field.get("name") or ""),
                                           action, method.upper()), set()))
        for eid, rows in params.items():
            for param in rows:
                param["discovery_sources"] = sorted(
                    param_sources.get((eid, str(param.get("name") or "")),
                                      set()))
        matches: dict[int, list] = {}
        match_sql = (
            "SELECT m.id AS match_id, m.playbook_id, m.status, m.result, "
            "m.approved_by, m.approved_at, f.endpoint_id, f.id AS finding_id "
            "FROM playbook_matches m JOIN findings f ON f.id=m.finding_id "
            "WHERE f.endpoint_id IS NOT NULL")
        match_params: list = []
        if scan_id is not None:
            # The page is per run: a match from an older run must not hide a
            # current "inputs, no suggestion" candidate.
            match_sql += " AND f.scan_id=?"
            match_params.append(scan_id)
        for row in conn.execute(match_sql + " ORDER BY m.id", match_params):
            eid = int(row["endpoint_id"])
            if eid in by_id:
                matches.setdefault(eid, []).append(dict(row))
        modes: dict[tuple[str, str], str] = {}
        if scan_id is not None:
            for row in conn.execute(
                    "SELECT host, path, classification FROM crawl_mode_diffs "
                    "WHERE scan_id=?", (scan_id,)):
                modes[(row["host"].lower(), row["path"])] = row["classification"]
                modes.setdefault((row["host"].lower(), row["path"].split("?")[0]),
                                 row["classification"])
        finding_ids: dict[int, int] = {}
        if scan_id is not None:
            for row in conn.execute(
                    "SELECT id, endpoint_id FROM findings WHERE scan_id=? "
                    "AND kind='endpoint' AND endpoint_id IS NOT NULL", (scan_id,)):
                finding_ids.setdefault(int(row["endpoint_id"]), int(row["id"]))
        finding_counts: dict[int, int] = {}
        try:
            for row in conn.execute(
                    "SELECT endpoint_id, COUNT(*) AS n FROM findings "
                    "WHERE endpoint_id IS NOT NULL GROUP BY endpoint_id"):
                finding_counts[int(row["endpoint_id"])] = int(row["n"])
        except sqlite3.OperationalError:
            pass
    finally:
        conn.close()

    # The capture table observed every registered endpoint in both modes;
    # crawl_mode_diffs only covers the routes that collector selected. A
    # stored capture classification is therefore the better answer, and
    # the dual-mode label remains the fallback for un-captured rows.
    captures: dict[int, dict] = {}
    try:
        captures = endpoint_captures(
            db_path, [int(e["id"]) for e in endpoints])
    except (sqlite3.Error, ValueError):
        captures = {}

    def merged_mode(first, second) -> str:
        """Combine anon/auth (or url) observations of one input."""
        a = str(first or "").strip().lower()
        b = str(second or "").strip().lower()
        if not a:
            return b
        if not b or a == b:
            return a
        return "both"

    def merge_sources(*values_lists) -> list[str]:
        merged: list[str] = []
        for values in values_lists:
            for value in values or []:
                text = str(value or "").strip()
                if text and text not in merged:
                    merged.append(text)
        return merged

    def merged_forms(group_ids: list[int]) -> list[dict]:
        by_key: dict[tuple[str, str], dict] = {}
        for item_id in group_ids:
            for form in forms.get(item_id, []):
                action_path = str(form.get("action_path")
                                   or form.get("action") or "/")
                method = str(form.get("method") or "GET").lower()
                key = (action_path, method)
                current = by_key.get(key)
                if current is None:
                    current = {
                        "action": form.get("action") or "",
                        "action_path": action_path,
                        "method": method,
                        "fields": [],
                        "buttons": [],
                        "source_mode": form.get("source_mode") or "",
                        "discovery_sources": [],
                    }
                    by_key[key] = current
                elif not current.get("action") and form.get("action"):
                    current["action"] = form["action"]
                current["source_mode"] = merged_mode(
                    current.get("source_mode"), form.get("source_mode"))
                current["discovery_sources"] = merge_sources(
                    current.get("discovery_sources"),
                    form.get("discovery_sources") or [])
                current["buttons"] = merge_sources(
                    current.get("buttons"), form.get("buttons") or [])
                fields_by_name = {str(field.get("name") or ""): field
                                  for field in current["fields"]}
                for field in form.get("fields") or []:
                    name = str(field.get("name") or "")
                    if not name:
                        continue
                    existing = fields_by_name.get(name)
                    if existing is None:
                        copy = dict(field)
                        copy["discovery_sources"] = merge_sources(
                            field.get("discovery_sources") or [])
                        current["fields"].append(copy)
                        fields_by_name[name] = copy
                    else:
                        if not existing.get("type") and field.get("type"):
                            existing["type"] = field["type"]
                        existing["discovery_sources"] = merge_sources(
                            existing.get("discovery_sources"),
                            field.get("discovery_sources") or [])
        return [by_key[key] for key in sorted(by_key)]

    def merged_params(group: list[dict]) -> list[dict]:
        by_name: dict[str, dict] = {}
        for endpoint in group:
            item_id = int(endpoint["id"])
            for param in params.get(item_id, []):
                name = str(param.get("name") or "")
                if not name:
                    continue
                existing = by_name.get(name)
                if existing is None:
                    by_name[name] = {
                        "name": name,
                        "source_mode": param.get("source_mode") or "",
                        "discovery_sources": merge_sources(
                            param.get("discovery_sources") or []),
                    }
                else:
                    existing["source_mode"] = merged_mode(
                        existing.get("source_mode"), param.get("source_mode"))
                    existing["discovery_sources"] = merge_sources(
                        existing.get("discovery_sources"),
                        param.get("discovery_sources") or [])
            # Query-string names are parameters the operator can test even
            # when no capture stored them (discovery kept the URL, the fetch
            # dropped the query). Marked as URL-sourced and merged by name.
            for name, _value in urllib.parse.parse_qsl(
                    str(endpoint.get("query") or ""), keep_blank_values=True):
                if not name or name in by_name:
                    continue
                by_name[name] = {"name": name, "source_mode": "url",
                                 "discovery_sources": ["url"]}
        return [by_name[name] for name in sorted(by_name)]

    groups: list[list[dict]] = []
    grouped: dict[tuple[str, str], list[dict]] = {}
    for endpoint in endpoints:
        host_key = str(endpoint.get("hostname") or "").lower()
        path_key = str(endpoint.get("path") or "/").rstrip("/") or "/"
        key = (host_key, path_key)
        group = grouped.get(key)
        if group is None:
            group = []
            grouped[key] = group
            groups.append(group)
        group.append(endpoint)

    out = []
    for group in groups:
        primary = group[0]
        eid = int(primary["id"])
        group_ids = [int(item["id"]) for item in group]
        host = str(primary.get("hostname") or "")
        port = primary.get("port")
        scheme = primary.get("scheme") or "http"

        def display_origin(item_scheme, item_host, item_port):
            authority = f"[{item_host}]" if ":" in item_host else item_host
            default = ((item_scheme == "http" and item_port == 80)
                       or (item_scheme == "https" and item_port == 443))
            if item_port and not default:
                return f"{item_scheme}://{authority}:{item_port}"
            return f"{item_scheme}://{authority}"

        origin = display_origin(scheme, host, port)
        path = primary.get("path") or "/"
        query = primary.get("query") or ""
        full_path = path + (("?" + query) if query else "")
        classification = None
        endpoints_seen: list[tuple[str, int | None, str]] = []
        for item in group:
            item_host = str(item.get("hostname") or "")
            item_port = item.get("port")
            item_scheme = item.get("scheme") or "http"
            item_origin = display_origin(item_scheme, item_host, item_port)
            endpoints_seen.append((item_scheme, item_port, item_origin))
            item_path = item.get("path") or "/"
            item_query = item.get("query") or ""
            item_full = item_path + (("?" + item_query) if item_query else "")
            host_keys = [item_host.lower()]
            if item_port:
                host_keys.insert(0, f"{item_host}:{item_port}".lower())
            stored = captures.get(int(item["id"])) or {}
            candidate = stored.get("classification")
            if not candidate:
                for key in host_keys:
                    candidate = (modes.get((key, item_full))
                                 or modes.get((key, item_path)))
                    if candidate:
                        break
            if classification is None and candidate:
                classification = candidate
        group_forms = merged_forms(group_ids)
        group_params = merged_params(group)
        merged_matches: list[dict] = []
        seen_matches: set = set()
        for item_id in group_ids:
            for match in matches.get(item_id, []):
                match_key = match.get("match_id")
                if match_key in seen_matches:
                    continue
                seen_matches.add(match_key)
                merged_matches.append(match)
        merged_matches.sort(key=lambda match: match.get("match_id") or 0)
        source_tokens: list[str] = []
        for item in group:
            source_tokens = merge_sources(
                source_tokens, (item.get("source") or "").split(","))
        methods = sorted({str(item.get("method") or "").upper()
                          for item in group if item.get("method")})
        method = str(primary.get("method") or "").upper() or (
            methods[0] if methods else None) or None
        origins_seen: list[str] = []
        services_seen: list[dict] = []
        for item_scheme, item_port, item_origin in endpoints_seen:
            if item_origin not in origins_seen:
                origins_seen.append(item_origin)
            service = {"scheme": item_scheme, "port": item_port,
                       "origin": item_origin}
            if service not in services_seen:
                services_seen.append(service)
        finding_count = sum(finding_counts.get(item_id, 0)
                            for item_id in group_ids)
        finding_id = next((finding_ids.get(item_id) for item_id in group_ids
                           if finding_ids.get(item_id) is not None), None)
        has_inputs = bool(group_forms or group_params)
        has_suggestion = any(
            match.get("status") in
            ("suggested", "approved", "executed", "confirmed")
            for match in merged_matches)
        out.append({
            "id": eid,
            "ids": group_ids,
            "host_id": primary.get("host_id"),
            "hostname": host,
            "service_id": primary.get("service_id"),
            "service_ids": sorted({item.get("service_id") for item in group
                                   if item.get("service_id") is not None}),
            "scheme": scheme,
            "port": port,
            "origin": origin,
            "origins": origins_seen,
            "services": services_seen,
            "path": path,
            "query": query,
            "full_path": full_path,
            "method": method,
            "methods": methods,
            "source": ",".join(source_tokens),
            "sources": source_tokens,
            "resolution": primary.get("resolution"),
            "classification": classification,
            "finding_id": finding_id,
            "finding_count": finding_count,
            "forms": group_forms,
            "params": group_params,
            "matches": merged_matches,
            "has_inputs": has_inputs,
            "has_suggestion": has_suggestion,
            "candidate": bool(has_inputs and not has_suggestion),
        })
    return out


def list_endpoint_capture_candidates(db_path: Path, scan_id: int | None = None,
                                     limit: int | None = None,
                                     unauth_only: bool = False) -> list[dict]:
    """Backfill worklist, oldest first.

    Default: endpoints with no capture row yet. ``unauth_only``: endpoints
    whose only observation is anonymous (``auth_json`` empty), which is the
    worklist a session-bound scan must refresh before its matcher runs.
    """
    conn = get_conn(db_path)
    try:
        where = ("c.endpoint_id IS NOT NULL AND (c.auth_json IS NULL "
                 "OR c.auth_json='' OR c.auth_json LIKE '%\"error\"%')"
                 if unauth_only else "c.endpoint_id IS NULL")
        sql = ("SELECT e.id, e.host_id, e.path, e.query, e.method, e.service_id, "
               "h.hostname, sv.scheme, sv.port "
               "FROM endpoints e JOIN hosts h ON h.id=e.host_id "
               "LEFT JOIN services sv ON sv.id=e.service_id "
               "LEFT JOIN endpoint_captures c ON c.endpoint_id=e.id "
               f"WHERE {where} "
               "AND e.resolution NOT IN ('legacy-split','legacy-merged')")
        params: list = []
        if scan_id is not None:
            sql += " AND e.first_seen_scan_id<=?"
            params.append(scan_id)
        sql += " ORDER BY e.id"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))
        try:
            return [dict(row) for row in conn.execute(sql, params)]
        except sqlite3.OperationalError:
            # A project DB that predates endpoint capture (or has not been
            # through init_project_db yet) has no pending worklist.
            return []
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


def list_matches(db_path: Path, status: str | None = None,
                 limit: int | None = 500) -> list[dict]:
    sql = (
        "SELECT m.id AS match_id, m.playbook_id, m.status, m.result, "
        "m.approved_by, m.approved_at, f.id AS finding_id, f.service_id, f.scan_id, "
        "f.raw_json, h.hostname, f.kind, f.value AS finding_value, "
        "e.path AS endpoint_path "
        "FROM playbook_matches m "
        "JOIN findings f ON f.id=m.finding_id "
        "JOIN hosts h ON h.id=f.host_id "
        "LEFT JOIN endpoints e ON e.id=f.endpoint_id"
    )
    args: list = []
    if status:
        sql += " WHERE m.status=?"
        args.append(status)
    sql += " ORDER BY m.id DESC"
    if limit:
        sql += f" LIMIT {int(limit)}"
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


def purge_suggested_matches(db_path: Path, playbook_ids,
                            note: str = "stale force-list noise") -> int:
    """Reject pending suggestions for the named playbooks, preserving history.

    Used to clear old force-listed drafts/static-asset upload matches after the
    generator is fixed. Only status='suggested' rows are touched; confirmed,
    executed and already-rejected matches are never rewritten.
    """
    ids = [str(pid).strip() for pid in playbook_ids if str(pid).strip()]
    if not ids:
        return 0
    marks = ",".join("?" for _ in ids)
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "UPDATE playbook_matches SET status='rejected', approved_by='cleanup', "
            "approved_at=?, result=COALESCE(result,'') || ? "
            f"WHERE status='suggested' AND playbook_id IN ({marks})",
            [now_iso(), f" [{note}]", *ids],
        )
        conn.commit()
        return int(cur.rowcount or 0)
    finally:
        conn.close()


def reject_suggested_matches(db_path: Path, reasons: dict, approved_by: str = "dedupe") -> int:
    """Reject named pending suggestions, one note each (history kept).

    Only status='suggested' rows move; a decided match is never rewritten.
    """
    pairs = [(int(mid), str(note or "")) for mid, note in (reasons or {}).items()]
    if not pairs:
        return 0
    conn = get_conn(db_path)
    try:
        n = 0
        for match_id, note in pairs:
            cur = conn.execute(
                "UPDATE playbook_matches SET status='rejected', approved_by=?, "
                "approved_at=?, result=COALESCE(result,'') || ? "
                "WHERE id=? AND status='suggested'",
                (approved_by, now_iso(), f" [{note}]", match_id),
            )
            n += int(cur.rowcount or 0)
        conn.commit()
        return n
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


# ---- Wordlist bundles (a saved multi-source payload selection) ----

BUNDLES_SCHEMA = """
CREATE TABLE IF NOT EXISTS wordlist_bundles (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  cls TEXT NOT NULL,                    -- payload class, e.g. xss
  sources TEXT NOT NULL,                -- JSON array of wordlist names
  sort INTEGER NOT NULL DEFAULT 0,
  include TEXT,                         -- regex kept when set
  exclude TEXT,                         -- regex dropped when set
  created_at TEXT NOT NULL
);
"""


def _ensure_bundles(db_path: Path) -> None:
    key = "bundles:" + str(db_path)
    if key in _ALTERED:
        return
    conn = get_conn(db_path)
    try:
        conn.executescript(BUNDLES_SCHEMA)
        conn.commit()
        _ALTERED.add(key)
    finally:
        conn.close()


def create_bundle(db_path: Path, name: str, cls: str, sources: list[str],
                  *, sort: bool = False, include: str | None = None,
                  exclude: str | None = None) -> int:
    """Save a named selection of sources + filters for one payload class."""
    import json as _json

    _ensure_bundles(db_path)
    name = (name or "").strip()[:60]
    cls = (cls or "custom").strip().lower()[:30]
    if not name:
        raise ValueError("bundle needs a name")
    if not cls:
        raise ValueError("bundle needs a class")
    clean: list[str] = []
    for source in sources or []:
        text = str(source).strip()
        if text and text not in clean:
            clean.append(text)
    if not clean:
        raise ValueError("bundle needs at least one source")
    if len(clean) > 50:
        raise ValueError("a bundle holds at most 50 sources")
    for label, value in (("include", include), ("exclude", exclude)):
        if value and len(str(value)) > 200:
            raise ValueError(f"{label} filter is too long (200 chars)")
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO wordlist_bundles(name, cls, sources, sort, include, "
            "exclude, created_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
            (name, cls, _json.dumps(clean), int(bool(sort)),
             (include or None), (exclude or None), now_iso()))
        conn.commit()
        return int(cur.lastrowid)
    except sqlite3.IntegrityError:
        raise ValueError(f"bundle {name!r} already exists")
    finally:
        conn.close()


def list_bundles(db_path: Path) -> list[dict]:
    _ensure_bundles(db_path)
    conn = get_conn(db_path)
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM wordlist_bundles ORDER BY id")]
    finally:
        conn.close()


def get_bundle(db_path: Path, bundle_id: int) -> dict | None:
    _ensure_bundles(db_path)
    conn = get_conn(db_path)
    try:
        row = conn.execute("SELECT * FROM wordlist_bundles WHERE id=?",
                           (int(bundle_id),)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def delete_bundle(db_path: Path, bundle_id: int) -> bool:
    _ensure_bundles(db_path)
    conn = get_conn(db_path)
    try:
        cur = conn.execute("DELETE FROM wordlist_bundles WHERE id=?",
                           (int(bundle_id),))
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


def list_relationships(db_path: Path, limit: int = 2000) -> list[dict]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT r.id, r.source_host_id, r.target_host_id, r.source_service_id, r.target_service_id, r.relation_kind, "
            "r.evidence, r.scan_id, s.hostname AS source_host, "
            "t.hostname AS target_host "
            "FROM relationships r "
            "JOIN hosts s ON s.id=r.source_host_id "
            "LEFT JOIN hosts t ON t.id=r.target_host_id "
            "ORDER BY r.id LIMIT ?", (max(0, int(limit)),)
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
            endpoints = conn.execute(
                "SELECT COUNT(*) AS n FROM endpoints WHERE host_id=?",
                (h["id"],)).fetchone()
            categories = {c["category"]: int(c["n"]) for c in cats}
            out.append({
                "id": int(h["id"]), "hostname": h["hostname"],
                "status": h["status"],
                "categories": categories,
                "endpoints": int(endpoints["n"] if endpoints else 0),
                "total": sum(categories.values()),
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
            "finished_at, detail) VALUES(?, ?, 'done', ?, NULL) "
            "ON CONFLICT(scan_id, collector_name) DO UPDATE SET "
            "status='done', finished_at=excluded.finished_at, detail=NULL",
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


def mark_checkpoint_result(db_path: Path, scan_id: int, collector_name: str,
                           status: str, detail: str | None = None) -> None:
    """Record done/partial/failed without claiming incomplete collectors succeeded.

    C5: detail keeps the blocking reasons in the database, so a finished scan
    still says why a collector is partial after the in-memory events are gone.
    """
    text = str(detail or "").strip()[:600] or None
    if status == "done":
        text = None
    conn = get_conn(db_path)
    try:
        conn.execute(
            "UPDATE scan_checkpoints SET status=?, finished_at=?, detail=? "
            "WHERE scan_id=? AND collector_name=?",
            (status, now_iso(), text, scan_id, collector_name))
        conn.commit()
    finally:
        conn.close()


def scan_coverage(db_path: Path, scan_id: int) -> list[dict]:
    """Per-collector status and detail for one scan, oldest row order by name."""
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT collector_name, status, detail, started_at, finished_at "
            "FROM scan_checkpoints WHERE scan_id=? ORDER BY collector_name",
            (scan_id,)).fetchall()
        return [{"collector_name": str(r["collector_name"]),
                 "status": str(r["status"]),
                 "detail": str(r["detail"] or ""),
                 "started_at": r["started_at"],
                 "finished_at": r["finished_at"]} for r in rows]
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
