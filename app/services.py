"""Versioned service identities and conservative migration of historical endpoints."""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import sqlite3
import time
import uuid
from urllib.parse import urlsplit

from app.scope import target_host

VERSION = 3

log = logging.getLogger(__name__)


def identity(url):
    if not isinstance(url,str) or any(c.isspace() for c in url):
        raise ValueError('service URL contains whitespace')
    parts=urlsplit(url)
    if parts.scheme not in ('http','https') or not parts.hostname or parts.username is not None:
        raise ValueError('service requires a concrete HTTP(S) URL without credentials')
    return target_host(url),parts.port or (443 if parts.scheme=='https' else 80),parts.scheme


def connect(path):
    con=sqlite3.connect(path,timeout=30)
    con.row_factory=sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    return con


def _service(con,host_id,url):
    host,port,scheme=identity(url)
    row=con.execute('SELECT hostname FROM hosts WHERE id=?',(host_id,)).fetchone()
    if not row or target_host(row[0]) != host:
        raise ValueError('service URL hostname does not match its host')
    con.execute('INSERT OR IGNORE INTO services(host_id,port,scheme,tls) VALUES (?,?,?,?)',
                (host_id,port,scheme,int(scheme=='https')))
    return con.execute('SELECT id FROM services WHERE host_id=? AND port=? AND scheme=?',
                       (host_id,port,scheme)).fetchone()[0]


def ensure_service(path,host_id,url):
    with closing(connect(path)) as con, con:
        return _service(con,host_id,url)


def _urls(value, raw):
    candidates=[]
    if isinstance(value,str) and value.startswith(('http://','https://')):
        candidates.append(value)
    try:
        payload=json.loads(raw or '{}')
    except (ValueError,TypeError):
        payload={}
    if isinstance(payload,dict):
        for entry in [payload]+(payload.get('observations') if isinstance(payload.get('observations'),list) else []):
            if isinstance(entry,dict):
                url=entry.get('url')
                if isinstance(url,str) and url.startswith(('http://','https://')):
                    candidates.append(url)
    return set(candidates)


def migrate(path):
    """Backup before mutation; schema/data changes roll back together on failure."""
    path=Path(path)
    with closing(connect(path)) as con:
        current=con.execute('PRAGMA user_version').fetchone()[0]
        if current >= VERSION:
            return None
        # sqlite backup is a consistent snapshot, including committed WAL data.
        backup=path.with_name(path.name+'.pre-v3-'+uuid.uuid4().hex[:12]+'.bak')
        with closing(sqlite3.connect(backup)) as destination:
            con.backup(destination)
        con.execute('BEGIN IMMEDIATE')
        try:
            if con.execute('PRAGMA user_version').fetchone()[0] >= VERSION:
                con.rollback()
                return backup
            _migrate(con)
            violations=con.execute('PRAGMA foreign_key_check').fetchall()
            if violations:
                raise ValueError('migration refused: existing or new foreign-key violations')
            con.execute('PRAGMA user_version=3')
            con.execute("INSERT OR REPLACE INTO project_meta(key,value) VALUES ('schema_version','3')")
            con.commit()
        except BaseException:
            con.rollback()
            raise
        return backup


def _migrate(con):
    con.execute('''CREATE TABLE services(id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL REFERENCES hosts(id),
                   port INTEGER NOT NULL CHECK(port>0 AND port<65536),scheme TEXT NOT NULL,
                   tls INTEGER NOT NULL DEFAULT 0,server TEXT,UNIQUE(host_id,port,scheme))''')
    additions={
        'endpoints':[('service_id','INTEGER REFERENCES services(id)'),('query',"TEXT NOT NULL DEFAULT ''"),
                     ('resolution',"TEXT NOT NULL DEFAULT 'legacy-unresolved'")],
        'findings':[('service_id','INTEGER REFERENCES services(id)')],
        'tech_stack':[('service_id','INTEGER REFERENCES services(id)')],
        'relationships':[('source_service_id','INTEGER REFERENCES services(id)'),
                         ('target_service_id','INTEGER REFERENCES services(id)')],
        'playbook_matches':[('service_id','INTEGER REFERENCES services(id)'),
                            ('snapshot_version','INTEGER NOT NULL DEFAULT 2')],
    }
    for table,columns in additions.items():
        existing={row[1] for row in con.execute(f'PRAGMA table_info({table})')}
        for column,kind in columns:
            if column not in existing:
                con.execute(f'ALTER TABLE {table} ADD COLUMN {column} {kind}')
    con.execute('''CREATE TABLE endpoint_migration_map(legacy_id INTEGER NOT NULL REFERENCES endpoints(id),
                   endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),reason TEXT NOT NULL,
                   PRIMARY KEY(legacy_id,endpoint_id))''')
    con.execute('''CREATE TABLE execution_events(id TEXT PRIMARY KEY,playbook_id TEXT NOT NULL,
                   service_id INTEGER REFERENCES services(id),tech_key TEXT NOT NULL,
                   verdict TEXT NOT NULL,created_at TEXT NOT NULL)''')
    con.execute('''CREATE TABLE service_playbook_stats(playbook_id TEXT NOT NULL,
                   service_id INTEGER NOT NULL REFERENCES services(id),tech_key TEXT NOT NULL,
                   executed INTEGER NOT NULL DEFAULT 0,confirmed INTEGER NOT NULL DEFAULT 0,
                   PRIMARY KEY(playbook_id,service_id,tech_key))''')
    for endpoint in con.execute('SELECT * FROM endpoints').fetchall():
        parts=urlsplit(endpoint['path'])
        path=parts.path or '/'
        query=parts.query
        con.execute("UPDATE endpoints SET path=?,query=?,method=NULLIF(method,'') WHERE id=?",(path,query,endpoint['id']))
        services=set()
        finding_services={}
        rows=con.execute('SELECT id,value,raw_json FROM findings WHERE endpoint_id=?',
                         (endpoint['id'],)).fetchall()
        for row in rows:
            ids=set()
            for url in _urls(row['value'],row['raw_json']):
                parsed=urlsplit(url)
                # A URL about a different path isn't provenance for this endpoint.
                if (parsed.path or '/',parsed.query)!=(path,query):
                    continue
                try:
                    ids.add(_service(con,endpoint['host_id'],url))
                except ValueError:
                    continue
            services.update(ids)
            finding_services[row['id']]=ids
        if len(services)==1:
            service_id=next(iter(services))
            con.execute("UPDATE endpoints SET service_id=?,resolution='resolved' WHERE id=?",
                        (service_id,endpoint['id']))
            con.execute('INSERT INTO endpoint_migration_map VALUES (?,?,?)',
                        (endpoint['id'],endpoint['id'],'single explicit URL service'))
            for fid,ids in finding_services.items():
                if ids==services:
                    con.execute('UPDATE findings SET service_id=? WHERE id=?',(service_id,fid))
        elif services:
            con.execute("UPDATE endpoints SET resolution='legacy-split' WHERE id=?",(endpoint['id'],))
            for service_id in sorted(services):
                cursor=con.execute('''INSERT INTO endpoints(host_id,path,query,method,source,
                           first_seen_scan_id,last_seen_scan_id,service_id,resolution)
                           VALUES(?,?,?,?,?,?,?,?,'resolved')''',
                    (endpoint['host_id'],path,query,endpoint['method'] or None,endpoint['source'],
                     endpoint['first_seen_scan_id'],endpoint['last_seen_scan_id'],service_id))
                new_id=cursor.lastrowid
                con.execute('INSERT INTO endpoint_migration_map VALUES (?,?,?)',
                            (endpoint['id'],new_id,'explicit URL services split; historical execution unchanged'))
                for fid,ids in finding_services.items():
                    if ids=={service_id}:
                        con.execute('UPDATE findings SET endpoint_id=?,service_id=? WHERE id=?',
                                    (new_id,service_id,fid))
        else:
            con.execute('INSERT INTO endpoint_migration_map VALUES (?,?,?)',
                        (endpoint['id'],endpoint['id'],'no unambiguous URL provenance; no scheme/port guessed'))
    # Older executions keep snapshot_version=2 and service_id=NULL, even when
    # their finding gains provenance. Never retroactively suppress a service.
    duplicates=con.execute("SELECT service_id,path,query,COALESCE(method,'') AS method FROM endpoints WHERE resolution='resolved' GROUP BY service_id,path,query,COALESCE(method,'') HAVING COUNT(*)>1").fetchall()
    for group in duplicates:
        rows=con.execute("SELECT id FROM endpoints WHERE service_id=? AND path=? AND query=? AND COALESCE(method,'')=? AND resolution='resolved' ORDER BY id",tuple(group)).fetchall()
        canonical=rows[0][0]
        sources=set()
        for item in rows:
            source=con.execute('SELECT source FROM endpoints WHERE id=?',(item[0],)).fetchone()[0]
            sources.update((source or '').split(','))
        con.execute('UPDATE endpoints SET source=? WHERE id=?',(','.join(sorted(sources-{''})),canonical))
        for row in rows[1:]:
            con.execute('UPDATE findings SET endpoint_id=? WHERE endpoint_id=?',(canonical,row[0]))
            con.execute("UPDATE endpoints SET resolution='legacy-merged' WHERE id=?",(row[0],))
            con.execute('INSERT OR REPLACE INTO endpoint_migration_map VALUES (?,?,?)',
                        (row[0],canonical,'duplicate resolved identity; historical ID retained'))
    con.execute("CREATE UNIQUE INDEX endpoint_service_identity ON endpoints(service_id,path,query,COALESCE(method,'')) WHERE resolution='resolved'")
    con.execute('CREATE INDEX finding_service ON findings(service_id)')
    con.execute('CREATE INDEX execution_service ON playbook_matches(service_id,playbook_id,snapshot_version)')


def _transient_write_error(exc: sqlite3.OperationalError) -> bool:
    """True for the write errors that a retry actually fixes.

    In WAL mode SQLite-on-Windows reports 'attempt to write a readonly
    database' when a connection races the creation of the WAL index — measured
    2026-11-01 with 12 concurrent writers: 1 failed, 11 succeeded, and the same
    call succeeds on the next attempt. 'database is locked' is the same story
    with a different name.
    """
    text = str(exc).lower()
    return 'readonly' in text or 'locked' in text


def add_endpoint(path, host_id, endpoint, scan_id, source=None, method=None,
                 url=None, service_id=None):
    for attempt in range(5):
        try:
            return _add_endpoint_once(path, host_id, endpoint, scan_id,
                                      source, method, url, service_id)
        except sqlite3.OperationalError as exc:
            if attempt == 4 or not _transient_write_error(exc):
                raise
            time.sleep(0.05 * (attempt + 1))


def _declared_url(path, url):
    """Rewrite a root-host URL to the origin the project declared.

    Discovery sources disagree about scheme and port: a URL reconstructed
    from a bare hostname says https:443 for an app on http:3000, and the
    service row created from it then poisons every later URL build. The
    declared origin is project state, so it wins for the root host.
    """
    if not url:
        return url
    try:
        with closing(connect(path)) as con:
            meta = dict(con.execute('SELECT key,value FROM project_meta'))
        base = meta.get('base_url')
        root = (meta.get('root_target') or '').strip().lower()
        parts = urlsplit(url)
        if not base or not root or (parts.hostname or '').lower() != root:
            return url
        base_parts = urlsplit(base)
        if base_parts.scheme not in ('http','https') or not base_parts.hostname:
            return url
        authority = base_parts.hostname
        if ':' in authority:
            authority = f'[{authority}]'
        if base_parts.port is not None:
            authority = f'{authority}:{base_parts.port}'
        # SplitResult takes FIVE positional fields; passing the 5-tuple as one
        # argument raised "_SplitResultBase.__new__() missing 4 required
        # positional arguments" and killed crawl_modes on every scan of a
        # non-default-port target (measured 2026-11-03 on Juice Shop :3000).
        # SplitResult takes FIVE positional fields; passing the 5-tuple as one
        # argument raised "_SplitResultBase.__new__() missing 4 required
        # positional arguments" and killed crawl_modes on every scan of a
        # non-default-port target (measured 2026-11-03 on Juice Shop :3000).
        return urlsplit(url).__class__(
            base_parts.scheme, authority, parts.path, parts.query,
            parts.fragment).geturl()
    except (sqlite3.Error, ValueError):
        return url


def _add_endpoint_once(path,host_id,endpoint,scan_id,source=None,method=None,url=None,service_id=None):
    from app.normalize import endpoint_path
    if url is None and endpoint.startswith(('http://','https://')):
        url=endpoint
    url=_declared_url(path,url)
    normalized=endpoint_path(endpoint)
    parts=urlsplit(normalized)
    route,query=parts.path or '/',parts.query
    method=method.upper() if method else None
    with closing(connect(path)) as con:
        con.execute('BEGIN IMMEDIATE')
        try:
            if url:
                service_id=_service(con,host_id,url)
            if service_id is not None:
                row=con.execute('SELECT host_id FROM services WHERE id=?',(service_id,)).fetchone()
                if not row or row[0]!=host_id:
                    raise ValueError('endpoint service does not belong to its host')
            # endpoints.first_seen_scan_id / last_seen_scan_id carry a FOREIGN
            # KEY to scans(id). A scan row can be gone while its persistence
            # still runs (a killed or reconciled scan, or a DB swap), and the
            # UPDATE then raised "FOREIGN KEY constraint failed" mid-scan.
            # Losing the link is honest; aborting discovery is not.
            link_scan_id = scan_id if con.execute(
                'SELECT 1 FROM scans WHERE id=?',(scan_id,)).fetchone() else None
            existing=con.execute('''SELECT id,source FROM endpoints WHERE host_id=? AND path=? AND query=?
                AND service_id IS ? AND method IS ? AND resolution NOT IN ('legacy-split','legacy-merged') ''',
                (host_id,route,query,service_id,method)).fetchone()
            created = existing is None
            if existing:
                sources=sorted((set((existing['source'] or '').split(','))|set((source or '').split(',')))-{''})
                con.execute('UPDATE endpoints SET source=?,last_seen_scan_id=? WHERE id=?',
                            (','.join(sources),link_scan_id,existing['id']))
                eid=existing['id']
            else:
                eid=con.execute('''INSERT INTO endpoints(host_id,path,query,method,source,first_seen_scan_id,
                    last_seen_scan_id,service_id,resolution) VALUES(?,?,?,?,?,?,?,?,?)''',
                    (host_id,route,query,method,source,link_scan_id,link_scan_id,service_id,
                     'resolved' if service_id is not None else 'legacy-unresolved')).lastrowid
            con.commit()
        except BaseException:
            con.rollback()
            raise
    # Registration-layer capture (2026-10-25): EVERY discovery source that
    # creates an endpoint reaches this one funnel, so the capture hook lives
    # here rather than in a collector. It reserves the single capture and
    # enqueues it; the scan's worker performs the dual-mode fetch. A
    # rediscovery (created=False) never reserves or fetches again. Outside a
    # scan this is a no-op, and a capture failure must never fail discovery.
    if created:
        try:
            from app import endpoint_capture
            endpoint_capture.note_registration(path, eid, scan_id)
        except (ImportError, OSError, ValueError) as exc:
            log.warning('endpoint capture skipped for %s: %s', eid, exc)
    return eid


def tech_for_service(path,service_id):
    with closing(connect(path)) as con:
        return [dict(row) for row in con.execute('SELECT * FROM tech_stack WHERE service_id=?',(service_id,))]


def snapshot(path,service_id):
    rows=tech_for_service(path,service_id)
    values=sorted({(r['software_name'].lower(),r['version'] or '') for r in rows})
    return f'v3:{service_id}:'+hashlib.sha256(json.dumps(values).encode()).hexdigest()


def record_execution(path,event_id,playbook_id,service_id,tech_key,verdict):
    """One unique event updates overall once, never by summing dimension rows."""
    if verdict not in ('confirmed','not_found','inconclusive','error'):
        raise ValueError('invalid execution verdict')
    now=datetime.now(timezone.utc).isoformat()
    with closing(connect(path)) as con, con:
        inserted=con.execute('INSERT OR IGNORE INTO execution_events VALUES(?,?,?,?,?,?)',
                             (event_id,playbook_id,service_id,tech_key,verdict,now)).rowcount
        if not inserted:
            return False
        confirmed=int(verdict=='confirmed')
        for key in dict.fromkeys(['overall',tech_key]):
            con.execute('''INSERT INTO playbook_stats(playbook_id,tech_key,executed,confirmed,updated_at)
                VALUES(?,?,1,?,?) ON CONFLICT(playbook_id,tech_key) DO UPDATE SET
                executed=executed+1,confirmed=confirmed+excluded.confirmed,updated_at=excluded.updated_at''',
                (playbook_id,key,confirmed,now))
        if service_id is not None:
            con.execute('''INSERT INTO service_playbook_stats(playbook_id,service_id,tech_key,executed,confirmed)
                VALUES(?,?,?,1,?) ON CONFLICT(playbook_id,service_id,tech_key) DO UPDATE SET
                executed=executed+1,confirmed=confirmed+excluded.confirmed''',
                (playbook_id,service_id,tech_key,confirmed))
        return True


def provenance_url(value,raw,hostname):
    urls=[]
    for url in _urls(value,raw):
        try:
            host,port,scheme=identity(url)
            if host==target_host(hostname):
                urls.append(url)
        except ValueError:
            continue
    origins={identity(url) for url in urls}
    return sorted(urls)[0] if len(origins)==1 else None
