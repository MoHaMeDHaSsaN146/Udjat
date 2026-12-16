"""Project-local, redacted-before-write immutable evidence and optional FTS5."""
from contextlib import closing
from datetime import datetime,timezone
import hashlib
import json
import os
import re
import sqlite3
from contextlib import suppress
from urllib.parse import parse_qsl,urlsplit
from app import db,runtime,services,sessions

REDACTION_VERSION='udjat-evidence-1'
MAX_TEXT=1024*1024
DEFAULT_QUOTA=1024*1024*1024
SENSITIVE=re.compile(r'password|passwd|secret|token|authorization|cookie|session|api.?key|private.?key|credential',re.I)
MASK='[REDACTED]'


class EvidenceError(ValueError):
    """Saving or reading evidence failed; coverage must remain explicit."""


def directory(project):
    root=project.project_dir.resolve()
    path=root/'evidence'
    if path.is_symlink() or path.resolve().parent!=root:
        raise EvidenceError('invalid project evidence directory')
    path.mkdir(exist_ok=True)
    blobs=path/'blobs'
    if blobs.is_symlink() or blobs.resolve().parent!=path:
        raise EvidenceError('invalid evidence blob directory')
    blobs.mkdir(exist_ok=True)
    return path


def enable_fts(con):
    try:
        con.execute('CREATE VIRTUAL TABLE IF NOT EXISTS evidence_fts USING fts5(evidence_id UNINDEXED,text)')
        return True
    except sqlite3.OperationalError:
        return False


def connect(project):
    manifest=directory(project)/'manifest.sqlite3'
    if manifest.is_symlink():
        raise EvidenceError('manifest links are not allowed')
    con=sqlite3.connect(manifest,timeout=15)
    con.row_factory=sqlite3.Row
    con.executescript('''CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1),enabled INTEGER NOT NULL,
        max_text INTEGER NOT NULL,quota INTEGER NOT NULL,retention_days INTEGER NOT NULL);
        INSERT OR IGNORE INTO settings VALUES(1,0,1048576,1073741824,30);
        CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY,service_id INTEGER,run_id INTEGER,
        created TEXT NOT NULL,content_type TEXT NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,
        redaction_version TEXT NOT NULL,coverage TEXT NOT NULL,protected INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS evidence_hash ON evidence(hash);
        CREATE TABLE IF NOT EXISTS coverage(id INTEGER PRIMARY KEY,created TEXT NOT NULL,status TEXT NOT NULL);''')
    if enable_fts(con):
        # Recover the index after a runtime without FTS5; index only verified
        # already-redacted blobs. Retention cannot leave orphan search rows.
        con.execute('DELETE FROM evidence_fts WHERE evidence_id NOT IN (SELECT id FROM evidence)')
        missing=con.execute('SELECT id,hash,size FROM evidence WHERE id NOT IN (SELECT evidence_id FROM evidence_fts)').fetchall()
        for row in missing:
            try:
                data=blob_path(project,row['hash']).read_bytes()
                if len(data)==row['size'] and hashlib.sha256(data).hexdigest()==row['hash']:
                    con.execute('INSERT INTO evidence_fts(evidence_id,text) VALUES(?,?)',(row['id'],data.decode()))
            except (OSError,UnicodeError):
                pass  # read() reports missing/corrupt evidence explicitly
    con.commit()
    return con


def settings(project):
    with closing(connect(project)) as con:
        result=dict(con.execute('SELECT * FROM settings WHERE id=1').fetchone())
        result['search_available']=enable_fts(con)
        return result


def configure(project,enabled,max_text=MAX_TEXT,quota=DEFAULT_QUOTA,retention_days=30):
    if type(enabled) is not bool or type(max_text) is not int or not 1<=max_text<=8*MAX_TEXT:
        raise EvidenceError('invalid capture setting or text limit (1 byte to 8 MiB)')
    if type(quota) is not int or not 1<=quota<=1024*DEFAULT_QUOTA or type(retention_days) is not int or not 1<=retention_days<=3650:
        raise EvidenceError('invalid project quota or retention days')
    with runtime.project_lock(directory(project)),closing(connect(project)) as con,con:
        con.execute('UPDATE settings SET enabled=?,max_text=?,quota=?,retention_days=? WHERE id=1',
            (int(enabled),max_text,quota,retention_days))


def redact(body,content_type,secrets=(),limit=MAX_TEXT):
    """Return only sanitized bytes; rejected bodies are replaced, never truncated raw."""
    kind=content_type.split(';',1)[0].strip().lower()
    reason='redacted text; unknown unlabeled secrets cannot be guaranteed absent'
    if len(body)>limit:
        return b'[BODY OMITTED: size limit]','omitted: size limit'
    try:
        text=body.decode('utf-8',errors='strict')
    except UnicodeError:
        return b'[BODY OMITTED: binary or encoding]','omitted: binary or encoding'
    def clean(value):
        for secret in secrets:
            if secret:
                value=value.replace(secret,MASK)
        return sessions.redact_text(value)
    try:
        if kind=='application/json' or kind.endswith('+json'):
            parsed=json.loads(text)
            def walk(value):
                if isinstance(value,dict):
                    return {clean(str(k)):MASK if SENSITIVE.search(str(k)) else walk(v) for k,v in value.items()}
                if isinstance(value,list):
                    return [walk(v) for v in value]
                return clean(value) if isinstance(value,str) else value
            text=json.dumps(walk(parsed),ensure_ascii=False,sort_keys=True,separators=(',',':'))
        elif kind=='text/plain' and not any(ord(c)<32 and c not in '\r\n\t' for c in text):
            text=clean(text)
        else:
            return b'[BODY OMITTED: unsupported or sensitive format]','omitted: unsupported or sensitive format'
    except (ValueError,RecursionError):
        return b'[BODY OMITTED: unparseable]','omitted: unparseable'
    data=clean(text).encode('utf-8')
    if len(data)>limit:
        return b'[BODY OMITTED: redacted size limit]','omitted: redacted size limit'
    return data,reason


def blob_path(project,digest):
    if not re.fullmatch('[a-f0-9]{64}',digest):
        raise EvidenceError('invalid evidence content hash')
    path=directory(project)/'blobs'/digest
    if path.is_symlink():
        raise EvidenceError('blob links are not allowed')
    return path


def save(project,body,content_type,*,service_id=None,run_id=None,secrets=(),protected=False):
    """Write redacted bytes only. Metadata identifiers must belong to this project."""
    if not isinstance(body,bytes):
        raise EvidenceError('evidence body must be bytes')
    with runtime.project_lock(directory(project)):
        with closing(db.get_conn(project.db_path)) as project_con:
            for identifier,table in ((service_id,'services'),(run_id,'scans')):
                if identifier is not None and project_con.execute(f'SELECT id FROM {table} WHERE id=?',(identifier,)).fetchone() is None:
                    raise EvidenceError('evidence metadata does not belong to this project')
        with closing(connect(project)) as con:
            config=dict(con.execute('SELECT * FROM settings WHERE id=1').fetchone())
            data,coverage=redact(body,content_type,secrets,config['max_text'])
            digest=hashlib.sha256(data).hexdigest()
            path=blob_path(project,digest)
            created=False
            try:
                # Account blobs and a conservative per-manifest/index allowance.
                # Filesystem/journal overhead remains visible in the UI.
                used=sum(p.stat().st_size for p in path.parent.iterdir() if p.is_file())
                logical=con.execute('SELECT COALESCE(SUM(size*4+4096),0) FROM evidence').fetchone()[0]
                if used+logical+(0 if path.exists() else len(data))+len(data)*4+4096>config['quota']:
                    raise EvidenceError('evidence project quota exhausted; capture incomplete')
                if path.exists():
                    if path.read_bytes()!=data:
                        raise EvidenceError('immutable evidence blob integrity failure')
                else:
                    with path.open('xb') as output:
                        created=True
                        output.write(data)
                        output.flush()
                        os.fsync(output.fileno())
                with con:
                    cur=con.execute('INSERT INTO evidence(service_id,run_id,created,content_type,hash,size,redaction_version,coverage,protected) VALUES(?,?,?,?,?,?,?,?,?)',
                        (service_id,run_id,datetime.now(timezone.utc).isoformat(),content_type.split(';',1)[0][:100],digest,len(data),REDACTION_VERSION,coverage,int(bool(protected))))
                    identifier=cur.lastrowid
                    if enable_fts(con):
                        con.execute('INSERT INTO evidence_fts(evidence_id,text) VALUES(?,?)',(identifier,data.decode()))
                return {'id':identifier,'hash':digest,'coverage':coverage}
            except (OSError,sqlite3.Error) as exc:
                if created:
                    with suppress(OSError):
                        path.unlink(missing_ok=True)
                raise EvidenceError('evidence storage unavailable or disk full; capture incomplete') from None


def list_evidence(project):
    with closing(connect(project)) as con:
        return [dict(r) for r in con.execute('SELECT * FROM evidence ORDER BY id DESC LIMIT 500')]


def read(project,identifier):
    with closing(connect(project)) as con:
        row=con.execute('SELECT * FROM evidence WHERE id=?',(identifier,)).fetchone()
    if row is None:
        raise EvidenceError('evidence not found in this project')
    try:
        body=blob_path(project,row['hash']).read_bytes()
    except OSError:
        raise EvidenceError('evidence blob unavailable') from None
    if len(body)!=row['size'] or hashlib.sha256(body).hexdigest()!=row['hash']:
        raise EvidenceError('evidence integrity check failed')
    return dict(row),body.decode('utf-8')


def search(project,query):
    if not isinstance(query,str) or len(query)>200:
        raise EvidenceError('search must be at most 200 characters')
    with closing(connect(project)) as con:
        if not enable_fts(con):
            return {'available':False,'results':[]}
        try:
            rows=con.execute('SELECT e.* FROM evidence e JOIN evidence_fts f ON e.id=f.evidence_id WHERE evidence_fts MATCH ? ORDER BY e.id DESC LIMIT 100',(query,)).fetchall() if query.strip() else []
        except sqlite3.OperationalError:
            raise EvidenceError('invalid FTS search expression') from None
        return {'available':True,'results':[dict(r) for r in rows]}


def retain(project,now=None):
    """Explicit retention; protect everything while any retest is pending/running."""
    from datetime import timedelta
    now=now or datetime.now(timezone.utc)
    with runtime.project_lock(directory(project)):
        with closing(db.get_conn(project.db_path)) as project_con:
            pending=project_con.execute("SELECT 1 FROM retests WHERE status IN ('planned','running') LIMIT 1").fetchone()
        if pending:
            return {'deleted':0,'protected':'active retest; all evidence retained'}
        with closing(connect(project)) as con:
            config=con.execute('SELECT retention_days FROM settings WHERE id=1').fetchone()
            cutoff=(now-timedelta(days=config[0])).isoformat()
            rows=con.execute('SELECT id,hash FROM evidence WHERE created<? AND protected=0',(cutoff,)).fetchall()
            with con:
                for row in rows:
                    if enable_fts(con):
                        con.execute('DELETE FROM evidence_fts WHERE evidence_id=?',(row['id'],))
                    con.execute('DELETE FROM evidence WHERE id=?',(row['id'],))
            for digest in {r['hash'] for r in rows}:
                if con.execute('SELECT 1 FROM evidence WHERE hash=?',(digest,)).fetchone() is None:
                    blob_path(project,digest).unlink(missing_ok=True)
            return {'deleted':len(rows),'protected':'explicit pins retained'}


def capture(ctx,url,request_headers,response_headers,body):
    """Opt-in transport integration; save failures mark coverage without leaking data."""
    project=ctx['project']
    # Disabled by default. Avoid creating a store just by browsing/scanning.
    manifest=project.project_dir/'evidence'/'manifest.sqlite3'
    if not manifest.exists():
        return
    try:
        if not settings(project)['enabled']:
            return
        host,port,scheme=services.identity(url)
        with closing(services.connect(project.db_path)) as con:
            row=con.execute('SELECT s.id FROM services s JOIN hosts h ON h.id=s.host_id WHERE h.hostname=? AND s.port=? AND s.scheme=?',
                (host,port,scheme)).fetchone()
        known=[]
        for key,value in list(request_headers.items())+list(response_headers.items()):
            if SENSITIVE.search(key):
                known.append(value)
                known.extend(piece.strip().split('=',1)[-1] for piece in value.split(';') if '=' in piece)
                if value.lower().startswith('bearer '):
                    known.append(value[7:])
        known.extend(value for _,value in parse_qsl(urlsplit(url).query) if value)
        content_type=next((v for k,v in response_headers.items() if k.lower()=='content-type'),'application/octet-stream')
        result=save(project,body,content_type,service_id=row[0] if row else None,run_id=ctx.get('scan_id'),secrets=known)
        ctx.setdefault('evidence_ids',[]).append(result['id'])
    except (EvidenceError,OSError,sqlite3.Error,ValueError):
        runtime.mark_outcome('partial','Evidence capture incomplete: quota, disk, integrity or project metadata failure')
        ctx.setdefault('evidence_coverage',[]).append('capture incomplete')
