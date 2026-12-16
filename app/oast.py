"""Opt-in interactsh control client and project-local, redacted correlation."""
import base64
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from app import db, scope, services

_clients = {}
_lock = threading.RLock()
MAX_POLL_BYTES = 1024 * 1024


def connection(project):
    con = services.connect(project.db_path)
    con.executescript('''
        CREATE TABLE IF NOT EXISTS oast_config(id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL, server TEXT NOT NULL, domain TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS oast_sessions(id TEXT PRIMARY KEY,server TEXT NOT NULL,status TEXT NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS oast_probes(token TEXT PRIMARY KEY,session_id TEXT NOT NULL REFERENCES oast_sessions(id),
            scan_id INTEGER NOT NULL REFERENCES scans(id),service_id INTEGER NOT NULL REFERENCES services(id),
            check_id TEXT NOT NULL,payload_id TEXT NOT NULL,target TEXT NOT NULL,created REAL NOT NULL,expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS oast_events(id TEXT PRIMARY KEY,token TEXT NOT NULL,protocol TEXT NOT NULL,
            timestamp TEXT NOT NULL,status TEXT NOT NULL,finding_id INTEGER REFERENCES findings(id));
    ''')
    return con


def settings(project):
    with closing(connection(project)) as con:
        row = con.execute('SELECT * FROM oast_config WHERE id=1').fetchone()
        return dict(row) if row else {'enabled': 0, 'server': '', 'domain': ''}


def configure(project, server, domain, consent):
    if consent is not True:
        raise PermissionError('OAST requires explicit outbound-traffic consent for this project')
    parts = urllib.parse.urlsplit(server)
    if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ('', '/'):
        raise ValueError('OAST server must be an origin without credentials or query')
    host, _, scheme = services.identity(server)
    if scheme != 'https':
        try:
            local = ipaddress.ip_address(host).is_loopback
        except ValueError:
            local = False
        if not local:
            raise ValueError('OAST requires verified HTTPS; HTTP allowed only for loopback fixtures')
    domain = domain.lower().strip().rstrip('.')
    if len(domain)>200 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',domain) or '..' in domain:
        raise ValueError('provide the configured OAST callback domain')
    revoke(project)
    with closing(connection(project)) as con, con:
        con.execute('INSERT OR REPLACE INTO oast_config VALUES(1,1,?,?)',(server.rstrip('/'),domain))


def revoke(project):
    with closing(connection(project)) as con, con:
        con.execute('UPDATE oast_config SET enabled=0 WHERE id=1')
        ids=[row[0] for row in con.execute("SELECT id FROM oast_sessions WHERE status='active'")]
    for sid in ids:
        close(project,sid)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Client:
    def __init__(self, server, token=''):
        try:
            from cryptography.hazmat.primitives.asymmetric import rsa
        except ImportError:
            raise ValueError("OAST requires cryptography; install the project requirements") from None
        self.server = server
        self.token = token
        if len(token)>8192 or '\r' in token or '\n' in token:
            raise ValueError('invalid OAST server token')
        # Base32hex 12 bytes yields an xid-compatible 20-character correlation.
        self.id = base64.b32hexencode(secrets.token_bytes(12)).decode().lower().rstrip('=')
        self.secret = secrets.token_urlsafe(32)
        self.key = rsa.generate_private_key(public_exponent=65537,key_size=2048)

    def request(self, path, payload=None):
        from app.budget_http import handlers
        transports=handlers()
        for transport in transports:
            transport.provider_host=scope.target_host(self.server)
        headers={'Accept':'application/json','Content-Type':'application/json'}
        if self.token:
            headers['Authorization']=self.token
        request=urllib.request.Request(self.server+path,
            data=json.dumps(payload).encode() if payload is not None else None,headers=headers)
        try:
            with urllib.request.build_opener(NoRedirect(),*transports).open(request,timeout=10) as response:
                raw=response.read(MAX_POLL_BYTES+1)
                if len(raw)>MAX_POLL_BYTES:
                    raise ValueError('OAST control response exceeds size cap')
                result=json.loads(raw)
                if not isinstance(result,dict):
                    raise ValueError('OAST returned invalid protocol data')
                return result
        except urllib.error.HTTPError as exc:
            exc.close()
            raise OSError('OAST control request refused; no response body retained') from None
        except (OSError,ValueError):
            raise OSError('OAST control request failed; no response body retained') from None

    def register(self):
        from cryptography.hazmat.primitives import serialization
        pem=self.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        pem=pem.replace(b'BEGIN PUBLIC KEY',b'BEGIN RSA PUBLIC KEY').replace(b'END PUBLIC KEY',b'END RSA PUBLIC KEY')
        result=self.request('/register',{'public-key':base64.b64encode(pem).decode(),
            'secret-key':self.secret,'correlation-id':self.id})
        if result.get('message')!='registration successful':
            raise ValueError('OAST registration was not acknowledged')

    def poll(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
        response=self.request('/poll?'+urllib.parse.urlencode({'id':self.id,'secret':self.secret}))
        encrypted=response.get('data') or []
        if not isinstance(encrypted,list) or len(encrypted)>1000:
            raise ValueError('OAST callback batch exceeds cap or has invalid shape')
        result=[]
        if encrypted:
            key=self.key.decrypt(base64.b64decode(response['aes_key'],validate=True),
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
            for item in encrypted:
                ciphertext=base64.b64decode(item,validate=True)
                if len(ciphertext)<16:
                    raise ValueError('invalid OAST ciphertext')
                decryptor=Cipher(algorithms.AES(key),modes.CTR(ciphertext[:16])).decryptor()
                event=json.loads(decryptor.update(ciphertext[16:])+decryptor.finalize())
                if not isinstance(event,dict):
                    raise ValueError('invalid OAST callback')
                result.append(event)
        # Root-domain/extra data can belong to unrelated users; do not ingest it.
        return result

    def deregister(self):
        return self.request('/deregister',{'correlation-id':self.id,'secret-key':self.secret})


def register(project, token=''):
    config=settings(project)
    if not config['enabled']:
        raise PermissionError('OAST outbound consent is disabled')
    client=Client(config['server'],token)
    client.register()
    with closing(connection(project)) as con, con:
        con.execute('INSERT INTO oast_sessions VALUES(?,?,?,?)',(client.id,client.server,'active',time.time()))
    with _lock:
        _clients[str(project.db_path.resolve()),client.id]=client
    return client.id


def close(project, session_id):
    with _lock:
        client=_clients.pop((str(project.db_path.resolve()),session_id),None)
    with closing(connection(project)) as con:
        row=con.execute('SELECT status FROM oast_sessions WHERE id=?',(session_id,)).fetchone()
    status='closed-remote-session-unavailable' if not client and row and row[0]=='active' else 'closed'
    if client:
        try:
            client.deregister()
        except (OSError,ValueError):
            status='closed-remote-cleanup-failed'
    with closing(connection(project)) as con, con:
        con.execute('UPDATE oast_sessions SET status=? WHERE id=?',(status,session_id))
    return status


def active_client(project,session_id):
    config=settings(project)
    if not config['enabled']:
        raise PermissionError('OAST consent revoked; no probe or poll allowed')
    with _lock:
        client=_clients.get((str(project.db_path.resolve()),session_id))
    with closing(connection(project)) as con:
        row=con.execute('SELECT status FROM oast_sessions WHERE id=?',(session_id,)).fetchone()
    if row is None or row[0]!='active':
        raise ValueError('OAST session is closed or unknown')
    if not client:
        raise ValueError('OAST session unavailable in this process; register a new session')
    if client.server!=config['server']:
        raise PermissionError('OAST server configuration changed')
    return client,config


def new_probe(project, session_id, scan_id, service_id, check_id, payload_id, target, ttl=300):
    client,config=active_client(project,session_id)
    scope.check_or_raise(target,project.project_dir)
    if not isinstance(ttl,int) or not 1<=ttl<=3600:
        raise ValueError('OAST TTL must be 1–3600 seconds')
    for value in (check_id,payload_id):
        if not isinstance(value,str) or not re.fullmatch('[a-zA-Z0-9_-]{1,100}',value):
            raise ValueError('use bounded non-secret check/payload identifiers')
    host,port,scheme=services.identity(target)
    parts=urllib.parse.urlsplit(target)
    local_target=urllib.parse.urlunsplit((parts.scheme,parts.netloc,parts.path,'',''))
    with closing(connection(project)) as con, con:
        row=con.execute('SELECT h.hostname,s.port,s.scheme FROM services s JOIN hosts h ON h.id=s.host_id WHERE s.id=?',(service_id,)).fetchone()
        if row is None or tuple(row)!=(host,port,scheme):
            raise ValueError('probe target does not match its project service')
        if con.execute('SELECT id FROM scans WHERE id=?',(scan_id,)).fetchone() is None:
            raise ValueError('probe requires an existing project run')
        token=client.id+''.join(secrets.choice('ybndrfg8ejkmcpqxot1uwisza345h769') for _ in range(13))
        now=time.time()
        con.execute('INSERT INTO oast_probes VALUES(?,?,?,?,?,?,?,?,?)',
            (token,session_id,scan_id,service_id,check_id,payload_id,local_target,now,now+ttl))
    return {'token':token,'callback':token+'.'+config['domain'],'expires':now+ttl}


def consume(project,session_id,event,now=None):
    active_client(project,session_id)
    now=time.time() if now is None else now
    token=str(event.get('unique-id','')).lower()
    protocol=str(event.get('protocol','')).lower()
    if not re.fullmatch('[a-z0-9]{33}',token) or protocol not in ('dns','http','https','smtp','smtps','ldap','ftp','smb'):
        return 'unmatched'
    try:
        observed=datetime.fromisoformat(str(event.get('timestamp','')).replace('Z','+00:00'))
        if observed.tzinfo is None:
            return 'invalid-time'
        at=observed.timestamp()
    except (ValueError,TypeError):
        return 'invalid-time'
    with closing(connection(project)) as con, con:
        con.execute('BEGIN IMMEDIATE')
        probe=con.execute('SELECT p.*,s.host_id FROM oast_probes p JOIN services s ON s.id=p.service_id WHERE token=? AND session_id=?',(token,session_id)).fetchone()
        if probe is None:
            return 'unmatched'
        try:
            scope.check_or_raise(probe['target'],project.project_dir)
        except PermissionError:
            return 'scope-revoked'
        if now>probe['expires'] or at>probe['expires']:
            return 'expired'
        if at<probe['created']-1 or at>now+5:
            return 'replayed-or-invalid-time'
        stamp=observed.astimezone(timezone.utc).isoformat()
        eid=hashlib.sha256(json.dumps([token,protocol,stamp]).encode()).hexdigest()
        if con.execute('SELECT id FROM oast_events WHERE id=?',(eid,)).fetchone():
            return 'duplicate'
        # Whitelist-only evidence: never serialize remote-address, raw request,
        # raw response, full-id, cookies, server credentials or arbitrary fields.
        safe={'correlation':token,'protocol':protocol,'timestamp':stamp,'interaction_type':protocol,
              'check_id':probe['check_id'],'payload_id':probe['payload_id'],
              'interpretation':'interaction observed; not proof of data access or code execution'}
        fid=con.execute('INSERT INTO findings(scan_id,host_id,service_id,category,kind,value,raw_json,created_at) VALUES(?,?,?,?,?,?,?,?)',
            (probe['scan_id'],probe['host_id'],probe['service_id'],'INFO','oast_interaction',
             protocol+' interaction observed',json.dumps(safe),datetime.now(timezone.utc).isoformat())).lastrowid
        con.execute('INSERT INTO oast_events VALUES(?,?,?,?,?,?)',(eid,token,protocol,stamp,'accepted',fid))
        return 'accepted'


def poll(project,session_id):
    client,_=active_client(project,session_id)
    with closing(connection(project)) as con:
        probes=con.execute('SELECT target,expires FROM oast_probes WHERE session_id=?',(session_id,)).fetchall()
    if not probes or all(row['expires']<time.time() for row in probes):
        return {'state':'expired-or-no-probes','verdict':'inconclusive','events':[]}
    for row in probes:
        scope.check_or_raise(row['target'],project.project_dir)
    try:
        events=client.poll()
    except (OSError,ValueError,KeyError,TypeError):
        return {'state':'poll-failed','verdict':'inconclusive','events':[]}
    return {'state':'polled','verdict':'inconclusive','events':[consume(project,session_id,event) for event in events]}


def _serialized(function):
    """Make revocation atomic against in-process issue/poll/registration."""
    from functools import wraps
    @wraps(function)
    def guarded(*args,**kwargs):
        with _lock:
            return function(*args,**kwargs)
    return guarded


configure = _serialized(configure)
revoke = _serialized(revoke)
register = _serialized(register)
close = _serialized(close)
new_probe = _serialized(new_probe)
poll = _serialized(poll)
consume = _serialized(consume)
