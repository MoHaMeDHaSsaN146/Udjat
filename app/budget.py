"""Cross-process host token buckets and auditable adaptive cooldowns.

SQLite transactions serialize admission, not network IO. State survives scans
and process restarts. Abandoned permits fail closed until operator recovery.
"""
from contextlib import contextmanager, closing
import hashlib
import json
import logging
import math
import os
import socket
from pathlib import Path
import sqlite3
import time
import uuid
from urllib.parse import urlsplit

from app.http_signals import retry_after_seconds

DEFAULTS = {'rate': 2.0, 'burst': 2, 'inflight': 2}

log = logging.getLogger(__name__)


def store_path():
    """Where the shared token-bucket store lives.

    ``UDJAT_BUDGET_DB`` overrides the default. The default is one file for the
    whole machine, which is right for normal use (one operator, one scan) but
    wrong for a lab harness that runs several scans back to back: the store is
    written on every request, so a harness that restarts or aborts runs keeps
    colliding with itself on one file. Measured 2026-10-26: four PracticeA runs in a
    row corrupted the shared store three times, and every run after the first
    failed to crawl at all. Per-run isolation removes the collision without
    changing what any single scan does.
    """
    from app.config import PROJECTS_DIR
    override = os.environ.get('UDJAT_BUDGET_DB')
    if override:
        return Path(override)
    default = PROJECTS_DIR / '.request-budget.sqlite3'
    # Runtime state on a shared folder is not safe for SQLite: measured
    # 2026-11-02 on demo.example.test, the store on /mnt/hgfs/Udjat reported
    # `database disk image is malformed` / `file is not a database` and every
    # request was refused before it was sent, so a full scan finished with no
    # new data. Same rule the project DB already follows (db.db_path_for):
    # keep the file on local disk when the sources live on a share.
    from app import db as _db
    if not _db.on_shared_mount(default.parent):
        return default
    return _db.local_state_root() / '.request-budget.sqlite3'


def identity(url, headers=None):
    from app.scope import target_host
    parts = urlsplit(url)
    host = target_host(url)
    service = f'{parts.scheme}://{host}:{parts.port or (443 if parts.scheme == "https" else 80)}'
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    # No URLs, query values, tokens or cookie material enter the audit store.
    material = [service, parts.path, parts.query, headers.get('authorization', ''),
                headers.get('cookie', ''), headers.get('user-agent', '')]
    source = hashlib.sha256(json.dumps(material).encode()).hexdigest()
    return host, source


def process_alive(pid):
    """Unknown/access denied is alive; never reclaim an unproven live permit."""
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return ctypes.get_last_error() != 87
        try:
            code = wintypes.DWORD()
            return not kernel.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value == 259
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class Budget:
    def __init__(self, path=None, clock=time.time, sleep=time.sleep):
        self.path = Path(path) if path is not None else store_path()
        self.clock, self.sleep = clock, sleep
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # A scan killed mid-transaction can leave the store unusable for every
        # later run (measured 2026-10-26: three PracticeA scans produced 0 endpoints
        # because a leftover journal blocked every connection). WAL would
        # avoid the hot journal, but on this filesystem it raises
        # "attempt to write a readonly database" under two-process contention
        # (1/200 writes), while the default rollback journal raised none — so
        # the mode stays default and recovery is explicit instead.
        try:
            self._init_schema()
            self._assert_healthy()
        except sqlite3.DatabaseError as exc:
            # One shot: quarantine the unusable file (never delete it — the
            # operator may want to inspect it) and start a clean store. Losing
            # this store costs rate-limit history only; every permit is
            # re-derivable and abandoned permits fail closed by design.
            log.warning("budget store unusable (%s); starting a fresh one", exc)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            freed = self._quarantine(stamp)
            if freed:
                self._move_sidecars(stamp)
            else:
                # The corrupt file could not be moved (another handle is open
                # on it, or the delete guard refused the rename). Re-opening
                # it would fail exactly as before, so this instance switches
                # to a fresh store instead. The unusable file is left exactly
                # where it is for the operator to inspect -- nothing is
                # deleted, and the scan still gets rate limiting.
                self.path = Path(str(self.path) + f".recovered-{stamp}")
                log.warning("continuing on a fresh budget store: %s", self.path)
            try:
                self._init_schema()
                self._assert_healthy()
            except sqlite3.DatabaseError:
                # Same exception type as before, so existing callers keep
                # working; the log is what was missing, not the raise.
                log.error("budget store still unusable at %s after recovery; "
                          "rate limiting is unavailable for this run", self.path)
                raise

    def _assert_healthy(self) -> None:
        """``quick_check`` catches damage that ``CREATE TABLE IF NOT EXISTS`` hides.

        Measured 2026-10-29: a 7-page store answered ``CREATE TABLE`` without
        complaint while page 5 failed ``btreeInitPage()``. Every later INSERT
        raised "database disk image is malformed" from the request path, where
        nothing repaired it, so every request on the machine was refused before
        it was sent. Checking the b-trees at construction turns that into the
        recovery path that already existed.
        """
        with closing(self.connect()) as con:
            row = con.execute("PRAGMA quick_check").fetchone()
        result = (row[0] if row else "") or ""
        if result.strip().lower() != "ok":
            raise sqlite3.DatabaseError(f"quick_check: {result[:200]}")

    def _move_sidecars(self, stamp: str) -> None:
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(str(self.path) + suffix)
            try:
                if sidecar.exists():
                    # Renamed, never unlinked: a delete here can be refused by
                    # the host's delete guard, which then leaves the sidecar in
                    # place and the store unusable again (measured 2026-10-26).
                    sidecar.rename(sidecar.with_name(
                        f"{sidecar.name}.orphan-{stamp}"))
            except OSError as sidecar_exc:
                log.warning("could not move budget sidecar %s aside: %s",
                            sidecar, sidecar_exc)

    def _repair_once(self, exc: Exception) -> bool:
        """Replace an unusable store from the live path. True when it is usable.

        The constructor already quarantines a store it cannot initialise, but
        damage discovered mid-scan (a torn page under an INSERT) used to escape
        as a hard error and block every request for the rest of the machine's
        life. One attempt only: if the fresh store is also unusable, the caller
        gets the actionable error instead of a silent loop.
        """
        log.warning("budget store unusable during a request (%s); repairing", exc)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        freed = self._quarantine(stamp)
        if freed:
            self._move_sidecars(stamp)
        else:
            self.path = Path(str(self.path) + f".recovered-{stamp}")
            log.warning("continuing on a fresh budget store: %s", self.path)
        try:
            self._init_schema()
            self._assert_healthy()
            return True
        except sqlite3.DatabaseError as again:
            log.error("budget store still unusable at %s after repair: %s",
                      self.path, again)
            return False

    def _quarantine(self, stamp: str) -> bool:
        """Move the unusable store aside. True when the path is free again.

        The rename used to be wrapped in ``except OSError: pass``. That was the
        wrong shape: when the move failed, ``_init_schema()`` retried the SAME
        corrupt file, raised ``sqlite3.DatabaseError`` a second time, and that
        one escaped from ``Budget.__init__`` -- which runs inside
        ``budget_http.do_open``, i.e. on the live request path. The operator
        saw a database error with no hint that a failed rename caused it.

        Three bounded attempts (0.2/0.4/0.6 s via the injected clock, so tests
        never really sleep) cover the transient case: on Windows the move is
        refused while another process still holds a handle, and that window is
        short. If all three fail the caller is told so explicitly and switches
        stores instead of pretending the file was moved.
        """
        target = Path(str(self.path) + f".corrupt-{stamp}")
        last: OSError | None = None
        for attempt in range(3):
            try:
                self.path.rename(target)
                return True
            except FileNotFoundError:
                # Nothing there to move: the path is already free.
                return True
            except OSError as exc:
                last = exc
                if attempt < 2:
                    self.sleep(0.2 * (attempt + 1))
        log.error("could not quarantine unusable budget store %s -> %s: %s",
                  self.path, target, last)
        return False

    def _init_schema(self) -> None:
        with closing(self.connect()) as con:
            con.executescript('''
                CREATE TABLE IF NOT EXISTS budgets(host TEXT PRIMARY KEY, state TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS permits(id TEXT PRIMARY KEY, host TEXT NOT NULL,
                  source TEXT NOT NULL, created REAL NOT NULL, context TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS budget_events(id INTEGER PRIMARY KEY, host TEXT,
                  at REAL NOT NULL, kind TEXT NOT NULL, details TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS permit_host ON permits(host);
            ''')

    def connect(self):
        # A scan killed mid-transaction leaves a hot rollback journal behind.
        # On Windows that leftover can keep a read-only mode bit, and SQLite
        # then refuses EVERY later connection with "unable to open database
        # file" — so one interrupted run poisoned every subsequent scan on the
        # machine until the store was repaired by hand. Measured 2026-10-26:
        # three PracticeA runs produced 0 endpoints for exactly this reason, while
        # the same collector ran fine standalone. Clearing the bit lets SQLite
        # perform its own rollback, which is the only safe recovery; deleting
        # the journal would discard a transaction SQLite still has to undo.
        for suffix in ("-journal", "-wal", "-shm"):
            leftover = Path(str(self.path) + suffix)
            try:
                if leftover.exists() and not os.access(leftover, os.W_OK):
                    leftover.chmod(0o644)
            except OSError:
                pass
        con = sqlite3.connect(self.path, timeout=10)
        # WAL: several collectors, the gateway and the capture worker all claim
        # permits here, and in rollback mode each write waited for every
        # reader (G-40). The setting is per file and persists once applied.
        try:
            con.execute('PRAGMA journal_mode=WAL')
        except sqlite3.Error:
            pass
        return con

    @contextmanager
    def transaction(self):
        con = self.connect()
        try:
            # In WAL mode SQLite-on-Windows reports 'attempt to write a readonly
            # database' when a connection races the creation of the WAL index;
            # it is transient and the next attempt succeeds (measured 2026-11-01
            # with 12 concurrent writers: 1 failed, 11 succeeded). Retrying here
            # covers every budget write, because they all come through this
            # transaction.
            for attempt in range(5):
                try:
                    con.execute('BEGIN IMMEDIATE')
                    break
                except sqlite3.OperationalError as exc:
                    text = str(exc).lower()
                    transient = 'readonly' in text or 'locked' in text
                    if attempt == 4 or not transient:
                        raise
                    # Retrying on the SAME connection keeps failing: once it has
                    # lost the race for the WAL index, every statement on it
                    # reports readonly. A fresh connection wins the next race.
                    con.close()
                    time.sleep(0.05 * (attempt + 1))
                    con = self.connect()
            yield con
            con.commit()
        except BaseException:
            con.rollback()
            raise
        finally:
            con.close()

    def state(self, con, host, now):
        row = con.execute('SELECT state FROM budgets WHERE host=?', (host,)).fetchone()
        return json.loads(row[0]) if row else {
            **DEFAULTS, 'base_rate': DEFAULTS['rate'], 'tokens': DEFAULTS['burst'],
            'updated': now, 'retry_at': 0, 'circuit_until': 0, 'half_open': False,
            'last_signal': now, 'ramp_at': now, 'backoffs': [], 'level': 0,
            'sources': {}, 'transport': [], 'baseline': None}

    def save(self, con, host, state):
        con.execute('INSERT OR REPLACE INTO budgets VALUES (?, ?)', (host, json.dumps(state)))

    def event(self, con, host, kind, details):
        con.execute('INSERT INTO budget_events(host,at,kind,details) VALUES (?,?,?,?)',
                    (host, self.clock(), kind, json.dumps(details)))

    def try_acquire(self, host, source, context=None):
        now = self.clock()
        with self.transaction() as con:
            state = self.state(con, host, now)
            for row in con.execute('SELECT id,context FROM permits WHERE host=?', (host,)).fetchall():
                owner = json.loads(row[1]).get('_owner', {})
                if owner.get('machine') == socket.gethostname() and not process_alive(owner['pid']):
                    con.execute('DELETE FROM permits WHERE id=?', (row[0],))
                    self.event(con,host,'abandoned_permit',{'permit':row[0]})
            active = con.execute('SELECT COUNT(*) FROM permits WHERE host=?', (host,)).fetchone()[0]
            if state['circuit_until'] and now >= state['circuit_until'] and not state['half_open']:
                state['half_open'] = True
                self.event(con, host, 'half_open', {'source': source, 'retry_at': now})
            if now - max(state['last_signal'], state['ramp_at']) >= 30 and not state['circuit_until']:
                old = state['rate']
                state['rate'] = min(state['base_rate'], old + state['base_rate'] * .25)
                state['ramp_at'] = now
                if old != state['rate']:
                    self.event(con, host, 'recovery', {'old_rate': old, 'new_rate': state['rate']})
            elapsed = max(0, now - state['updated'])
            state['tokens'] = min(state['burst'], state['tokens'] + elapsed * state['rate'])
            state['updated'] = now
            wait = max(0, state['retry_at'] - now, state['circuit_until'] - now)
            limit = 1 if state['half_open'] else state['inflight']
            if active >= limit:
                wait = max(wait, .1)
            if state['tokens'] < 1:
                wait = max(wait, (1 - state['tokens']) / state['rate'])
            token = None
            if wait == 0:
                token = uuid.uuid4().hex
                state['tokens'] -= 1
                con.execute('INSERT INTO permits VALUES (?,?,?,?,?)',
                            (token, host, source, now, json.dumps({**(context or {}),
                                '_owner': {'machine':socket.gethostname(),'pid':os.getpid()}})))
            self.save(con, host, state)
            return token, wait

    def acquire(self, host, source, context=None, max_wait=125):
        start = self.clock()
        repaired = False
        while True:
            try:
                token, wait = self.try_acquire(host, source, context)
            except sqlite3.OperationalError:
                # locked/busy is contention, not damage: every collector, the
                # gateway and the capture worker write this one store. The
                # gateway retries; the plain HTTP path used to raise straight
                # through, so a collector died with 'database is locked' and
                # the scan reported it as a collector error (measured
                # 2026-11-01 on demo.example.test: tech_fingerprint failed
                # after 89s). Retry here so every caller behaves the same, and
                # keep the bound inside the caller's own wait budget.
                if self.clock() - start >= min(max_wait, 20):
                    raise
                self.sleep(0.25)
                continue
            except sqlite3.DatabaseError as exc:
                if not repaired and self._repair_once(exc):
                    repaired = True
                    continue
                # Malformed/not-a-database cannot be retried away, and it used
                # to escape from budget_http.do_open as a bare sqlite error with
                # no hint about which file caused it. Measured on
                # PracticeC.shop 2026-10-28: every request died at the permit
                # INSERT and the crawl reported zero endpoints as though the
                # site had no links. Name the store and the way out.
                raise sqlite3.DatabaseError(
                    f"request budget store {self.path} is unusable ({exc}); "
                    "every request is blocked before it is sent. Move that "
                    "file aside, or set UDJAT_BUDGET_DB to a per-run path "
                    "(labs/PracticeA-levels/run_all_levels.sh does this per level)."
                ) from exc
            if token:
                return token
            if self.clock() - start + wait > max_wait:
                raise TimeoutError('shared request budget cooldown/capacity; request not sent')
            self.sleep(min(wait, .5))

    def group_capacity(self, host, count):
        """Read configured group limits; preview never changes a host budget."""
        with self.transaction() as con:
            state = self.state(con, host, self.clock())
            if count > state['burst'] or count > state['inflight']:
                raise ValueError('requested concurrency exceeds configured host burst/in-flight limits')
            return {key: state[key] for key in ('base_rate','burst','inflight')}

    def reserve_group(self, host, sources, context=None, max_wait=10):
        """Atomically charge and reserve ALL permits, never a partial group."""
        if not 1 <= len(sources) <= 10:
            raise ValueError('reservation group must contain 1–10 requests')
        start = self.clock()
        while True:
            now = self.clock()
            with self.transaction() as con:
                state = self.state(con,host,now)
                count = len(sources)
                if count > min(state['burst'],state['inflight']):
                    raise ValueError('group exceeds host budget capacity; no automatic limit increase')
                active = con.execute('SELECT COUNT(*) FROM permits WHERE host=?',(host,)).fetchone()[0]
                state['tokens'] = min(state['burst'],state['tokens']+max(0,now-state['updated'])*state['rate'])
                state['updated'] = now
                cooling = state['retry_at']>now or state['circuit_until'] or state['half_open']
                tokens=[]
                if not cooling and active+count<=state['inflight'] and state['tokens']>=count:
                    for source in sources:
                        token=uuid.uuid4().hex
                        metadata={**(context or {}),'_reserved':True,'_claimed':False,'_group_size':count,
                                  '_owner':{'machine':socket.gethostname(),'pid':os.getpid()}}
                        con.execute('INSERT INTO permits VALUES(?,?,?,?,?)',(token,host,source,now,json.dumps(metadata)))
                        tokens.append(token)
                    state['tokens']-=count
                    self.event(con,host,'group_reserved',{'count':count})
                self.save(con,host,state)
            if tokens:
                return tokens
            if now-start>=max_wait:
                raise TimeoutError('group budget unavailable; no race requests sent')
            self.sleep(.05)

    def claim_reserved(self, token, host, source):
        """One-use transport claim, bound to owner, host and request profile."""
        with self.transaction() as con:
            row=con.execute('SELECT host,source,created,context FROM permits WHERE id=?',(token,)).fetchone()
            if row is None or row[0]!=host or row[1]!=source:
                raise PermissionError('invalid request reservation')
            metadata=json.loads(row[3])
            owner=metadata.get('_owner',{})
            state=self.state(con,host,self.clock())
            if (not metadata.get('_reserved') or metadata.get('_claimed') or
                owner!={'machine':socket.gethostname(),'pid':os.getpid()} or self.clock()-row[2]>10 or
                state['retry_at']>self.clock() or state['circuit_until'] or state['half_open'] or
                metadata.get('_group_size',1)>min(state['burst'],state['inflight'])):
                raise PermissionError('reservation expired, consumed, or blocked by current host budget')
            metadata['_claimed']=True
            con.execute('UPDATE permits SET context=? WHERE id=?',(json.dumps(metadata),token))

    def cancel_reservations(self, tokens):
        """Release unsent slots, without refunding tokens or inventing responses."""
        with self.transaction() as con:
            for token in tokens:
                row=con.execute('SELECT host FROM permits WHERE id=?',(token,)).fetchone()
                if row:
                    con.execute('DELETE FROM permits WHERE id=?',(token,))
                    self.event(con,row[0],'reservation_released',{'permit':token})


    def finish(self, token, status=None, headers=None, body=b'', error=False):
        now = self.clock()
        with self.transaction() as con:
            permit = con.execute('SELECT host,source,context FROM permits WHERE id=?', (token,)).fetchone()
            if permit is None:
                return  # duplicate completion cannot create an independent signal
            host, source, context = permit
            con.execute('DELETE FROM permits WHERE id=?', (token,))
            state = self.state(con, host, now)
            sources = state['sources']
            previous = sources.get(source, {})
            signal = detect_signal(status, body, previous.get('baseline_status', previous.get('status')))
            samples = [r for r in state['transport'] if now - r[0] <= 60]
            samples.append([now, bool(error)])
            samples = samples[-20:]
            if len(samples) == 20:
                ratio = sum(r[1] for r in samples) / 20
                if ratio >= .5 and state['baseline'] is not None and state['baseline'] < .1:
                    signal = signal or 'transport_error_burst'
                elif ratio < .1:
                    state['baseline'] = ratio
            state['transport'] = samples
            normalized = {k.lower(): v for k, v in (headers or {}).items()}
            delay = retry_after_seconds(normalized.get('retry-after'), now=now)
            if delay is not None:
                state['retry_at'] = max(state['retry_at'], now + delay)
                self.event(con, host, 'retry_after', {'source': source, 'retry_at': state['retry_at'],
                                                     'context': json.loads(context)})
            if signal:
                old = state['rate']
                state['last_signal'] = now
                consecutive = previous.get('signal') == signal and now - previous.get('at', 0) <= 30
                kind = 'warning'
                if consecutive or state['half_open']:
                    state['level'] += 1
                    backoff = min(60, 2 ** min(state['level'], 6))
                    state['rate'] = max(.1, old / 2)
                    state['retry_at'] = max(state['retry_at'], now + backoff)
                    state['backoffs'] = [t for t in state['backoffs'] if now - t <= 60] + [now]
                    kind = 'backoff'
                    if len(state['backoffs']) >= 3 or state['half_open']:
                        state['circuit_until'] = now + 120
                        state['retry_at'] = max(state['retry_at'], now + 120)
                        state['half_open'] = False
                        kind = 'circuit_open'
                self.event(con, host, kind, {'source': source, 'signal': signal, 'old_rate': old,
                    'new_rate': state['rate'], 'retry_at': state['retry_at'], 'context': json.loads(context)})
            elif state['half_open']:
                if error or status is None or status >= 400:
                    state['circuit_until'] = now + 120
                    state['retry_at'] = max(state['retry_at'], now + 120)
                    self.event(con, host, 'circuit_open', {'source': source, 'retry_at': state['retry_at']})
                else:
                    state['circuit_until'] = 0
                    state['ramp_at'] = now
                    self.event(con, host, 'circuit_closed', {'source': source, 'rate': state['rate']})
                state['half_open'] = False
            sources[source] = {'status': status, 'baseline_status': 200 if status == 200 else previous.get('baseline_status'), 'signal': signal, 'at': now}
            state['sources'] = dict(sorted(sources.items(), key=lambda row: row[1]['at'])[-1000:])
            self.save(con, host, state)

    def configure(self, host, rate=2, burst=2, inflight=2):
        from app.scope import target_host
        host = target_host(host)
        rate = float(rate)
        if not math.isfinite(rate) or not .1 <= rate <= 1000:
            raise ValueError('rate must be finite and between 0.1 and 1000')
        if isinstance(burst, bool) or int(burst) != burst or not 1 <= burst <= 1000:
            raise ValueError('burst must be an integer from 1 to 1000')
        if isinstance(inflight, bool) or int(inflight) != inflight or not 1 <= inflight <= 50:
            raise ValueError('inflight must be an integer from 1 to 50')
        with self.transaction() as con:
            state = self.state(con, host, self.clock())
            old = {key: state[key] for key in ('rate','burst','inflight')}
            slowed = state['rate'] < state['base_rate']
            state.update(base_rate=rate, burst=int(burst), inflight=int(inflight))
            state['rate'] = min(state['rate'],rate) if slowed else rate
            state['tokens'] = min(state['tokens'],burst)
            # Configuration never clears cooldown/circuit or existing permits.
            self.save(con, host, state)
            self.event(con, host, 'configured', {'old':old,'rate':rate,'burst':burst,
                                                'inflight':inflight,'retry_at':state['retry_at']})

    def reset_adaptive(self, host, rate=2, burst=2, inflight=2):
        """Explicitly clear a stale adaptive cooldown for one target.

        This is an operator action, not a silent part of ``configure``: a
        project may deliberately choose a new limit after a false WAF signal,
        but it must not clear a cooldown while requests are in flight. The
        persistent permit table is left untouched; only the adaptive state is
        reset, so an abandoned permit still fails closed.
        """
        from app.scope import target_host
        host = target_host(host)
        rate = float(rate)
        if not math.isfinite(rate) or not .1 <= rate <= 1000:
            raise ValueError('rate must be finite and between 0.1 and 1000')
        if isinstance(burst, bool) or int(burst) != burst or not 1 <= burst <= 1000:
            raise ValueError('burst must be an integer from 1 to 1000')
        if isinstance(inflight, bool) or int(inflight) != inflight or not 1 <= inflight <= 50:
            raise ValueError('inflight must be an integer from 1 to 50')
        now = self.clock()
        with self.transaction() as con:
            active = con.execute('SELECT COUNT(*) FROM permits WHERE host=?', (host,)).fetchone()[0]
            if active:
                raise ValueError('cannot reset a target budget while requests are in flight')
            state = self.state(con, host, now)
            old = {key: state[key] for key in ('rate', 'base_rate', 'level', 'retry_at')}
            state.update(rate=rate, base_rate=rate, burst=int(burst),
                         inflight=int(inflight), tokens=int(burst), retry_at=0,
                         circuit_until=0, half_open=False, level=0, backoffs=[],
                         baseline=None, transport=[], sources={},
                         last_signal=now, ramp_at=now)
            self.save(con, host, state)
            self.event(con, host, 'adaptive_reset', {'old': old, 'rate': rate,
                                                     'burst': burst, 'inflight': inflight})

    def snapshot(self):
        with closing(self.connect()) as con:
            rows = con.execute('SELECT host,state FROM budgets ORDER BY host').fetchall()
            result = []
            for host, raw in rows:
                state = json.loads(raw)
                state.pop('sources'); state.pop('transport')
                state['host'] = host
                state['active'] = con.execute('SELECT COUNT(*) FROM permits WHERE host=?', (host,)).fetchone()[0]
                state['status'] = ('paused' if state['retry_at'] > self.clock() else
                                   'slowed' if state['rate'] < state['base_rate'] else 'normal')
                result.append(state)
            return result


def detect_signal(status, body=b'', previous_status=None):
    if status == 429:
        return 'http_429'
    text = body[:8192].decode('utf-8', 'replace').lower() if isinstance(body, bytes) else body[:8192].lower()
    if status in (401, 403) and any(s in text for s in ('csrf', 'session expired', 'login required')):
        return None
    rules = json.loads((Path(__file__).parent / 'data/waf_signals.json').read_text(encoding='utf-8'))
    for rule in rules['signals']:
        if status in rule['statuses'] and all(s in text for s in rule['contains_all']):
            return rule['id']
    if status == 403 and previous_status == 200:
        return 'transition_200_403'
    return None


#: A store that gates every request must never gate the tool that repairs it.
#: The doctor used a bare ``sqlite3.connect(path)`` with no timeout and no bound
#: on ``PRAGMA quick_check``: on a locked or half-copied store it blocked
#: forever — the one tool an operator reaches for *because* the store is stuck
#: (PracticeB left exactly that store behind). Two bounds, because they fail
#: differently: the lock wait is SQLite's busy timeout, and the check itself is
#: a progress handler that aborts a pathological scan.
STORE_CHECK_TIMEOUT = 10.0
STORE_CHECK_DEADLINE = 30.0


def check_store(path, *, timeout: float = STORE_CHECK_TIMEOUT,
                deadline: float = STORE_CHECK_DEADLINE) -> tuple[str, str]:
    """('healthy'|'unusable', detail) for one store file, bounded in time.

    ``timeout`` bounds waiting for a lock; ``deadline`` bounds the check itself.
    Both are parameters so a test can prove the bound without waiting 40s.
    """
    started = time.monotonic()
    try:
        con = sqlite3.connect(str(path), timeout=timeout)
    except sqlite3.Error as exc:
        return "unusable", f"cannot open: {exc}"
    try:
        con.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")

        def _expired() -> int:
            return 1 if time.monotonic() - started > deadline else 0

        # 10k VM steps between calls: cheap, and precise enough for a 30s bound.
        con.set_progress_handler(_expired, 10_000)
        row = con.execute("PRAGMA quick_check").fetchone()
        result = (row[0] if row else "") or ""
    except sqlite3.DatabaseError as exc:
        return "unusable", f"unreadable: {exc}"
    finally:
        try:
            con.set_progress_handler(None, 0)
        except sqlite3.Error:
            pass
        con.close()
    if result.strip().lower() == "ok":
        return "healthy", ""
    return "unusable", (result[:200] or "unreadable")


def main(argv=None) -> int:
    """Inspect or repair the request-budget store.

    ``--check`` answers one question an operator can act on: is the file that
    gates every request readable? ``--fix`` does what the error message used to
    ask a human to do by hand — quarantine the unusable file (never delete it)
    and create a clean store. Exit codes: 0 healthy or repaired, 2 unusable
    (check only), 3 repair attempted and the fresh store is still unusable.
    """
    import argparse
    parser = argparse.ArgumentParser(
        prog="budget", description="inspect or repair the request-budget store")
    parser.add_argument("--check", action="store_true",
                        help="run PRAGMA quick_check and report the path")
    parser.add_argument("--fix", action="store_true",
                        help="quarantine an unusable store and start a fresh one")
    parser.add_argument("--path", default="", help="store path (default: resolved)")
    args = parser.parse_args(argv)
    path = Path(args.path) if args.path else store_path()
    print(f"store: {path}")
    if not path.exists():
        print("state: missing (created on first request)")
        if args.fix:
            Budget(path)
            print("state: created")
        return 0
    state, detail = check_store(path)
    result = "" if state == "healthy" else detail
    if state == "healthy":
        print("state: healthy")
        return 0
    print(f"state: unusable ({result[:200] or 'unreadable'})")
    if not args.fix:
        print("hint: rerun with --fix to quarantine it and create a clean store")
        return 2
    try:
        budget = Budget(path)
    except sqlite3.DatabaseError as exc:
        print(f"repair failed: {exc}")
        return 3
    print(f"state: repaired -> {budget.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
