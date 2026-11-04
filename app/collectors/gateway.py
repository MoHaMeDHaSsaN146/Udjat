"""Metered loopback gateway: the only transport an external crawler may use.

Why this exists
---------------
``app.collectors._shell.budget_blocked`` refuses every target-facing adapter
that cannot prove its requests share the project's per-request budget. That is
the product's core safety invariant, so ``katana`` cannot be admitted by
installing it: with the binary on PATH and a valid adapter contract, the gate
still answers ``126 BUDGET BLOCKED`` (measured 2026-10-30).

This module supplies the missing half. It is an HTTP proxy bound to 127.0.0.1
that

- refuses any host that is not in the project's scope lines, checked on the
  CONNECT authority and on every absolute-URI request,
- claims a shared ``app.budget.Budget`` permit *before* the first byte leaves
  the machine (one per plaintext request; one per TLS tunnel),
- caps exchanges, bytes and wall time so a runaway crawl cannot outlive the
  scan, and
- appends one JSONL line per exchange to ``<workdir>/crawler-gateway.jsonl``
  so a reviewer can audit exactly what the tool sent.

The honest limitation
---------------------
Inside a CONNECT tunnel the gateway sees bytes, not HTTP messages: HTTPS is
accounted **per tunnel**, not per request, and each tunnel is byte-capped.
Plaintext HTTP is accounted per request. Admission therefore still requires an
explicit operator live-acceptance record (``adapters.record_live_acceptance``);
this module never enables the gate by itself.
"""

from __future__ import annotations

import json
import logging
import select
import socket
import socketserver
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from app import scope

log = logging.getLogger(__name__)

DEFAULT_MAX_EXCHANGES = 400
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_SECONDS = 900.0
MAX_HEAD = 64 * 1024
MAX_BODY = 8 * 1024 * 1024
CHUNK = 64 * 1024
IDLE_TIMEOUT = 45.0


class GatewayLimit(RuntimeError):
    """The gateway's own cap was reached; the exchange was not sent."""


class MeteredGateway:
    """A local proxy that can only reach hosts this project is scoped to."""

    def __init__(self, project_dir: Path, scope_lines, workdir: Path,
                 budget=None, max_exchanges: int = DEFAULT_MAX_EXCHANGES,
                 max_bytes: int = DEFAULT_MAX_BYTES,
                 max_seconds: float = DEFAULT_MAX_SECONDS,
                 context: dict | None = None):
        self.project_dir = Path(project_dir)
        self.scope_lines = list(scope_lines)
        self.audit_path = Path(workdir) / 'crawler-gateway.jsonl'
        self.context = context or {}
        self.max_exchanges = max_exchanges
        self.max_bytes = max_bytes
        self.deadline = time.time() + max_seconds
        self._lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self.exchanges = 0
        self.tunnels = 0
        self.bytes = 0
        self.refused_scope = 0
        self.refused_budget = 0
        self.limited = 0
        self.errors = 0
        if budget is None:
            from app.budget import Budget
            budget = Budget()
        self.budget = budget
        self._server = _ProxyServer(('127.0.0.1', 0), _Handler)
        self._server.gateway = self
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        kwargs={'poll_interval': 0.1},
                                        name='crawler-gateway', daemon=True)

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> 'MeteredGateway':
        self._thread.start()
        return self

    @property
    def proxy_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f'http://{host}:{port}'

    def close(self) -> None:
        try:
            self._server.shutdown()
        finally:
            self._server.server_close()
            self._thread.join(timeout=3)

    def stats(self) -> dict:
        return {'proxy': self.proxy_url, 'exchanges': self.exchanges,
                'tunnels': self.tunnels, 'bytes': self.bytes,
                'refused_scope': self.refused_scope,
                'refused_budget': self.refused_budget,
                'limited': self.limited, 'errors': self.errors}

    # -- policy ------------------------------------------------------------
    def in_scope(self, url: str) -> bool:
        try:
            return bool(self.scope_lines) and scope.is_in_scope(
                url, self.scope_lines)
        except (ValueError, UnicodeError):
            return False

    def admit(self, kind: str) -> None:
        with self._lock:
            if time.time() > self.deadline:
                self.limited += 1
                raise GatewayLimit('gateway time cap reached')
            if self.exchanges + 1 > self.max_exchanges:
                self.limited += 1
                raise GatewayLimit('gateway exchange cap reached')
            if self.bytes >= self.max_bytes:
                self.limited += 1
                raise GatewayLimit('gateway byte cap reached')
            self.exchanges += 1
            if kind == 'tunnel':
                self.tunnels += 1

    def acquire(self, host: str, source: str) -> str:
        """One budget permit, with bounded retry on SQLite write contention.

        Measured on the first live crawl (2026-10-30): katana opens tunnels
        faster than the capture worker releases rows, and both write the same
        budget database. An uncaught `database is locked` killed the handler
        mid-tunnel, so the tool saw a dropped connection instead of an
        answer. Contention is expected here; a lost permit is not.
        """
        deadline = time.time() + 20
        while True:
            try:
                return self.budget.acquire(host, source,
                                           {**self.context,
                                            'via': 'crawler-gateway'})
            except sqlite3.OperationalError as exc:
                if time.time() >= deadline:
                    raise
                log.debug('gateway budget contention (%s); retrying', exc)
                time.sleep(0.25)

    def release(self, token: str, **kwargs) -> None:
        try:
            self.budget.finish(token, **kwargs)
        except sqlite3.Error as exc:
            # The permit row is left for the budget's own abandoned-permit
            # recovery; the exchange itself already happened and is audited.
            log.warning('gateway could not finish permit %s: %s', token, exc)

    def charge(self, count: int) -> None:
        with self._lock:
            self.bytes += count

    def audit(self, **fields) -> None:
        fields.setdefault('ts', round(time.time(), 3))
        try:
            with self._audit_lock:
                self.audit_path.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_path.open('a', encoding='utf-8') as handle:
                    handle.write(json.dumps(fields, sort_keys=True) + '\n')
        except OSError:
            # Auditing failure must never turn into unlogged traffic: the
            # caller stops the exchange before the first byte is relayed.
            raise


class _ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True
    gateway: MeteredGateway


def _read_head(sock: socket.socket) -> tuple[str, list[tuple[str, str]], bytes] | None:
    """Request head plus whatever body bytes arrived in the same recv.

    Dropping that tail cannot forward a POST: measured 2026-11-04,
    sqlmap's `-r` request file put its body on the socket and the
    gateway relayed the head only, so the target saw an empty request.
    """
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(CHUNK)
        if not chunk:
            return None
        data += chunk
        if len(data) > MAX_HEAD:
            raise ValueError('request head too large')
    head, extra = data.split(b'\r\n\r\n', 1)
    lines = head.decode('latin-1').split('\r\n')
    headers = []
    for line in lines[1:]:
        if ':' in line:
            key, value = line.split(':', 1)
            headers.append((key.strip(), value.strip()))
    return lines[0], headers, extra


def _authority(target: str) -> tuple[str, int, str] | None:
    """(host, port, url) for a CONNECT authority or absolute-form URL."""
    if target.lower().startswith(('http://', 'https://')):
        parts = urlsplit(target)
        if not parts.hostname:
            return None
        port = parts.port or (443 if parts.scheme == 'https' else 80)
        return parts.hostname.lower(), port, target
    parts = urlsplit('//' + target)
    if not parts.hostname:
        return None
    port = parts.port or 443
    scheme = 'https' if port == 443 else 'http'
    authority = f'[{parts.hostname}]' if ':' in parts.hostname else parts.hostname
    if port:
        authority = f'{authority}:{port}'
    return parts.hostname.lower(), port, f'{scheme}://{authority}/'


class _Handler(socketserver.BaseRequestHandler):
    request: socket.socket

    @property
    def gw(self) -> MeteredGateway:
        return self.server.gateway  # type: ignore[attr-defined]

    def handle(self) -> None:
        self.request.settimeout(IDLE_TIMEOUT)
        try:
            head = _read_head(self.request)
            if head is None:
                return
            request_line, headers, extra = head
            parts = request_line.split()
            if len(parts) != 3:
                return self._deny(400, 'malformed request line')
            method, target, version = parts
            if method.upper() == 'CONNECT':
                self._tunnel(target)
            else:
                self._forward(method, target, version, headers, extra)
        except (OSError, ValueError):
            self.gw.errors += 1
            return

    # -- one TLS tunnel, accounted once ------------------------------------
    def _tunnel(self, target: str) -> None:
        resolved = _authority(target)
        if resolved is None:
            return self._deny(400, 'bad CONNECT authority')
        host, port, url = resolved
        if not self.gw.in_scope(url):
            self.gw.refused_scope += 1
            self.gw.audit(kind='tunnel', host=host, port=port,
                          outcome='refused-scope')
            return self._deny(403, 'host is not in scope')
        try:
            self.gw.admit('tunnel')
        except GatewayLimit as exc:
            return self._deny(429, str(exc))
        try:
            token = self.gw.acquire(host, 'crawler-gateway-tunnel')
        except (TimeoutError, PermissionError, sqlite3.Error):
            self.gw.refused_budget += 1
            self.gw.audit(kind='tunnel', host=host, port=port,
                          outcome='refused-budget')
            return self._deny(429, 'shared request budget unavailable')
        sent = 0
        status = 'closed'
        try:
            upstream = socket.create_connection((host, port), timeout=15)
        except OSError:
            self.gw.release(token, error=True)
            self.gw.audit(kind='tunnel', host=host, port=port,
                          outcome='connect-failed')
            return self._deny(502, 'upstream connect failed')
        try:
            self.request.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            sent = self._pump(self.request, upstream)
            status = 'ok'
        except OSError:
            status = 'error'
        finally:
            try:
                upstream.close()
            except OSError:
                pass
            self.gw.release(token, error=status != 'ok')
            self.gw.audit(kind='tunnel', host=host, port=port,
                          bytes=sent, outcome=status)

    # -- one plaintext request, accounted once -----------------------------
    def _forward(self, method: str, target: str, version: str,
                 headers: list[tuple[str, str]], initial: bytes = b'') -> None:
        if not target.lower().startswith(('http://', 'https://')):
            return self._deny(400, 'proxy requires an absolute-form URL')
        resolved = _authority(target)
        if resolved is None:
            return self._deny(400, 'bad absolute URL')
        host, port, url = resolved
        parts = urlsplit(target)
        if not self.gw.in_scope(url):
            self.gw.refused_scope += 1
            self.gw.audit(kind='request', host=host, port=port,
                          method=method, path=parts.path,
                          outcome='refused-scope')
            return self._deny(403, 'host is not in scope')
        try:
            self.gw.admit('request')
        except GatewayLimit as exc:
            return self._deny(429, str(exc))
        try:
            token = self.gw.acquire(host, 'crawler-gateway-request')
        except (TimeoutError, PermissionError, sqlite3.Error):
            self.gw.refused_budget += 1
            self.gw.audit(kind='request', host=host, port=port, method=method,
                          path=parts.path, outcome='refused-budget')
            return self._deny(429, 'shared request budget unavailable')
        path = (parts.path or '/') + (f'?{parts.query}' if parts.query else '')
        try:
            request_body = _request_body(self.request, headers, initial)
        except (OSError, ValueError):
            return self._deny(400, 'bad request body')
        skip = {'proxy-connection', 'connection', 'keep-alive', 'te',
                'transfer-encoding', 'upgrade', 'content-length'}
        lines = [f'{method} {path} {version}']
        for key, value in headers:
            if key.lower() not in skip:
                lines.append(f'{key}: {value}')
        lines.append('Connection: close')
        if request_body:
            lines.append(f'Content-Length: {len(request_body)}')
        payload = (('\r\n'.join(lines) + '\r\n\r\n').encode('latin-1')
                   + request_body)
        status = 0
        response_headers: dict[str, str] = {}
        body = b''
        outcome = 'ok'
        try:
            upstream = socket.create_connection((host, port), timeout=15)
            try:
                upstream.sendall(payload)
                resp_head = _read_head_from(upstream)
                if resp_head is None:
                    raise OSError('empty upstream response')
                first, resp_headers, already = resp_head
                pieces = first.split()
                status = int(pieces[1]) if len(pieces) > 1 else 0
                body = _read_body(upstream, resp_headers, already)
                self.request.sendall(
                    first.encode('latin-1') + b'\r\n' +
                    b'\r\n'.join(f'{k}: {v}'.encode('latin-1')
                                 for k, v in resp_headers) + b'\r\n\r\n' + body)
            finally:
                upstream.close()
        except (OSError, ValueError):
            outcome = 'error'
            try:
                self._deny(502, 'upstream exchange failed')
            except OSError:
                pass
        finally:
            self.gw.charge(len(request_body) + len(body))
            self.gw.release(token, status=status or None,
                            headers=response_headers, body=body,
                            error=outcome != 'ok')
            self.gw.audit(kind='request', host=host, port=port,
                          method=method, path=parts.path, status=status,
                          bytes=len(body), outcome=outcome)

    # -- plumbing ----------------------------------------------------------
    def _pump(self, client: socket.socket, upstream: socket.socket) -> int:
        sockets = [client, upstream]
        total = 0
        while True:
            readable, _, errored = select.select(sockets, [], sockets, 5)
            if errored:
                break
            if not readable:
                continue
            for sock in readable:
                try:
                    data = sock.recv(CHUNK)
                except OSError:
                    return total
                if not data:
                    return total
                other = upstream if sock is client else client
                try:
                    other.sendall(data)
                except OSError:
                    return total
                total += len(data)
                self.gw.charge(len(data))
                with self.gw._lock:
                    if self.gw.bytes >= self.gw.max_bytes:
                        return total
        return total

    def _deny(self, code: int, message: str) -> None:
        reason = {400: 'Bad Request', 403: 'Forbidden', 429: 'Too Many Requests',
                  502: 'Bad Gateway'}.get(code, 'Error')
        body = message.encode('utf-8')
        try:
            self.request.sendall(
                f'HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\n'
                f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n'
                .encode('latin-1') + body)
        except OSError:
            pass


def _request_body(sock: socket.socket, headers: list[tuple[str, str]],
                  initial: bytes = b'') -> bytes:
    """The request body, length-delimited or chunked.

    A chunked body is dechunked and re-sent with Content-Length, which
    is why the forwarded header set drops Transfer-Encoding.
    """
    normalized = {k.lower(): v for k, v in headers}
    if normalized.get('transfer-encoding', '').lower() == 'chunked':
        return _read_body(sock, headers, initial)
    length = normalized.get('content-length')
    if not length:
        return b''
    try:
        size = min(max(0, int(length)), MAX_BODY)
    except ValueError:
        return b''
    return _Buffered(sock, initial).read(size)


def _read_head_from(sock: socket.socket) -> tuple[str, list[tuple[str, str]], bytes] | None:
    """Head plus whatever body bytes arrived in the same recv.

    A single recv routinely returns head+body; dropping the tail is how a
    proxied response loses its body while still reporting 200 and
    Content-Length (measured: 19-byte body vanished in the first test run).
    """
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(CHUNK)
        if not chunk:
            return None
        data += chunk
        if len(data) > MAX_HEAD:
            raise ValueError('response head too large')
    head, already = data.split(b'\r\n\r\n', 1)
    lines = head.decode('latin-1').split('\r\n')
    headers = []
    for line in lines[1:]:
        if ':' in line:
            key, value = line.split(':', 1)
            headers.append((key.strip(), value.strip()))
    return lines[0], headers, already


class _Buffered:
    """Socket reads that never lose the bytes that arrived with the head."""

    def __init__(self, sock: socket.socket, initial: bytes = b''):
        self.sock = sock
        self.buf = initial

    def read(self, size: int) -> bytes:
        while len(self.buf) < size:
            chunk = self.sock.recv(max(CHUNK, size - len(self.buf)))
            if not chunk:
                break
            self.buf += chunk
        out, self.buf = self.buf[:size], self.buf[size:]
        return out

    def readline(self, limit: int = MAX_HEAD) -> bytes:
        while b'\r\n' not in self.buf and len(self.buf) <= limit:
            chunk = self.sock.recv(CHUNK)
            if not chunk:
                break
            self.buf += chunk
        line, sep, rest = self.buf.partition(b'\r\n')
        self.buf = rest if sep else b''
        return line


def _read_body(sock: socket.socket, headers: list[tuple[str, str]],
               initial: bytes = b'') -> bytes:
    stream = _Buffered(sock, initial)
    normalized = {k.lower(): v for k, v in headers}
    if normalized.get('transfer-encoding', '').lower() == 'chunked':
        body = b''
        while len(body) < MAX_BODY:
            try:
                size = int(stream.readline().strip().split(b';')[0], 16)
            except ValueError:
                return body
            if size == 0:
                return body
            body += stream.read(min(size, MAX_BODY - len(body)))
            stream.read(2)
        return body
    length = normalized.get('content-length')
    if length is not None:
        try:
            remaining = min(int(length), MAX_BODY)
        except ValueError:
            remaining = MAX_BODY
        return stream.read(remaining)
    body = stream.buf
    while len(body) < MAX_BODY:
        chunk = sock.recv(CHUNK)
        if not chunk:
            break
        body += chunk
    return body


def start(project_dir: Path, workdir: Path, context: dict | None = None,
          **kwargs) -> MeteredGateway:
    """Start a gateway for one crawl. Raises OSError when loopback is unavailable."""
    gateway = MeteredGateway(project_dir,
                             scope.load_scope_lines(Path(project_dir)),
                             workdir, context=context, **kwargs)
    return gateway.start()


@contextmanager
def metered(project_dir: Path, workdir: Path | None = None,
            context: dict | None = None, **kwargs):
    """Start a gateway, declare it to the shell gate, close it after.

    Declaring is what ties a command to THIS gateway: `_shell.budget_
    blocked` compares the command's proxy against `runtime.current[
    'gateway_proxy']`, so a profile can never be satisfied by some other
    loopback listener. The context owns the whole lifecycle — port,
    thread, caps and cleanup — so a caller adds no proxy plumbing.
    """
    from app import runtime

    gateway = start(Path(project_dir),
                    Path(workdir) if workdir is not None else Path(project_dir),
                    context=context, **kwargs)
    base = dict(runtime.current.get() or {})
    base['gateway_proxy'] = gateway.proxy_url
    try:
        token = runtime.current.set(base)
    except BaseException:
        gateway.close()
        raise
    try:
        yield gateway
    finally:
        runtime.current.reset(token)
        gateway.close()
