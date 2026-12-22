"""Local-only by default; opt-in remote access uses HTTP Basic and same-origin writes."""
import base64
import ipaddress
import hashlib
import hmac
import os
import secrets
import time
from collections import deque
from urllib.parse import urlsplit

# A-16: opt-in remote mode hardening. Ten failed Basic attempts from one peer
# inside five minutes park that peer for five minutes; a success clears it.
AUTH_FAIL_LIMIT = 10
AUTH_FAIL_WINDOW = 300.0
AUTH_FAIL_COOLDOWN = 300.0

# A-39 option (1): browsers cannot set Authorization on a WebSocket
# handshake, so after a successful Basic request the guard plants an
# HttpOnly, SameSite=Strict cookie carrying a derived WS-only credential; the WS handshake
# carries it automatically. Header-class only - no query-string tokens.
WS_COOKIE_NAME = 'udjat_ws'

#: Response headers that keep a powerful local dashboard out of foreign frames.
#: They apply to successful HTTP responses; auth/origin refusals are text-only.
SECURITY_HEADERS = (
    (b'x-frame-options', b'DENY'),
    (b'x-content-type-options', b'nosniff'),
    (b'referrer-policy', b'no-referrer'),
    (b'content-security-policy', b"frame-ancestors 'none'"),
)


def _ws_cookie_value(token: str) -> str:
    return hmac.new(token.encode('utf-8'), b'udjat-websocket-v1', hashlib.sha256).hexdigest()


def _header(headers: dict, name: str) -> str:
    return headers.get(name, '')

class AccessGuard:
    def __init__(self, app):
        self.app = app
        self._failures = {}

    def _peer_blocked(self, peer, now):
        stamps = self._failures.get(peer)
        if not stamps:
            return False
        while stamps and now - stamps[0] > AUTH_FAIL_WINDOW:
            stamps.popleft()
        if not stamps:
            self._failures.pop(peer, None)
            return False
        if len(stamps) >= AUTH_FAIL_LIMIT:
            if now - stamps[-1] < AUTH_FAIL_COOLDOWN:
                return True
            stamps.clear()
        return False

    def _record_failure(self, peer, now):
        self._failures.setdefault(peer, deque(maxlen=AUTH_FAIL_LIMIT)).append(now)
        # Keep the table bounded even under a wild scan.
        if len(self._failures) > 1024:
            oldest = min(self._failures, key=lambda k: self._failures[k][-1] if self._failures[k] else float('-inf'))
            self._failures.pop(oldest, None)

    async def __call__(self, scope, receive, send):
        if scope['type'] not in ('http', 'websocket'):
            return await self.app(scope, receive, send)
        headers = {k.decode('latin-1').lower(): v.decode('latin-1') for k, v in scope.get('headers', [])}
        host = headers.get('host', '')
        token = os.environ.get('UDJAT_ACCESS_TOKEN', '')
        peer = (scope.get('client') or ('', 0))[0]
        now = time.monotonic()
        reason, status = '', 403
        set_ws_cookie = False
        if token and self._peer_blocked(peer, now):
            reason, status = 'Too many failed authentication attempts; try again later', 429
        elif token:
            try:
                value = headers.get('authorization', '')
                credentials = base64.b64decode(value.split(' ', 1)[1], validate=True).decode() if value.startswith('Basic ') else ''
                valid = secrets.compare_digest(credentials.encode('utf-8'), ('operator:' + token).encode('utf-8'))
            except (ValueError, UnicodeError, IndexError):
                valid = False
            if not valid and scope['type'] == 'websocket':
                # A-39: accept the header-class WS cookie instead of Basic.
                for part in headers.get('cookie', '').split(';'):
                    name, _, raw = part.strip().partition('=')
                    if name == WS_COOKIE_NAME and secrets.compare_digest(
                            raw.encode('latin-1'), _ws_cookie_value(token).encode('ascii')):
                        valid = True
                        break
            if not valid:
                self._record_failure(peer, now)
                reason, status = 'Authentication required', 401
            else:
                self._failures.pop(peer, None)
                set_ws_cookie = scope['type'] == 'http'
        else:
            peer = (scope.get('client') or ('', 0))[0]
            try:
                hostname = urlsplit('//' + host).hostname or ''
            except ValueError:
                hostname = ''
            def local(value):
                if value in ('localhost',):
                    return True
                try:
                    return ipaddress.ip_address(value).is_loopback
                except ValueError:
                    return False
            if not local(peer) or not local(hostname):
                reason = 'Remote access requires UDJAT_ACCESS_TOKEN'
        if scope['type'] == 'websocket' or scope.get('method') not in ('GET', 'HEAD', 'OPTIONS'):
            origin = headers.get('origin')
            # Our own Referrer-Policy: no-referrer makes Chromium serialize
            # same-origin form/fetch POST Origin as "null".  Sec-Fetch-Site is
            # browser-controlled (a cross-site page cannot set same-origin),
            # so accept Origin: null only for HTTP writes that also carry
            # Sec-Fetch-Site: same-origin.  Everything else stays refused.
            null_same_origin = (origin == 'null' and scope['type'] == 'http'
                                and headers.get('sec-fetch-site') == 'same-origin')
            # Operator A-39/A-40 decision: every WS handshake must supply
            # Origin, including local and authenticated non-browser clients.
            # HTTP writes retain the explicit strict-Origin opt-in.
            fail_closed = scope['type'] == 'websocket' or os.environ.get('UDJAT_REQUIRE_ORIGIN') == '1'
            try:
                parsed_origin = (urlsplit(origin)
                                 if origin and not null_same_origin else None)
                cross_origin = bool(origin and not null_same_origin and (
                    parsed_origin.scheme not in ('http','https') or
                    parsed_origin.netloc.lower() != host.lower()))
                if origin and not null_same_origin and scope.get('scheme'):
                    expected_scheme = 'https' if scope['scheme'] in ('https','wss') else 'http'
                    cross_origin = cross_origin or parsed_origin.scheme != expected_scheme
            except ValueError:
                cross_origin = True
            if cross_origin:
                reason, status = 'Cross-origin request refused', 403
            elif fail_closed and not origin and not null_same_origin:
                reason, status = 'Origin header required', 403
            if headers.get('sec-fetch-site') == 'cross-site':
                reason, status = 'Cross-site request refused', 403
        if reason:
            if scope['type'] == 'websocket':
                await send({'type': 'websocket.close', 'code': 4403})
            else:
                await send({'type': 'http.response.start', 'status': status,
                            'headers': [(b'content-type', b'text/plain'), (b'www-authenticate', b'Basic realm="Udjat"')]})
                await send({'type': 'http.response.body', 'body': reason.encode()})
            return

        async def guarded_send(message):
            if message.get('type') == 'http.response.start':
                headers_out = list(message.get('headers', []))
                present = {name.lower() for name, _ in headers_out}
                for name, value in SECURITY_HEADERS:
                    if name not in present:
                        headers_out.append((name, value))
                if set_ws_cookie:
                    headers_out.append((
                        b'set-cookie',
                        (f'{WS_COOKIE_NAME}={_ws_cookie_value(token)}; Path=/; '
                         'HttpOnly; SameSite=Strict' + ('; Secure' if scope.get('scheme') == 'https' else '')).encode()))
                message = {**message, 'headers': headers_out}
            await send(message)

        await self.app(scope, receive, guarded_send)
