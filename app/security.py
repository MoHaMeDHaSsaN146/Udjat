"""Local-only by default; opt-in remote access uses HTTP Basic and same-origin writes."""
import base64
import ipaddress
import os
import secrets
from urllib.parse import urlsplit

class AccessGuard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] not in ('http', 'websocket'):
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode() for k, v in scope.get('headers', [])}
        host = headers.get('host', '')
        token = os.environ.get('UDJAT_ACCESS_TOKEN', '')
        reason, status = '', 403
        if token:
            try:
                value = headers.get('authorization', '')
                credentials = base64.b64decode(value.split(' ', 1)[1], validate=True).decode() if value.startswith('Basic ') else ''
                valid = secrets.compare_digest(credentials, 'operator:' + token)
            except (ValueError, UnicodeError, IndexError):
                valid = False
            if not valid:
                reason, status = 'Authentication required', 401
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
            try:
                cross_origin = bool(origin and urlsplit(origin).netloc.lower() != host.lower())
            except ValueError:
                cross_origin = True
            if cross_origin:
                reason, status = 'Cross-origin request refused', 403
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
        await self.app(scope, receive, send)
