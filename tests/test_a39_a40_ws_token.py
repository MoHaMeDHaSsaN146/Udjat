"""A-39/A-40: header-class WS token, mandatory WS Origin, opt-in HTTP Origin."""
import asyncio
import base64
import os
import unittest
from unittest.mock import patch

from app.security import AccessGuard, WS_COOKIE_NAME, _ws_cookie_value


class _App:
    def __init__(self):
        self.calls = []

    async def __call__(self, scope, receive, send):
        self.calls.append(scope)
        if scope['type'] == 'websocket':
            await send({'type': 'websocket.accept'})
        else:
            await send({'type': 'http.response.start', 'status': 200,
                        'headers': [(b'content-type', b'text/plain')]})
            await send({'type': 'http.response.body', 'body': b'ok'})


def _call(guard, headers, kind='http', method='GET', peer='203.0.113.9'):
    sent = []

    async def receive():
        return {'type': 'http.request'}

    async def send(message):
        sent.append(message)

    scope = {'type': kind, 'client': (peer, 50000), 'method': method,
             'headers': [(k.lower().encode(), v.encode())
                         for k, v in headers.items()]}
    asyncio.run(guard(scope, receive, send))
    return sent


def _status(sent):
    return next(m['status'] for m in sent if m['type'] == 'http.response.start')


def _basic(token='fixture-secret'):
    return 'Basic ' + base64.b64encode(f'operator:{token}'.encode()).decode()


class WSTokenCookieTests(unittest.TestCase):
    def _guard(self):
        app = _App()
        return AccessGuard(app), app

    def test_http_basic_sets_the_httponly_ws_cookie(self):
        guard, app = self._guard()
        with patch.dict(os.environ, {'UDJAT_ACCESS_TOKEN': 'fixture-secret'}):
            sent = _call(guard, {'host': 'box.local', 'authorization': _basic()})
        self.assertEqual(_status(sent), 200)
        cookie = next(v for m in sent if m['type'] == 'http.response.start'
                      for k, v in (m.get('headers') or []) if k == b'set-cookie')
        text = cookie.decode()
        self.assertTrue(text.startswith(f'{WS_COOKIE_NAME}='))
        self.assertIn('HttpOnly', text)
        self.assertIn('SameSite=Strict', text)
        self.assertEqual(len(app.calls), 1)

    def test_ws_handshake_accepts_the_cookie_without_basic(self):
        guard, app = self._guard()
        with patch.dict(os.environ, {'UDJAT_ACCESS_TOKEN': 'fixture-secret'}):
            sent = _call(guard, {
                'host': 'box.local', 'origin': 'http://box.local',
                'cookie': f'{WS_COOKIE_NAME}={_ws_cookie_value("fixture-secret")}'},
                kind='websocket')
        self.assertEqual(sent[0]['type'], 'websocket.accept')
        self.assertEqual(len(app.calls), 1)

    def test_ws_handshake_rejects_bad_or_absent_cookie(self):
        guard, app = self._guard()
        with patch.dict(os.environ, {'UDJAT_ACCESS_TOKEN': 'fixture-secret'}):
            sent = _call(guard, {'host': 'box.local',
                                 'cookie': f'{WS_COOKIE_NAME}=wrong'},
                         kind='websocket')
        self.assertEqual(sent[0]['type'], 'websocket.close')
        self.assertEqual(sent[0]['code'], 4403)
        self.assertEqual(app.calls, [])

    def test_ws_cross_origin_is_refused_even_with_the_cookie(self):
        guard, app = self._guard()
        with patch.dict(os.environ, {'UDJAT_ACCESS_TOKEN': 'fixture-secret'}):
            sent = _call(guard, {
                'host': 'box.local', 'origin': 'http://evil.example',
                'cookie': f'{WS_COOKIE_NAME}={_ws_cookie_value("fixture-secret")}'},
                kind='websocket')
        self.assertEqual(sent[0]['code'], 4403)
        self.assertEqual(app.calls, [])

    def test_fail_closed_env_requires_origin_only_when_explicit(self):
        guard, app = self._guard()
        with patch.dict(os.environ, {'UDJAT_ACCESS_TOKEN': 'fixture-secret'}):
            sent = _call(guard, {'host': 'box.local', 'authorization': _basic()},
                         method='POST')
            self.assertEqual(_status(sent), 200)
        with patch.dict(os.environ, {'UDJAT_ACCESS_TOKEN': 'fixture-secret',
                                     'UDJAT_REQUIRE_ORIGIN': '1'}):
            sent = _call(guard, {'host': 'box.local', 'authorization': _basic()},
                         method='POST')
            self.assertEqual(_status(sent), 403)
            sent = _call(guard, {'host': 'box.local', 'authorization': _basic(),
                                 'origin': 'http://box.local'}, method='POST')
            self.assertEqual(_status(sent), 200)

    def test_http_no_token_mode_loopback_needs_no_cookie_or_origin(self):
        guard, app = self._guard()
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('UDJAT_ACCESS_TOKEN', None)
            sent = _call(guard, {'host': 'localhost'}, peer='127.0.0.1')
        self.assertEqual(_status(sent), 200)
        self.assertFalse(any(k == b'set-cookie'
                             for m in sent if m['type'] == 'http.response.start'
                             for k, _ in (m.get('headers') or [])))


    def test_ws_requires_origin_even_with_valid_auth_and_strict_env_disabled(self):
        for configured in ('', '0', '1'):
            for credentials in ({'authorization':_basic()},
                    {'cookie':f'{WS_COOKIE_NAME}={_ws_cookie_value("fixture-secret")}'}):
                for origin in (None, ''):
                    with self.subTest(env=configured,auth=next(iter(credentials)),origin=origin):
                        guard, app = self._guard()
                        headers={'host':'box.local',**credentials}
                        if origin is not None:
                            headers['origin']=origin
                        with patch.dict(os.environ,{'UDJAT_ACCESS_TOKEN':'fixture-secret',
                                                    'UDJAT_REQUIRE_ORIGIN':configured}):
                            sent=_call(guard,headers,kind='websocket')
                        self.assertEqual(sent,[{'type':'websocket.close','code':4403}])
                        self.assertEqual(app.calls,[])

    def test_loopback_ws_requires_origin_without_token(self):
        guard, app = self._guard()
        with patch.dict(os.environ,{'UDJAT_ACCESS_TOKEN':'','UDJAT_REQUIRE_ORIGIN':''}):
            refused=_call(guard,{'host':'localhost'},kind='websocket',peer='127.0.0.1')
            self.assertEqual(refused,[{'type':'websocket.close','code':4403}])
            self.assertEqual(app.calls,[])
            accepted=_call(guard,{'host':'localhost','origin':'http://localhost'},
                           kind='websocket',peer='127.0.0.1')
        self.assertEqual(accepted,[{'type':'websocket.accept'}])
        self.assertEqual(len(app.calls),1)

    def test_browser_cookie_roundtrip_and_missing_origin_on_real_ws_route(self):
        from fastapi.testclient import TestClient
        from starlette.websockets import WebSocketDisconnect
        from app import web
        with patch.dict(os.environ,{'UDJAT_ACCESS_TOKEN':'fixture-secret',
                                    'UDJAT_REQUIRE_ORIGIN':'0'}), \
             patch.object(web,'get_project_or_404',return_value=object()) as resolve, \
             patch.object(web,'_scan_snapshot',return_value={'done':True,'fixture':True}):
            client=TestClient(web.app,base_url='http://box.local',client=('203.0.113.9',50000))
            response=client.get('/__ws_auth_fixture__',headers={'Authorization':_basic()})
            self.assertEqual(response.status_code,404)
            self.assertIn(WS_COOKIE_NAME,client.cookies)
            with self.assertRaises(WebSocketDisconnect) as missing:
                with client.websocket_connect('ws://box.local/ws/projects/fixture/scans/1'):
                    self.fail('WS without Origin was accepted')
            self.assertEqual(missing.exception.code,4403)
            resolve.assert_not_called()
            with client.websocket_connect('ws://box.local/ws/projects/fixture/scans/1',
                    headers={'Origin':'http://box.local'}) as ws:
                self.assertEqual(ws.receive_json(),{'done':True,'fixture':True})
            self.assertGreaterEqual(resolve.call_count,1)


class SecurityHeaderTests(unittest.TestCase):
    def test_successful_http_response_has_anti_framing_headers(self):
        guard = AccessGuard(_App())
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('UDJAT_ACCESS_TOKEN', None)
            sent = _call(guard, {'host': 'localhost'}, peer='127.0.0.1')
        self.assertEqual(_status(sent), 200)
        headers = {}
        for message in sent:
            if message.get('type') == 'http.response.start':
                headers = {name.decode().lower(): value.decode()
                           for name, value in message.get('headers') or []}
        self.assertEqual(headers.get('x-frame-options'), 'DENY')
        self.assertEqual(headers.get('x-content-type-options'), 'nosniff')
        self.assertEqual(headers.get('referrer-policy'), 'no-referrer')
        self.assertIn("frame-ancestors 'none'",
                      headers.get('content-security-policy', ''))
