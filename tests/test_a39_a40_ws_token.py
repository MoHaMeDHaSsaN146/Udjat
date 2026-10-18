"""A-39/A-40: header-class WS token cookie + optional fail-closed Origin."""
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

    def test_no_token_mode_loopback_needs_no_cookie_or_origin(self):
        guard, app = self._guard()
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('UDJAT_ACCESS_TOKEN', None)
            sent = _call(guard, {'host': 'localhost'}, peer='127.0.0.1')
        self.assertEqual(_status(sent), 200)
        self.assertFalse(any(k == b'set-cookie'
                             for m in sent if m['type'] == 'http.response.start'
                             for k, _ in (m.get('headers') or [])))
