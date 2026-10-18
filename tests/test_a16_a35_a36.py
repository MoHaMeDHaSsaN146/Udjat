"""A-16 fail counter/comment, A-35 validation order, A-36 auto_try refusal."""
import asyncio
import base64
import os
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import web
from app.ingestion import extractor
from app.security import AccessGuard, AUTH_FAIL_LIMIT
from test_regressions import ProjectCase


def _scope(headers, peer='203.0.113.9', kind='http'):
    return {'type': kind,
            'client': (peer, 50000),
            'method': 'GET',
            'headers': [(k.lower().encode(), v.encode()) for k, v in headers.items()]}


class _App:
    async def __call__(self, scope, receive, send):
        await send({'type': 'http.response.start', 'status': 200, 'headers': []})
        await send({'type': 'http.response.body', 'body': b'ok'})


def _call(guard, headers, peer='203.0.113.9'):
    sent = []

    async def receive():
        return {'type': 'http.request'}

    async def send(message):
        sent.append(message)

    asyncio.run(guard(_scope(headers, peer), receive, send))
    return sent


def _status(sent):
    return next(m['status'] for m in sent if m['type'] == 'http.response.start')


class AccessGuardCounterTests(ProjectCase):
    def test_failed_attempts_park_the_peer_and_success_resets(self):
        guard = AccessGuard(_App())
        bad = {'host': 'example.test'}
        with patch.dict(os.environ, {'UDJAT_ACCESS_TOKEN': 'fixture-secret'}):
            for _ in range(AUTH_FAIL_LIMIT):
                self.assertEqual(_status(_call(guard, bad)), 401)
            self.assertEqual(_status(_call(guard, bad)), 429)
            good = dict(bad, authorization='Basic ' + base64.b64encode(
                b'operator:fixture-secret').decode())
            # A different peer is not tarred with the same brush.
            self.assertEqual(_status(_call(guard, good, peer='203.0.113.10')), 200)
            # The parked peer stays parked even with correct credentials.
            self.assertEqual(_status(_call(guard, good)), 429)

    def test_success_clears_the_counter(self):
        guard = AccessGuard(_App())
        good = {'host': 'example.test', 'authorization': 'Basic ' + base64.b64encode(
            b'operator:fixture-secret').decode()}
        with patch.dict(os.environ, {'UDJAT_ACCESS_TOKEN': 'fixture-secret'}):
            for _ in range(AUTH_FAIL_LIMIT - 1):
                self.assertEqual(_status(_call(guard, {'host': 'example.test'})), 401)
            self.assertEqual(_status(_call(guard, good)), 200)
            for _ in range(AUTH_FAIL_LIMIT - 1):
                self.assertEqual(_status(_call(guard, {'host': 'example.test'})), 401)
            self.assertEqual(_status(_call(guard, {'host': 'example.test'})), 401)

    def test_comment_matches_the_loopback_default(self):
        source = (Path(web.__file__)).read_text(encoding='utf-8')
        self.assertNotIn('LAN-reachable by default', source)
        self.assertIn('Loopback-only by default', source)
        self.assertIn('UDJAT_HOST=0.0.0.0 AND UDJAT_ACCESS_TOKEN', source)


class ProjectNameOrderTests(ProjectCase):
    def test_invalid_names_never_probe_the_filesystem(self):
        self.assertFalse(web._known_project_name('../escape'))
        self.assertFalse(web._known_project_name('Bad Name'))
        self.assertFalse(web._known_project_name('missing-project'))
        (self.root / 'fixture').mkdir(exist_ok=True)
        with patch.object(web, 'PROJECTS_DIR', self.root):
            self.assertTrue(web._known_project_name('fixture'))

    def test_scan_form_rejects_traversal_without_a_server_error(self):
        client = TestClient(web.app, base_url='http://localhost',
                            client=('127.0.0.1', 50002))
        response = client.get('/projects/..%2F..%2Fetc/scan')
        self.assertEqual(response.status_code, 404)


class AutoTryRefusalTests(ProjectCase):
    def _form(self, auto_try='on'):
        return {'id': 'refusal-probe', 'category': 'INFO',
                'indicator': 'refusal probe marker',
                'technique': 'request the refusal probe marker',
                'confidence': 'low', 'severity': 'info',
                'auto_try': auto_try, 'tier': 'draft'}

    def test_form_mapping_never_persists_true(self):
        data = web._playbook_dict_from_form(self._form())
        self.assertFalse(data['auto_try'])
        self.assertTrue(web._auto_try_requested(self._form()))
        self.assertFalse(web._auto_try_requested(self._form('off')))

    def test_save_form_redirects_with_notice_and_writes_false(self):
        with patch.object(extractor, 'PLAYBOOKS_DIR', self.root):
            client = TestClient(web.app, base_url='http://localhost',
                                client=('127.0.0.1', 50002))
            response = client.post('/playbooks/save-form', data=self._form(),
                                   follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['location'].endswith(
            '?notice=auto_try_refused'))
        import yaml
        saved = yaml.safe_load((self.root / 'refusal-probe.yaml').read_text(
            encoding='utf-8'))
        self.assertFalse(saved['auto_try'])
