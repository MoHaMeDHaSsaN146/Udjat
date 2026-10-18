"""A-27: stored sessions prefill the approve path without rendering values."""
import json
import re
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import checks, db, sessions, web
from test_regressions import ProjectCase


class SessionPrefillTests(ProjectCase):
    def setUp(self):
        super().setUp()
        sessions.save_session(self.project, 'alpha', 'user', 'example.test',
                              'sid=alpha-secret')
        sessions.save_session(self.project, 'beta', 'admin', 'example.test',
                              'sid=beta-secret', https_only=True)
        sessions.save_session(self.project, 'other', 'user', 'other.test',
                              'sid=other-secret')
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, 'example.test',
                             'example.test', sid)
        self.fid = db.add_finding(
            self.project.db_path, sid, hid, None, 'INPVAL', 'discovered_param',
            'price', json.dumps({'host': 'example.test', 'path': '/cart',
                                 'param': 'price',
                                 'url': 'http://example.test/cart'}))
        self.client = TestClient(web.app, base_url='http://localhost',
                                 client=('127.0.0.1', 50002))

    def _match(self, playbook='sqlmap-injection-probe'):
        return db.add_match(self.project.db_path, self.fid, playbook,
                            'suggested')

    def _get(self, mid, playbook_mid=None):
        with patch.object(web, 'get_project_or_404', return_value=self.project):
            return self.client.get(f'/projects/fixture/suggestions/{mid}/approve')

    def _post(self, mid, data):
        with patch.object(web, 'get_project_or_404', return_value=self.project):
            return self.client.post(
                f'/projects/fixture/suggestions/{mid}/approve', data=data)

    def test_form_offers_names_only_and_never_values(self):
        mid = self._match()
        response = self._get(mid)
        self.assertEqual(response.status_code, 200)
        self.assertIn('alpha (user @ example.test)', response.text)
        self.assertIn('beta (admin @ example.test)', response.text)
        self.assertNotIn('other (user @ other.test)', response.text)
        self.assertNotIn('alpha-secret', response.text)
        self.assertNotIn('sid=alpha-secret', response.text)
        self.assertEqual(response.headers['cache-control'], 'no-store')

    def test_selected_session_resolves_server_side(self):
        mid = self._match()
        seen = {}

        def fake_run(project, match_id, playbook_id, finding, inputs, approved_by):
            seen.update(inputs)
            return checks.CheckResult('not_found', 'fake', '', 'example.test',
                                      checks._now())

        with patch.object(checks, 'run_check', fake_run):
            response = self._post(mid, {
                'url': 'http://example.test/cart?price=1', 'param': 'price',
                'confirm': 'on', 'cookie_session': 'alpha'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(seen.get('cookie'), 'sid=alpha-secret')
        self.assertNotIn('cookie_session', seen)

    def test_https_only_session_refuses_cleartext_finding(self):
        mid = self._match()
        response = self._post(mid, {
            'url': 'http://example.test/cart?price=1', 'param': 'price',
            'confirm': 'on', 'cookie_session': 'beta'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('https-only', response.text)

    def test_matrix_preview_keeps_cookies_out_of_the_form(self):
        mid = self._match('authorization-matrix')
        matrix = {'sessions': {
            'A': {'role': 'user', 'tenant': 'one', 'user_id': 'alice'},
            'B': {'role': 'user', 'tenant': 'two', 'user_id': 'bob'}},
            'objects': [
                {'url': 'https://example.test/object/1', 'owner': 'A',
                 'allowed_sessions': ['A'], 'canary': 'canary-alpha-one',
                 'owner_field': 'owner', 'tenant_field': 'tenant',
                 'canary_field': 'canary', 'negative_control': False},
                {'url': 'https://example.test/object/2', 'owner': 'B',
                 'allowed_sessions': ['B'], 'canary': 'canary-beta-two',
                 'owner_field': 'owner', 'tenant_field': 'tenant',
                 'canary_field': 'canary', 'negative_control': False},
                {'url': 'https://example.test/control/3', 'owner': 'A',
                 'allowed_sessions': ['A'], 'canary': 'canary-control-3',
                 'owner_field': 'owner', 'tenant_field': 'tenant',
                 'canary_field': 'canary', 'negative_control': True}]}
        response = self._post(mid, {
            'matrix': json.dumps(matrix), 'cookie_a': 'sid=alpha-secret',
            'cookie_b': 'sid=beta-secret'})
        self.assertEqual(response.status_code, 200)
        self.assertIn('Review authorization matrix', response.text)
        self.assertIn('stay server-side for this preview', response.text)
        self.assertNotIn('alpha-secret', response.text)
        self.assertNotIn('beta-secret', response.text)
        self.assertRegex(response.text, r'name="preview_digest"')
        self.assertEqual(
            re.search(r'name="cookie_a"', response.text), None)
