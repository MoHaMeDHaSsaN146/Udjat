"""A-38 / MiMo 2.1-2.3: URL-param fixation probe and invalidation replay."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app import checks, runtime, scope
from test_regressions import ProjectCase


def _serve(handler_cls):
    server = ThreadingHTTPServer(('127.0.0.1', 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f'http://127.0.0.1:{server.server_port}'


def _fixation_handler(adopt: bool):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, headers=()):
            self.send_response(code)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def do_GET(self):
            self._send(200, [('Set-Cookie', 'sid=pre-1; Path=/')])

        def do_POST(self):
            self.rfile.read(int(self.headers.get('Content-Length','0')))
            value = 'pre-1' if (adopt and 'sid=pre-1' in self.path) else 'post-2'
            self._send(302, [('Set-Cookie', f'sid={value}; Path=/'),
                             ('Location', '/home')])

        def log_message(self, *args):
            pass
    return Handler


class URLParamFixationTests(ProjectCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ['127.0.0.1'])

    def _run(self, adopt):
        server, base = _serve(_fixation_handler(adopt))
        try:
            with runtime.run_context(self.project):
                return checks.check_session_fixation(
                    {'hostname': '127.0.0.1'},
                    {'url': base + '/login', 'username': 'tester',
                     'password': 'pw-fixture-1', 'confirm': 'on'}, self.project)
        finally:
            server.shutdown()
            server.server_close()

    def test_url_seeded_id_adoption_is_confirmed(self):
        result = self._run(adopt=True)
        self.assertEqual(result.verdict, 'confirmed',result)
        self.assertIn('URL-parameter fixation', result.summary)
        self.assertIn('url_param_name=sid', result.evidence)
        self.assertIn('url_param_adopted=True', result.evidence)
        self.assertNotIn('pre-1', result.evidence)

    def test_ignored_url_id_stays_not_found(self):
        result = self._run(adopt=False)
        self.assertEqual(result.verdict, 'not_found')
        self.assertIn('url_param_adopted=False', result.evidence)
        self.assertIn('rotated', result.evidence)


class InvalidationReplayTests(ProjectCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ['127.0.0.1'])

    def _server(self, old_status):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                cookie = self.headers.get('Cookie', '')
                code = old_status if 'sid=old' in cookie else (200 if cookie else 401)
                self.send_response(code)
                if code in (301, 302):
                    self.send_header('Location', '/login')
                body = b'private-canary-marker' if code == 200 else b''
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        return _serve(Handler)

    def _run(self, old_status, **extra):
        server, base = self._server(old_status)
        try:
            inputs = {'url': base + '/protected',
                      'old_cookie': 'sid=old-secret-1',
                      'new_cookie': 'sid=new-secret-2', 'protected_marker':'private-canary-marker', 'confirm': 'on'}
            inputs.update(extra)
            with runtime.run_context(self.project):
                return checks.check_session_invalidation(
                    {'hostname': '127.0.0.1'}, inputs, self.project)
        finally:
            server.shutdown()
            server.server_close()

    def test_still_valid_old_cookie_is_confirmed(self):
        result = self._run(200)
        self.assertEqual(result.verdict, 'confirmed',result)
        self.assertIn('still accesses', result.summary)
        self.assertNotIn('old-secret-1', result.evidence)
        self.assertNotIn('new-secret-2', result.evidence)

    def test_rejected_old_cookie_is_not_found(self):
        result = self._run(403)
        self.assertEqual(result.verdict, 'not_found')

    def test_login_redirect_counts_as_invalidated(self):
        result = self._run(302)
        self.assertEqual(result.verdict, 'not_found')
        self.assertIn('login flow', result.summary)

    def test_confirmation_and_cookie_validation_are_enforced(self):
        result = self._run(200, confirm='')
        self.assertEqual(result.verdict, 'error')
        result = self._run(200, old_cookie='bad\x01cookie')
        self.assertEqual(result.verdict, 'error')
        result = self._run(200, new_cookie='')
        self.assertEqual(result.verdict, 'error')

    def test_playbook_wiring(self):
        from app import playbook_engine
        lib = {pb.id: pb for pb in playbook_engine.load_playbooks()}
        pb = lib['session-invalidation-replay']
        self.assertTrue(pb.requires_second_confirmation)
        self.assertFalse(pb.auto_try)
        self.assertIn('session-invalidation-replay', checks.CHECK_FUNCS)
        self.assertIn('session-invalidation-replay', checks.INPUT_SPECS)
