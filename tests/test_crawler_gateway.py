"""The metered gateway is the transport half of crawler admission.

These tests pin the properties the budget invariant depends on: an
out-of-scope host never gets dialled, every plaintext exchange claims exactly
one shared permit, the caps refuse before sending, and the katana profile only
admits a command whose proxy is loopback.
"""

from __future__ import annotations

import http.server
import json
import socket
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from test_regressions import ProjectCase

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.collectors import _shell, gateway  # noqa: E402
from app import adapters  # noqa: E402


class FakeBudget:
    def __init__(self):
        self.acquired = []
        self.finished = []

    def acquire(self, host, source, context=None, max_wait=125):
        self.acquired.append((host, source))
        return f'token-{len(self.acquired)}'

    def finish(self, token, status=None, headers=None, body=b'', error=False):
        self.finished.append((token, status, error))


class _Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b'hello-from-upstream'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length)
        payload = b'got:' + body
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        return


class GatewayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.workdir = Path(self.tmp.name)
        self.upstream = http.server.HTTPServer(('127.0.0.1', 0), _Upstream)
        self.upstream_port = self.upstream.server_address[1]
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.gateways = []

    def tearDown(self):
        for gw in self.gateways:
            gw.close()
        self.upstream.shutdown()
        self.upstream.server_close()
        self.tmp.cleanup()

    def start(self, scope_lines, **kwargs):
        kwargs.setdefault('budget', FakeBudget())
        gw = gateway.MeteredGateway(self.workdir, scope_lines, self.workdir,
                                    **kwargs).start()
        self.gateways.append(gw)
        return gw

    @staticmethod
    def exchange(gw, request: bytes) -> bytes:
        # Raw socket on purpose: the scope test patches create_connection to
        # prove the gateway never dials, and that patch must not also swallow
        # the test's own connection to the gateway.
        sock = socket.socket()
        sock.settimeout(10)
        try:
            sock.connect(('127.0.0.1', int(gw.proxy_url.rsplit(':', 1)[1])))
            sock.sendall(request)
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        finally:
            sock.close()
        return b''.join(chunks)

    def test_out_of_scope_tunnel_is_refused_before_dial(self):
        gw = self.start(['example.test'])
        with patch.object(gateway.socket, 'create_connection',
                          side_effect=AssertionError('must not dial')):
            response = self.exchange(
                gw, b'CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n')
        self.assertIn(b'403', response)
        self.assertEqual(gw.refused_scope, 1)
        self.assertEqual(gw.budget.acquired, [])
        audit = (self.workdir / 'crawler-gateway.jsonl').read_text().splitlines()
        self.assertEqual(json.loads(audit[-1])['outcome'], 'refused-scope')

    def test_plain_exchange_claims_and_finishes_one_permit(self):
        gw = self.start([f'127.0.0.1:{self.upstream_port}'])
        response = self.exchange(
            gw,
            f'GET http://127.0.0.1:{self.upstream_port}/hello HTTP/1.1\r\n'
            f'Host: 127.0.0.1:{self.upstream_port}\r\n\r\n'.encode())
        self.assertIn(b'200', response.split(b'\r\n', 1)[0])
        self.assertIn(b'hello-from-upstream', response)
        self.assertEqual(gw.budget.acquired,
                         [('127.0.0.1', 'crawler-gateway-request')])
        self.assertEqual(gw.budget.finished, [('token-1', 200, False)])

    def test_plain_post_body_is_forwarded_not_dropped(self):
        # sqlmap -r and POST fuzz jobs put their payload in the body; a
        # head-only relay turned every one of them into an empty request.
        gw = self.start([f'127.0.0.1:{self.upstream_port}'])
        body = b'q=FUZZ&x=1'
        response = self.exchange(
            gw,
            (f'POST http://127.0.0.1:{self.upstream_port}/echo HTTP/1.1\r\n'
             f'Host: 127.0.0.1:{self.upstream_port}\r\n'
             'Content-Type: application/x-www-form-urlencoded\r\n'
             f'Content-Length: {len(body)}\r\n\r\n').encode() + body)
        self.assertIn(b'200', response.split(b'\r\n', 1)[0])
        self.assertIn(b'got:q=FUZZ&x=1', response)
        self.assertEqual(len(gw.budget.acquired), 1)

    def test_exchange_cap_refuses_before_sending(self):
        gw = self.start([f'127.0.0.1:{self.upstream_port}'], max_exchanges=1)
        first = self.exchange(
            gw, f'GET http://127.0.0.1:{self.upstream_port}/a HTTP/1.1\r\n\r\n'.encode())
        second = self.exchange(
            gw, f'GET http://127.0.0.1:{self.upstream_port}/b HTTP/1.1\r\n\r\n'.encode())
        self.assertIn(b'hello-from-upstream', first)
        self.assertIn(b'429', second.split(b'\r\n', 1)[0])
        self.assertEqual(len(gw.budget.acquired), 1)
        self.assertEqual(gw.limited, 1)

    def test_a_gateway_that_carried_traffic_admits_the_crawler(self):
        """The circle, closed end to end with real traffic.

        This is the check the bug would have failed: the gateway starts, a real
        request is relayed and metered, the audit line is written, and the
        crawler command pointing at THIS gateway is admitted with no
        live-acceptance note at all.
        """
        from app import runtime
        gw = self.start([f'127.0.0.1:{self.upstream_port}'])
        response = self.exchange(
            gw,
            f'GET http://127.0.0.1:{self.upstream_port}/hello HTTP/1.1\r\n'
            f'Host: 127.0.0.1:{self.upstream_port}\r\n\r\n'.encode())
        self.assertIn(b'hello-from-upstream', response)

        cmd = ['katana', '-u', f'http://127.0.0.1:{self.upstream_port}/',
               '-d', '2', '-silent', '-dr', '-cs', '-rl', '5', '-c', '2',
               '-proxy', gw.proxy_url]

        # 1. the transport carried and metered the exchange
        self.assertEqual(gw.stats()['exchanges'], 1)
        # 2. the audit trail names it
        audit = (self.workdir / 'crawler-gateway.jsonl').read_text().splitlines()
        self.assertEqual(len(audit), 1)
        self.assertEqual(json.loads(audit[0])['outcome'], 'ok')
        # 3. the permit was claimed and finished
        self.assertEqual(gw.budget.finished, [('token-1', 200, False)])
        # 4. and, with that gateway declared, the crawler is admissible with no
        #    live-acceptance note at all — while a different loopback listener
        #    is still refused.
        with patch.object(adapters, 'live_verified', return_value=False):
            token = runtime.current.set({'gateway_proxy': gw.proxy_url})
            try:
                self.assertFalse(_shell.budget_blocked(cmd))
                other = [t if t != gw.proxy_url else 'http://127.0.0.1:1'
                         for t in cmd]
                self.assertTrue(_shell.budget_blocked(other))
            finally:
                runtime.current.reset(token)

    def test_relative_target_is_rejected(self):
        gw = self.start([f'127.0.0.1:{self.upstream_port}'])
        response = self.exchange(gw, b'GET /hello HTTP/1.1\r\nHost: x\r\n\r\n')
        self.assertIn(b'400', response.split(b'\r\n', 1)[0])


class FlakyBudget(FakeBudget):
    def __init__(self, failures=2):
        super().__init__()
        self.failures = failures

    def acquire(self, host, source, context=None, max_wait=125):
        if self.failures:
            self.failures -= 1
            raise sqlite3.OperationalError('database is locked')
        return super().acquire(host, source, context, max_wait)


class LockContentionTest(unittest.TestCase):
    def test_gateway_retries_a_locked_budget_instead_of_dropping_the_tunnel(self):
        gw = gateway.MeteredGateway(Path('.'), ['example.test'], Path('.tmp-gw'),
                                    budget=FlakyBudget(2))
        self.assertIsNotNone(gw.acquire('example.test', 'crawler-gateway-tunnel'))

    def test_handler_answers_429_when_the_budget_stays_locked(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw = gateway.MeteredGateway(Path(tmp), ['127.0.0.1:9'], Path(tmp),
                                        budget=FakeBudget()).start()
            try:
                with patch.object(gw, 'acquire',
                                  side_effect=sqlite3.OperationalError('locked')):
                    sock = socket.socket()
                    sock.settimeout(10)
                    try:
                        sock.connect(('127.0.0.1',
                                      int(gw.proxy_url.rsplit(':', 1)[1])))
                        sock.sendall(b'CONNECT 127.0.0.1:9 HTTP/1.1\r\n\r\n')
                        data = sock.recv(4096)
                    finally:
                        sock.close()
            finally:
                gw.close()
        self.assertIn(b'429', data.split(b'\r\n', 1)[0])


class GateDiagnosticTest(unittest.TestCase):
    def test_missing_binary_is_named_inside_the_gate_message(self):
        with patch.object(_shell, 'which', return_value=None), \
                patch.object(_shell.subprocess, 'run') as spawn:
            result = _shell.run(['katana', '-u', 'https://example.test/'])
        self.assertEqual(result.returncode, 126)
        self.assertIn('BUDGET BLOCKED', result.stderr)
        self.assertIn('not on PATH', result.stderr)
        spawn.assert_not_called()

    def test_installed_binary_gets_no_missing_note(self):
        with patch.object(_shell, 'which', return_value='/fake/bin/katana'), \
                patch.object(_shell.subprocess, 'run') as spawn:
            result = _shell.run(['katana', '-u', 'https://example.test/'])
        self.assertEqual(result.returncode, 126)
        self.assertNotIn('not on PATH', result.stderr)
        spawn.assert_not_called()


class _Declared:
    """Declare the gateway a run started, the way crawler.run does.

    The gate requires this for a crawler: admitting "some loopback listener"
    would be a hole, so a transport-proof command is only accepted when the run
    names the gateway it actually started.
    """

    def __init__(self, url: str):
        self.url = url
        self.token = None

    def __enter__(self):
        from app import runtime
        self.token = runtime.current.set({'gateway_proxy': self.url})
        return self

    def __exit__(self, *exc):
        from app import runtime
        runtime.current.reset(self.token)
        return False


class KatanaProfileTest(unittest.TestCase):
    def profile_cmd(self, proxy='http://127.0.0.1:9000', **overrides):
        cmd = ['katana', '-u', 'https://example.test/', '-d', '2', '-silent',
               '-dr', '-cs', r'^https?://example\.test/', '-rl', '5', '-c', '2',
               '-proxy', proxy]
        for flag in overrides.get('drop', ()):
            index = cmd.index(flag)
            if flag == '-dr':
                del cmd[index]
            else:
                del cmd[index:index + 2]
        if overrides.get('headless'):
            cmd.append('-hl')
        return cmd

    def test_a_crawler_is_admitted_by_its_transport_not_by_a_note(self):
        # The old rule demanded a live-acceptance note here, which could only be
        # earned by a run whose traffic had already gone through this gateway —
        # a closed circle that blocked every crawler (measured 2026-10-31). A
        # crawler claims no verdict, so the transport is the proof.
        with patch.object(adapters, 'live_verified', return_value=False), \
                _Declared('http://127.0.0.1:9000'):
            self.assertFalse(_shell.budget_blocked(self.profile_cmd()))

    def test_an_undeclared_gateway_admits_nothing_inside_a_run(self):
        # Inside a scan the transport proof must be tied to the gateway that
        # scan started: a loopback proxy is not necessarily ours. Outside a run
        # there is no budget to tie it to, and the profile is the whole proof
        # (that is the contract the httpx/hakrawler tests assert).
        from app import runtime
        token = runtime.current.set({'project': None})
        try:
            with patch.object(adapters, 'live_verified', return_value=False):
                self.assertTrue(_shell.budget_blocked(self.profile_cmd()))
        finally:
            runtime.current.reset(token)

    def test_without_the_gateway_there_is_no_proxy_flag_and_no_admission(self):
        # Fail-closed: the crawler builds -proxy only from a running gateway, so
        # its absence removes the flag and the profile stops matching.
        with patch.object(adapters, 'live_verified', return_value=False):
            cmd = [t for t in self.profile_cmd() if t != '-proxy']
            cmd.remove('http://127.0.0.1:9000')
            self.assertTrue(_shell.budget_blocked(cmd))

    def test_a_declared_gateway_must_be_the_one_the_command_uses(self):
        # A loopback proxy is not necessarily OUR gateway: another local
        # listener would satisfy the regex while bypassing scope and budget.
        with _Declared('http://127.0.0.1:9000'):
            self.assertFalse(_shell.budget_blocked(self.profile_cmd()))
            self.assertTrue(_shell.budget_blocked(
                self.profile_cmd(proxy='http://127.0.0.1:9001')))

    def test_loopback_gateway_with_acceptance_is_admitted(self):
        with patch.object(adapters, 'live_verified', return_value=True), \
                _Declared('http://127.0.0.1:9000'):
            self.assertFalse(_shell.budget_blocked(self.profile_cmd()))

    def test_non_loopback_proxy_is_never_a_metered_transport(self):
        with patch.object(adapters, 'live_verified', return_value=True):
            for proxy in ('http://10.0.0.5:8080', 'http://127.0.0.1',
                          'socks5://127.0.0.1:9000', 'http://127.0.0.1.evil:80'):
                self.assertTrue(_shell.budget_blocked(self.profile_cmd(proxy=proxy)), proxy)

    def test_missing_scope_rate_or_redirect_flag_is_blocked(self):
        with patch.object(adapters, 'live_verified', return_value=True):
            for flag in ('-rl', '-cs', '-dr', '-proxy'):
                self.assertTrue(_shell.budget_blocked(self.profile_cmd(drop=(flag,))), flag)

    def test_headless_is_never_admitted(self):
        with patch.object(adapters, 'live_verified', return_value=True):
            self.assertTrue(_shell.budget_blocked(self.profile_cmd(headless=True)))


class HakrawlerProfileTest(unittest.TestCase):
    """The same rule for the crawler whose transport is the environment."""

    def env(self, proxy='http://127.0.0.1:9000'):
        return {k: proxy for k in ('HTTP_PROXY', 'HTTPS_PROXY',
                                   'http_proxy', 'https_proxy')}

    CMD = ['hakrawler', '-d', '2', '-dr', '-t', '2']

    def test_environment_proxy_to_the_gateway_is_admitted(self):
        with patch.object(adapters, 'live_verified', return_value=False), \
                _Declared('http://127.0.0.1:9000'):
            self.assertFalse(_shell.budget_blocked(self.CMD, self.env()))

    def test_without_the_environment_proxy_it_stays_blocked(self):
        with patch.object(adapters, 'live_verified', return_value=False):
            self.assertTrue(_shell.budget_blocked(self.CMD, None))

    def test_one_non_loopback_variable_is_enough_to_block(self):
        env = self.env()
        env['http_proxy'] = 'http://10.0.0.5:8080'
        with patch.object(adapters, 'live_verified', return_value=False):
            self.assertTrue(_shell.budget_blocked(self.CMD, env))


class DetectionToolAdmissionTest(unittest.TestCase):
    """A profile that declares its transport is admitted by that transport."""

    SQLMAP = ['sqlmap', '-u', 'https://example.test/?id=1', '-p', 'id',
              '--batch', '--level=3', '--risk=2', '--threads=1',
              '--proxy', 'http://127.0.0.1:9000']

    def test_bounded_detection_with_the_loopback_gateway_is_admitted(self):
        self.assertFalse(_shell.budget_blocked(self.SQLMAP))

    def test_without_the_gateway_it_stays_blocked(self):
        self.assertTrue(_shell.budget_blocked(self.SQLMAP[:-2]))

    def test_a_foreign_proxy_is_not_a_metered_transport(self):
        self.assertTrue(_shell.budget_blocked(
            self.SQLMAP[:-1] + ['http://10.0.0.5:8080']))

    def test_an_unbounded_depth_is_blocked_even_with_a_gateway(self):
        base = [t for t in self.SQLMAP
                if not t.startswith(('--level=', '--risk='))]
        for extra in (['--level=6', '--risk=2'], ['--level=3', '--risk=3']):
            self.assertTrue(_shell.budget_blocked(
                base + extra + ['--proxy', 'http://127.0.0.1:9000']), extra)


if __name__ == '__main__':
    unittest.main()


class EngineSilenceTests(unittest.TestCase):
    """An engine that contributes nothing must say why."""

    def _run(self, results):
        from app import runtime
        from app.collectors import crawler
        from app.collectors._shell import ShellResult
        from pathlib import Path
        token = runtime.outcome.set([])
        try:
            with patch.object(_shell, 'run', side_effect=results):
                out = crawler._external('hakrawler', 'example.test',
                                        type('P', (), {'project_dir': Path('.'),
                                                       'name': 'x'})(),
                                        Path('.'), proxy='http://127.0.0.1:9000')
            return out, list(runtime.outcome.get())
        finally:
            runtime.outcome.reset(token)

    def test_a_failed_engine_reports_its_exit_code(self):
        from app.collectors._shell import ShellResult
        out, reasons = self._run([
            ShellResult(0, 'Usage: hakrawler -d -dr -t', ''),   # help probe
            ShellResult(1, '', 'flag provided but not defined'),  # the crawl
        ])
        self.assertIsNone(out)
        self.assertTrue(any('hakrawler' in r[1] and 'exited 1' in r[1]
                            for r in reasons), reasons)

    def test_output_we_cannot_use_is_reported_as_such(self):
        # Not "returned nothing" — it printed lines and every one was rejected.
        from app.collectors._shell import ShellResult
        out, reasons = self._run([
            ShellResult(0, 'Usage: hakrawler -d -dr -t', ''),
            ShellResult(0, 'not-a-url\nrelative/path\n', ''),
        ])
        self.assertEqual(out, [])
        self.assertTrue(any('none usable' in r[1] for r in reasons), reasons)

    def test_empty_stdout_with_stderr_names_the_message(self):
        from app.collectors._shell import ShellResult
        out, reasons = self._run([
            ShellResult(0, 'Usage: hakrawler -d -dr -t', ''),
            ShellResult(0, '', 'proxyconnect tcp: dial tcp 127.0.0.1:9: refused'),
        ])
        self.assertEqual(out, [])
        self.assertTrue(any('proxyconnect' in r[1] for r in reasons), reasons)

    def test_total_silence_is_reported_as_such(self):
        from app.collectors._shell import ShellResult
        out, reasons = self._run([
            ShellResult(0, 'Usage: hakrawler -d -dr -t', ''),
            ShellResult(0, '', ''),
        ])
        self.assertEqual(out, [])
        self.assertTrue(any('produced nothing at all' in r[1] for r in reasons),
                        reasons)

    def test_a_help_page_without_the_redirect_flag_says_so(self):
        from app.collectors._shell import ShellResult
        out, reasons = self._run([ShellResult(0, 'Usage: hakrawler -d -t', '')])
        self.assertIsNone(out)
        self.assertTrue(any('lacks -dr' in r[1] for r in reasons), reasons)


class ProjectLockWaitTests(ProjectCase):
    """A scan that cannot get the lock must say so, not sit at 'starting'."""

    def test_the_wait_is_bounded_and_explained(self):
        import time
        from app.runtime import ProjectLock
        first = ProjectLock(self.root)
        second = ProjectLock(self.root, wait_seconds=0.3)
        with first:
            started = time.monotonic()
            with self.assertRaises(RuntimeError) as ctx:
                with second:
                    pass
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 5.0, 'the wait must be bounded')
        self.assertIn('project is busy', str(ctx.exception))

    def test_the_same_lock_stays_reentrant(self):
        from app.runtime import ProjectLock
        lock = ProjectLock(self.root, wait_seconds=0.3)
        with lock:
            with lock:
                pass


class OutcomeChannelTests(ProjectCase):
    """mark_outcome reaches the scan's warning list — pin it.

    A published diagnosis claimed this channel was dead because nothing calls
    outcome.set() by that name; scan.py aliases it as collector_state. The
    warnings the scan already shows ('tool exited 126: BUDGET BLOCKED') are
    produced here, so the channel demonstrably works and must stay wired.
    """

    def test_a_missing_binary_lands_in_the_outcome_list(self):
        from app import runtime
        token = runtime.outcome.set([])
        try:
            result = _shell.run(['definitely-not-a-binary-udjat'], timeout=5)
            messages = list(runtime.outcome.get())
        finally:
            runtime.outcome.reset(token)
        # Either 127 (not installed) or 126 (the gate refuses an unknown
        # binary first); both paths call mark_outcome, which is the point.
        self.assertIn(result.returncode, (126, 127))
        self.assertTrue(messages, 'mark_outcome must reach the scan list')
        self.assertTrue(any(m[0] == 'partial' for m in messages), messages)

    def test_the_scan_wrapper_sets_the_sink_before_running_a_collector(self):
        # The wiring itself, not a mock of it: scan._one sets the ContextVar to
        # the list it later reports as `warnings`.
        import inspect
        from app import scan
        source = inspect.getsource(scan)
        self.assertIn('collector_state.set(messages)', source)
        self.assertIn('collector_outcomes[cname] = messages', source)
