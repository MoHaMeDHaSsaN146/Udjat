"""Port-qualified projects must not be probed on the default ports.

Measured on demo.example.test:8080: tech_fingerprint and js_analysis both
guessed https://host and http://host, got ConnectionRefused, and recorded
zero — while the target was serving fine on 8080. These tests pin the three
halves of the fix: the collectors use the project's recorded origin, the
katana tier carries the metered gateway proxy, and httpx is admissible only
through that same gateway (with the operator acceptance still required).
"""

from __future__ import annotations

import http.server
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import db, runtime, scope  # noqa: E402
from app.collectors import _shell, js_analysis, live_hosts, tech_fingerprint  # noqa: E402
from app.collectors._shell import ShellResult  # noqa: E402
from app.models import Project  # noqa: E402


class PortAwareTechTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_httpx_targets_keep_the_port_and_use_gateway(self):
        captured: dict = {}

        def fake_run(cmd, timeout=0):
            captured["cmd"] = cmd
            captured["file"] = Path(cmd[cmd.index("-l") + 1]).read_text(encoding="utf-8")
            return ShellResult(
                0,
                '{"input": "http://demo.example.test:8080/", "tech": ["Apache Tomcat"]}',
                "", False)

        with patch.object(tech_fingerprint._shell, "run", side_effect=fake_run):
            out = tech_fingerprint._via_httpx_td(
                ["http://demo.example.test:8080/"], self.root,
                "http://127.0.0.1:9000")
        self.assertIn("demo.example.test:8080", captured["file"])
        self.assertIn("-http-proxy", captured["cmd"])
        self.assertEqual(out, {"demo.example.test": ["Apache Tomcat"]})
        # The exact command the collector builds must satisfy the bounded
        # httpx profile once the operator acceptance exists.
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertFalse(_shell.budget_blocked(captured["cmd"]))

    def test_probe_prefers_the_project_origin(self):
        calls = []

        class Response:
            headers = {"Server": "Apache-Coyote/1.1"}

            def read(self, size):
                return b"<html>ok</html>"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_open(request, timeout=0):
            calls.append(request.full_url)
            return Response()

        with patch.object(tech_fingerprint, "target_urlopen", side_effect=fake_open):
            headers, body, cookies = tech_fingerprint._probe(
                "demo.example.test", "http://demo.example.test:8080")
        self.assertEqual(calls, ["http://demo.example.test:8080/"])
        self.assertEqual(headers["server"], "Apache-Coyote/1.1")
        self.assertEqual(body, "<html>ok</html>")

    def test_probe_keeps_scheme_probing_without_a_base(self):
        calls = []

        class Response:
            headers = {"Server": "nginx"}

            def read(self, size):
                return b"ok"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_open(request, timeout=0):
            calls.append(request.full_url)
            return Response()

        with patch.object(tech_fingerprint, "target_urlopen", side_effect=fake_open):
            tech_fingerprint._probe("example.test", "")
        self.assertEqual(calls, ["https://example.test"])

    def test_probe_does_not_fall_back_to_ports_80_or_443(self):
        calls = []

        def fake_open(request, timeout=0):
            calls.append(request.full_url)
            raise OSError("origin down")

        with patch.object(tech_fingerprint, "target_urlopen", side_effect=fake_open):
            with self.assertRaises(OSError):
                tech_fingerprint._probe(
                    "example.test", "http://example.test:3000")
        self.assertEqual(calls, ["http://example.test:3000/"])


class PortAwareJsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_base_for_uses_the_recorded_origin_without_probing(self):
        with patch.object(js_analysis, "_fetch",
                          side_effect=AssertionError("must not probe")):
            base = js_analysis._base_for(
                "demo.example.test", {}, "http://demo.example.test:8080")
        self.assertEqual(base, "http://demo.example.test:8080")

    def test_katana_command_carries_proxy_and_disable_redirects(self):
        help_out = ShellResult(0, "flags: -jc -kf -fx -silent -d -rl -cs", "", False)
        crawl = ShellResult(0, "", "", False)
        commands = []

        def fake_run(cmd, timeout=0):
            commands.append(cmd)
            return help_out if cmd[1:2] == ["-h"] else crawl

        project = types.SimpleNamespace(project_dir=self.root)
        with patch.object(js_analysis._shell, "run", side_effect=fake_run):
            js_analysis._via_katana(
                project, "demo.example.test",
                [("demo.example.test", "http://demo.example.test:8080")],
                "http://127.0.0.1:9000")
        crawl_cmd = commands[1]
        self.assertIn("-proxy", crawl_cmd)
        self.assertEqual(crawl_cmd[crawl_cmd.index("-proxy") + 1],
                         "http://127.0.0.1:9000")
        self.assertIn("-dr", crawl_cmd)
        # -kf takes a value; without it katana reads the next flag as that
        # value and exits 2 (its stderr is empty, so the warning is opaque).
        self.assertEqual(crawl_cmd[crawl_cmd.index("-kf") + 1], "all")
        self.assertIn("-fx", crawl_cmd)
        # The exact command the js tier builds must satisfy the bounded
        # katana profile (the crawler already uses the same shape).
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertFalse(_shell.budget_blocked(crawl_cmd))


class _FixtureServer:
    """Tiny origin on a non-default port, with a distinctive Server banner."""

    def __init__(self, body: str):
        payload = body.encode()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(200)
                self.send_header('Server', 'udjat-fixture/1.0')
                self.send_header('Content-Type', 'text/html')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                return

        self.server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.thread.join(2)
        self.server.server_close()


class RunUsesProjectOriginTest(unittest.TestCase):
    """End-to-end: a project on :port is fetched on :port, not on 80/443."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.budget = patch('app.budget.store_path',
                            return_value=self.root / 'budget.sqlite3')
        self.budget.start()
        self.addCleanup(self.budget.stop)

    def _project(self, port):
        project = Project('fixture', '127.0.0.1', self.root,
                          self.root / 'project.db', self.root / '.scope')
        db.init_project_db(project.db_path)
        scope.write_scope(self.root, ['=127.0.0.1'])
        db.set_meta(project.db_path, 'base_url', f'http://127.0.0.1:{port}')
        sid = db.create_scan(project.db_path)
        db.upsert_host(project.db_path, '127.0.0.1', '127.0.0.1', sid)
        return project

    def test_httpx_targets_keep_the_project_port(self):
        captured = {}

        def fake_run(cmd, timeout=0):
            captured["file"] = Path(cmd[cmd.index("-l") + 1]).read_text(
                encoding="utf-8")
            return ShellResult(
                0,
                '{"input": "http://demo.example.test:8080/", '
                '"host": "demo.example.test", "status_code": 200, '
                '"title": "ok"}',
                "", False)

        with patch.object(live_hosts._shell, "run", side_effect=fake_run):
            findings = live_hosts._via_httpx(
                ["demo.example.test"], self.root,
                base_url="http://demo.example.test:8080")
        self.assertIn("http://demo.example.test:8080/", captured["file"])
        self.assertTrue(any(f.kind == "live_host" for f in findings))

    def test_scope_accepts_bare_host_for_declared_origin(self):
        project = self._project(3000)
        with runtime.run_context(
                project, scope_lines=["http://127.0.0.1:3000"]):
            scope.check_or_raise("127.0.0.1", self.root)

    def test_urlopen_uses_declared_origin_for_default_port(self):
        origin = _FixtureServer('<html>ok</html>')
        self.addCleanup(origin.close)
        project = self._project(origin.port)
        with runtime.run_context(
                project, scope_lines=[f"http://127.0.0.1:{origin.port}"]):
            with scope.urlopen("http://127.0.0.1/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)

    def test_live_hosts_keeps_root_host_under_url_scope(self):
        project = self._project(3000)
        captured = {}

        def fake_via(hosts, workdir, proxy=None, base_url=""):
            captured["hosts"] = hosts
            captured["base_url"] = base_url
            return []

        with patch.object(live_hosts, "_via_httpx", side_effect=fake_via), \
                runtime.run_context(
                    project, scope_lines=["http://127.0.0.1:3000"]):
            live_hosts.run(project, self.root)
        self.assertEqual(captured["hosts"], ["127.0.0.1"])
        self.assertEqual(captured["base_url"], "http://127.0.0.1:3000")

    def test_tech_probes_the_project_port(self):
        origin = _FixtureServer('<html>ok</html>')
        self.addCleanup(origin.close)
        project = self._project(origin.port)
        with patch.object(tech_fingerprint, '_via_httpx_td', return_value=None), \
                runtime.run_context(project, scope_lines=['=127.0.0.1']):
            findings = tech_fingerprint.run(project, self.root)
        self.assertIn('udjat-fixture/1.0', {f.value for f in findings})

    def test_httpx_empty_output_is_not_a_done_scan(self):
        with patch.object(live_hosts._shell, "run",
                          return_value=ShellResult(0, "", "", False)):
            out = live_hosts._via_httpx(
                ["demo.example.test"], self.root,
                base_url="http://demo.example.test:8080")
        self.assertIsNone(out)

    def test_python_fallback_uses_the_project_port(self):
        calls = []

        def fake_fetch(url):
            calls.append(url)
            return 200, "udjat-fixture/1.0", "ok", {}

        with patch.object(live_hosts, "_fetch", side_effect=fake_fetch):
            findings = live_hosts._via_python(
                ["127.0.0.1"], "http://127.0.0.1:3000")
        self.assertEqual(calls, ["http://127.0.0.1:3000"])
        self.assertTrue(any(f.kind == "live_host" for f in findings))

    def test_python_fallback_does_not_probe_default_ports(self):
        calls = []

        def fake_fetch(url):
            calls.append(url)
            raise OSError("origin down")

        with patch.object(live_hosts, "_fetch", side_effect=fake_fetch):
            findings = live_hosts._via_python(
                ["127.0.0.1"], "http://127.0.0.1:3000")
        self.assertEqual(calls, ["http://127.0.0.1:3000"])
        self.assertEqual(findings, [])

    def test_js_analysis_seeds_the_project_port(self):
        origin = _FixtureServer('<script>fetch("/api/v1/users")</script>')
        self.addCleanup(origin.close)
        project = self._project(origin.port)
        with patch.object(js_analysis, '_via_katana', return_value=None), \
                runtime.run_context(project, scope_lines=['=127.0.0.1']):
            findings = js_analysis.run(project, self.root)
        self.assertTrue(any(f.kind == 'endpoint' and f.endpoint_path == '/api/v1/users'
                            for f in findings))


class HttpxProfileTest(unittest.TestCase):
    def profile_cmd(self, proxy="http://127.0.0.1:9000", drop=()):
        cmd = ["httpx", "-l", "targets.txt", "-silent", "-json", "-td",
               "-http-proxy", proxy, "-rl", "5"]
        for flag in drop:
            index = cmd.index(flag)
            del cmd[index:index + 2]
        return cmd

    def test_acceptance_and_loopback_gateway_admit_the_bounded_command(self):
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertFalse(_shell.budget_blocked(self.profile_cmd()))

    def test_without_acceptance_the_transport_still_admits(self):
        # httpx has no verdict to accept; only the metered transport is required.
        with patch.object(_shell.adapters, "live_verified", return_value=False):
            self.assertFalse(_shell.budget_blocked(self.profile_cmd()))

    def test_non_loopback_proxy_is_not_a_metered_transport(self):
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            for proxy in ("http://10.0.0.5:8080", "http://127.0.0.1",
                          "socks5://127.0.0.1:9000", "http://127.0.0.1.evil:80"):
                self.assertTrue(
                    _shell.budget_blocked(self.profile_cmd(proxy=proxy)), proxy)

    def test_missing_transport_or_tech_flag_is_blocked(self):
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            for flag in ("-http-proxy", "-rl", "-td", "-json"):
                self.assertTrue(
                    _shell.budget_blocked(self.profile_cmd(drop=(flag,))), flag)


if __name__ == "__main__":
    unittest.main()
