"""Phase 14 detection-depth tests: one class per sub-section, offline fixtures only.

No remote targets, no engagement databases, no external binaries — every
external tool is simulated via mocks, and live proofs use loopback HTTP
servers. Positive + negative controls per AGENTS.md Phase 14 verification.
"""
import base64
import json
import os
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

os.environ["UDJAT_DISABLE_SCHEDULER"] = "1"

from test_regressions import ProjectCase
from app import db, runtime, scan
from app.collectors import js_analysis, _jsparse
from app.collectors._shell import ShellResult
from app.models import Finding


def _missing(tool="katana"):
    return ShellResult(127, "", "missing", missing_binary=tool)


class Test141JSEndpoints(ProjectCase):
    """14.1: JS refs become endpoints; source maps; katana tier; secrets; CORS creds."""

    def _serve(self, routes):
        port_holder = {}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body, ctype, extra = routes.get(self.path, ("", "text/html", {}))
                data = body.encode()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for key, value in extra.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port_holder["port"] = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), thread.join(2), server.server_close()))
        return port_holder["port"]

    def setUp(self):
        super().setUp()
        from app import scope
        scope.write_scope(self.root, ["=127.0.0.1"])

    def _run_js(self, routes):
        from app.models import Project
        port = self._serve(routes)
        base = f"http://127.0.0.1:{port}"
        project = Project("fixture141", "127.0.0.1", self.root,
                          self.root / "project.db", self.root / ".scope")
        sid = db.create_scan(project.db_path)
        db.upsert_host(project.db_path, "127.0.0.1", "127.0.0.1", sid)
        with runtime.run_context(project, scope_lines=["=127.0.0.1"]), \
                patch.object(js_analysis, "_base_for", return_value=base), \
                patch.object(js_analysis, "_via_katana", return_value=None):
            return js_analysis.run(project, self.root)

    def test_relative_js_ref_becomes_endpoint(self):
        routes = {"/": ('<script>fetch("/api/v1/users")</script>', "text/html", {})}
        findings = self._run_js(routes)
        eps = [f for f in findings if f.kind == "endpoint"]
        self.assertTrue(any(f.endpoint_path == "/api/v1/users"
                            and f.endpoint_source == "js_analysis" for f in eps))

    def test_angular_json_login_endpoint_keeps_method_and_fields(self):
        routes = {"/": ('<script>this.http.post("/rest/user/login", '
                        '{email: user, password: pass});</script>',
                        "text/html", {})}
        findings = self._run_js(routes)
        login = next(f for f in findings if f.kind == "endpoint"
                     and f.endpoint_path == "/rest/user/login")
        self.assertEqual(login.endpoint_method, "POST")
        raw = json.loads(login.raw_json)
        self.assertEqual(raw["body_fields"], ["email", "password"])
        self.assertEqual(raw["body_format"], "json")

    def test_navigation_link_is_not_an_endpoint(self):
        routes = {"/": ('<a href="/about">about</a>', "text/html", {})}
        findings = self._run_js(routes)
        self.assertFalse([f for f in findings if f.kind == "endpoint"])

    def test_offdomain_ref_never_becomes_endpoint(self):
        routes = {"/": ('<script>fetch("https://foreign.test/api")</script>', "text/html", {})}
        findings = self._run_js(routes)
        self.assertFalse([f for f in findings if f.kind == "endpoint"])
        self.assertTrue(any(f.kind == "external_ref" for f in findings))

    def test_sourcemap_paths_become_endpoints(self):
        routes = {
            "/": ('<script src="/app.js"></script>', "text/html", {}),
            "/app.js": ('fetch("/js-api");\n//# sourceMappingURL=app.js.map',
                        "application/javascript", {}),
            "/app.js.map": (json.dumps({"sources": ["webpack://app/src/views/admin.js",
                                                     "/static/secret-config.js"]}),
                            "application/json", {}),
        }
        findings = self._run_js(routes)
        self.assertTrue(any(f.kind == "js_sourcemap" for f in findings))
        paths = {f.endpoint_path for f in findings if f.kind == "endpoint"}
        self.assertIn("/src/views/admin.js", paths)
        self.assertIn("/static/secret-config.js", paths)

    def test_malformed_sourcemap_is_safe(self):
        routes = {
            "/": ('<script src="/app.js"></script>', "text/html", {}),
            "/app.js": ("var a=1;\n//# sourceMappingURL=app.js.map",
                        "application/javascript", {}),
            "/app.js.map": ("not json{{", "application/json", {}),
        }
        findings = self._run_js(routes)
        self.assertFalse([f for f in findings if f.kind == "js_sourcemap"])

    def test_sourcemap_url_helpers(self):
        self.assertEqual(js_analysis._sourcemap_url("x\n//# sourceMappingURL=a.map",
                                                    "http://h/app.js"),
                         "http://h/a.map")
        self.assertEqual(js_analysis._sourcemap_url("var a=1;", "http://h/app.js?v=2"),
                         "http://h/app.js.map")
        self.assertIsNone(js_analysis._sourcemap_url("var a=1;", "http://h/page"))
        self.assertIsNone(js_analysis._sourcemap_paths("{{bad", "http://h/a.map"))
        self.assertEqual(js_analysis._sourcemap_paths('{"sources":[]}', "http://h/a.map"), [])

    def test_katana_missing_means_none(self):
        with patch.object(js_analysis._shell, "run", return_value=_missing()):
            self.assertIsNone(js_analysis._via_katana(self.project, "127.0.0.1",
                                                      [("127.0.0.1", "http://127.0.0.1/")]))

    def test_katana_flag_drift_means_none(self):
        help_out = ShellResult(0, "katana with only two of the trio", "", None)
        with patch.object(js_analysis._shell, "run", return_value=help_out):
            self.assertIsNone(js_analysis._via_katana(self.project, "127.0.0.1",
                                                      [("127.0.0.1", "http://127.0.0.1/")]))

    def test_katana_output_filtered_by_scope(self):
        help_out = ShellResult(0, "flags: -jc -kf -fx -silent -d -rl -cs", "", None)
        crawl = ShellResult(0, "http://127.0.0.1:9/a\nhttps://evil.test/b\nnotaurl\n", "", None)
        with runtime.run_context(self.project, scope_lines=["=127.0.0.1"]), \
                patch.object(js_analysis._shell, "run", side_effect=[help_out, crawl]):
            out = js_analysis._via_katana(self.project, "127.0.0.1",
                                          [("127.0.0.1", "http://127.0.0.1:9")])
        self.assertEqual(out, [("127.0.0.1", "http://127.0.0.1:9/a")])

    def test_new_secret_formats(self):
        body = " ".join([
            'aws_secret_access_key = "' + "A" * 40 + '"',
            '"type": "service_account", "project_id": "demo-project"',
            "SG." + "C" * 22,
            "AC" + "f" * 32,
            "M" + "QWERTYUIOPASDFGHJKLZXCQ" + ".QWERTY." + "QWERTYUIOPASDFGHJKLZXCVBNM1",
            "110201543:AA" + "B" * 33,
            "sk-" + "D" * 20,
            "npm_" + "E" * 36,
        ])
        labels = {s.label for s in _jsparse.extract_secrets(body)}
        for expected in ("aws_secret_key", "gcp_service_account", "sendgrid_key",
                         "twilio_sid", "discord_token", "telegram_token",
                         "openai_key", "npm_token"):
            self.assertIn(expected, labels)

    def test_secret_placeholders_still_dropped(self):
        self.assertEqual(_jsparse.extract_secrets("SG.test key"), [])
        self.assertEqual(_jsparse.extract_secrets('aws_secret_access_key = "test-key-12345-xxx"'), [])

    def test_cors_credentials_wildcard(self):
        routes = {"/": ("hi", "text/html", {"Access-Control-Allow-Origin": "*",
                                            "Access-Control-Allow-Credentials": "true"})}
        findings = self._run_js(routes)
        self.assertTrue(any(f.kind == "cors_credentialed_wildcard"
                            and f.category == "CONFIG" for f in findings))

    def test_cors_star_without_credentials_not_flagged(self):
        routes = {"/": ("hi", "text/html", {"Access-Control-Allow-Origin": "*"})}
        findings = self._run_js(routes)
        self.assertFalse([f for f in findings if f.kind == "cors_credentialed_wildcard"])
        self.assertTrue(any(f.kind == "cors_policy" for f in findings))

    def test_js_endpoint_merges_with_crawler_source(self):
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, "127.0.0.1", "127.0.0.1", sid)
        db.add_endpoint(self.project.db_path, hid, "/api/v1/users", sid, source="crawler")
        scan._persist(self.project, sid, [Finding(
            hostname="127.0.0.1", category="INFO", kind="endpoint",
            value="127.0.0.1/api/v1/users", endpoint_path="/api/v1/users",
            endpoint_source="js_analysis")])
        rows = db.list_endpoints(self.project.db_path)
        self.assertEqual(len(rows), 1)
        self.assertIn("crawler", rows[0]["source"])
        self.assertIn("js_analysis", rows[0]["source"])


class Test142InpvalChecks(ProjectCase):
    """14.2: loud INPVAL checks — caps in code, second confirmation, safe runner."""

    FIVE = ("sqlmap-injection-probe", "dalfox-xss-probe", "ssti-probe",
            "command-injection-probe", "http-smuggling-probe")

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/s",
                "category": "INPVAL", "kind": "endpoint",
                "value": "example.test/s", "raw_json": "{}"}

    def _match(self, playbook_id, status="suggested"):
        from app import checks as _c
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, "example.test", "example.test", sid)
        fid = db.add_finding(self.project.db_path, sid, hid, None,
                             "INPVAL", "endpoint", "example.test/s", "{}")
        return db.add_match(self.project.db_path, fid, playbook_id, status)

    def test_second_confirmation_on_all_five(self):
        from app import checks
        for pid in self.FIVE:
            self.assertTrue(checks.needs_second_confirmation(pid), pid)
            self.assertTrue(checks.needs_input(pid), pid)
            self.assertIn(pid, checks.CHECK_FUNCS)
            self.assertTrue(checks.is_automated(pid), pid)

    def test_run_check_refuses_without_confirm(self):
        from app import checks
        mid = self._match("sqlmap-injection-probe")
        with runtime.run_context(self.project):
            result = checks.run_check(self.project, mid, "sqlmap-injection-probe",
                                      self._finding(),
                                      {"url": "http://example.test/s", "param": "id"},
                                      "tester")
        self.assertEqual(result.verdict, "error")
        self.assertIn("second confirmation", result.summary)

    def test_sqlmap_detection_only_flags_and_caps(self):
        from app import checks
        from app.collectors import _shell
        cmds = []

        def fake_run(cmd, timeout=None, **kwargs):
            cmds.append((list(cmd), timeout))
            if "--smart" in cmd:
                return ShellResult(0, "[INFO] heuristic (basic) test shows that "
                                      "GET parameter 'id' might be injectable", "", None)
            return ShellResult(0, "Parameter 'id' is 'Generic UNION' injectable", "", None)

        mid = self._match("sqlmap-injection-probe")
        with runtime.run_context(self.project), \
                patch.object(_shell, "run", side_effect=fake_run), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            result = checks.run_check(
                self.project, mid, "sqlmap-injection-probe", self._finding(),
                {"url": "http://example.test/s?id=1", "param": "id", "confirm": "on"},
                "tester")
        self.assertEqual(result.verdict, "confirmed")
        smart_cmd, smart_cap = cmds[0]
        deep_cmd, deep_cap = cmds[1]
        self.assertIn("--smart", smart_cmd)
        self.assertEqual(smart_cap, checks.SQLMAP_SMART_TIMEOUT)
        for flag in ("--batch", "--level=3", "--risk=2", "--technique=BEU",
                     "--flush-session"):
            self.assertIn(flag, deep_cmd)
        self.assertEqual(deep_cap, checks.SQLMAP_TIMEOUT)
        self.assertNotIn("--dump", " ".join(deep_cmd))
        self.assertNotIn("--risk=3", " ".join(deep_cmd))

    def test_sqlmap_refuses_risk_3_before_running_the_binary(self):
        from app import checks
        from app.collectors import _shell
        with runtime.run_context(self.project):
            with patch.object(_shell, "run") as run:
                result = checks.check_sqlmap_injection(
                    self._finding(),
                    {"url": "http://example.test/s?id=1", "param": "id",
                     "confirm": "on", "risk": "3"},
                    self.project)
        self.assertEqual(result.verdict, "error")
        self.assertIn("risk 3", result.summary)
        run.assert_not_called()

    def test_sqlmap_negative_and_missing_and_timeout(self):
        from app import checks
        from app.collectors import _shell
        base = {"url": "http://example.test/s?id=1", "param": "id", "confirm": "on"}
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            with patch.object(_shell, "run",
                              return_value=ShellResult(0, "all tested parameters do not "
                                                           "appear to be injectable", "", None)):
                self.assertEqual(checks.check_sqlmap_injection(
                    self._finding(), base, self.project).verdict, "not_found")
            # A-19: a missing binary now falls back to the bounded in-house
            # probe instead of dead-ending in "not installed" (the budget
            # gate can block sqlmap entirely, making this the only path).
            with patch.object(_shell, "run", return_value=_missing("sqlmap")), \
                    patch.object(checks, "_http",
                                 return_value=(200, {}, "plain page")):
                fallback = checks.check_sqlmap_injection(
                    self._finding(), base, self.project)
            self.assertEqual(fallback.verdict, "not_found")
            self.assertIn("in-house", fallback.summary)
            with patch.object(_shell, "run",
                              return_value=ShellResult(124, "", "", True)):
                self.assertEqual(checks.check_sqlmap_injection(
                    self._finding(), base, self.project).verdict, "inconclusive")

    def test_timed_out_run_keeps_a_verdict_it_already_printed(self):
        """The 300s cap is not a verdict: a proven finding survives the cap."""
        from app import checks
        from app.collectors import _shell
        base = {"url": "http://example.test/s?id=1", "param": "id",
                "confirm": "on"}
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            with patch.object(_shell, "run", return_value=ShellResult(
                    124,
                    "Parameter 'id' is 'AND boolean-based blind' injectable\n",
                    "", True)):
                confirmed = checks.check_sqlmap_injection(
                    self._finding(), base, self.project)
            self.assertEqual(confirmed.verdict, "confirmed")
            self.assertIn("cap", confirmed.evidence)
            # Absence can never be proven by an interrupted run.
            with patch.object(_shell, "run", return_value=ShellResult(
                    124, "all tested parameters do not appear to be "
                         "injectable\n", "", True)):
                self.assertEqual(checks.check_sqlmap_injection(
                    self._finding(), base, self.project).verdict, "inconclusive")

    def test_sqlmap_heuristic_warning_is_not_a_finding(self):
        """Measured 2026-11-10 on PracticeB: sqlmap's own progress line —
        "heuristic (basic) test shows that POST parameter 'login' might not be
        injectable" — contains both "parameter" and "injectable", and the
        300s cap stopped the run right there. Reading it as a positive
        confirmed a login form sqlmap never proved."""
        from app import checks
        from app.collectors import _shell
        base = {"url": "http://example.test/login.php", "param": "login",
                "confirm": "on"}
        out = ("[23:07:59] [WARNING] heuristic (basic) test shows that POST "
               "parameter 'login' might not be injectable\n")
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run",
                             return_value=ShellResult(0, out, "", None)):
            result = checks.check_sqlmap_injection(
                self._finding(), base, self.project)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertNotIn("injectable (detection", result.summary)

    def test_sqlmap_heuristic_warning_with_testing_lines_is_inconclusive(self):
        """Measured 2026-11-10 on /ba_captcha_bypass.php: the log held the
        heuristic warning AND the payload-family "testing '…'" lines, and the
        300s cap cut the run before any injection point. The stored row still
        said verdict=confirmed — the words around it must not decide."""
        from app import checks
        from app.collectors import _shell
        base = {"url": "http://example.test/ba_captcha_bypass.php",
                "param": "login", "confirm": "on"}
        out = ("[13:30:31] [WARNING] heuristic (basic) test shows that POST "
               "parameter 'login' might not be injectable\n"
               "[13:35:44] [INFO] testing 'MySQL >= 5.1 error-based - "
               "Parameter replace (EXTRACTVALUE)'\n"
               "[13:35:46] [INFO] testing 'Oracle error-based - Parameter replace'\n")
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run",
                             return_value=ShellResult(0, out, "", None)):
            result = checks.check_sqlmap_injection(
                self._finding(), base, self.project)
        self.assertEqual(result.verdict, "inconclusive")

    def test_sqlmap_escalates_only_on_a_possible_injection_signal(self):
        """Two-phase cost control (measured 2026-11-10): every suggested
        parameter used to pay the full deep cap even when it was plainly not
        injectable — 138 x 300s. The quiet `--smart` pass now runs first, and
        the deep flags are paid for only when sqlmap itself says the parameter
        "might be injectable" or the quiet pass was capped."""
        from app import checks
        from app.collectors import _shell
        base = {"url": "http://example.test/sqli_1.php", "param": "title",
                "confirm": "on"}
        quiet = ("[14:26:09] [INFO] heuristic (basic) test shows that GET "
                 "parameter 'title' might be injectable (possible DBMS: 'MySQL')\n")
        deep = ("[14:26:11] [INFO] GET parameter 'title' is 'MySQL >= 5.1 AND "
                "error-based' injectable\n")
        calls = []

        def fake(cmd, **kwargs):
            calls.append(cmd)
            return ShellResult(0, quiet if len(calls) == 1 else deep, "", None)

        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run", side_effect=fake):
            result = checks.check_sqlmap_injection(
                self._finding(), base, self.project)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)
        self.assertIn("--smart", calls[0])
        self.assertIn("--level=3", calls[1])
        self.assertNotIn("--smart", calls[1])

    def test_sqlmap_quiet_pass_is_admitted_by_the_gateway_profile(self):
        """The quiet argv must satisfy the metered-gateway profile, or the run
        is refused before sqlmap starts and silently degrades to the weaker
        in-house probe (measured 2026-11-10: the title suggestion returned
        inconclusive while the parameter was injectable). The profile pins
        depth as a range with exactly one value, so a quiet command without
        `--level`/`--risk` is not an admitted command."""
        from app import checks
        from app.collectors import _shell
        seen = []

        def fake(cmd, **kwargs):
            seen.append(list(cmd))
            return ShellResult(
                0, "[INFO] GET parameter 'title' does not seem to be injectable\n",
                "", None)

        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run", side_effect=fake):
            checks.check_sqlmap_injection(
                self._finding(),
                {"url": "http://example.test/sqli_1.php", "param": "title",
                 "confirm": "on"}, self.project)
        quiet = seen[0]
        self.assertIn("--smart", quiet)
        self.assertEqual([q for q in quiet if q.startswith("--level")], ["--level=1"])
        self.assertEqual([q for q in quiet if q.startswith("--risk")], ["--risk=1"])
        admitted = quiet + ["--proxy", "http://127.0.0.1:4444"]
        self.assertTrue(_shell._bounded_profile(admitted, {}),
                        "quiet argv is not an admitted metered command")

    def test_sqlmap_quiet_negative_does_not_pay_for_the_deep_pass(self):
        from app import checks
        from app.collectors import _shell
        base = {"url": "http://example.test/sqli_1.php", "param": "title",
                "confirm": "on"}
        calls = []

        def fake(cmd, **kwargs):
            calls.append(cmd)
            return ShellResult(
                0, "[INFO] GET parameter 'title' does not seem to be injectable\n",
                "", None)

        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run", side_effect=fake):
            result = checks.check_sqlmap_injection(
                self._finding(), base, self.project)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 1)

    def test_sqlmap_beu_miss_retries_full_default_suite(self):
        """Escalation keeps the old ladder: the deep BEU pass misses, the full
        default suite confirms. The quiet `--smart` pass is call 0 now."""
        from app import checks
        from app.collectors import _shell
        cmds = []

        def fake_run(cmd, timeout=None, **kwargs):
            cmds.append(list(cmd))
            if "--smart" in cmd:
                return ShellResult(0, "[INFO] heuristic (basic) test shows that "
                                      "GET parameter 'id' might be injectable", "", None)
            if "--technique=BEU" in cmd:
                return ShellResult(0, "all tested parameters do not appear to "
                                      "be injectable", "", None)
            return ShellResult(0, "GET parameter 'id' appears to be 'MySQL >= 5.0.12 "
                                  "AND time-based blind (query SLEEP)' injectable", "", None)

        mid = self._match("sqlmap-injection-probe")
        with runtime.run_context(self.project), \
                patch.object(_shell, "run", side_effect=fake_run), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            result = checks.run_check(
                self.project, mid, "sqlmap-injection-probe", self._finding(),
                {"url": "http://example.test/s?id=1", "param": "id", "confirm": "on"},
                "tester")
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(cmds), 3)
        self.assertIn("--smart", cmds[0])
        self.assertIn("--technique=BEU", cmds[1])
        self.assertNotIn("--technique=BEU", cmds[2])
        self.assertEqual([c for c in cmds[2] if c.startswith("--level")
                          or c.startswith("--risk")], ["--level=3", "--risk=2"])
        self.assertIn("BEU-only pass missed", result.summary)

    def test_sqlmap_both_passes_negative_stays_not_found(self):
        """Escalated, then both deep passes are negative — that is a real
        not_found, not an interrupted run."""
        from app import checks
        from app.collectors import _shell

        def fake(cmd, **kwargs):
            if "--smart" in cmd:
                return ShellResult(0, "[INFO] heuristic (basic) test shows that "
                                      "GET parameter 'id' might be injectable", "", None)
            return ShellResult(0, "all tested parameters do not appear to be "
                                  "injectable", "", None)

        with runtime.run_context(self.project), \
                patch.object(_shell, "run", side_effect=fake), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            result = checks.check_sqlmap_injection(
                self._finding(),
                {"url": "http://example.test/s", "param": "id", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("both passes negative", result.evidence)

    def test_sqlmap_flag_drift_is_inconclusive(self):
        from app import checks
        from app.collectors import _shell
        with runtime.run_context(self.project), patch.object(
                _shell, "run",
                return_value=ShellResult(2, "", "flag provided but not defined: --technique", None)), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            result = checks.check_sqlmap_injection(
                self._finding(),
                {"url": "http://example.test/s", "param": "id", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "inconclusive")

    def test_sqlmap_refuses_out_of_scope_url(self):
        from app import checks
        with runtime.run_context(self.project):
            result = checks.check_sqlmap_injection(
                self._finding(),
                {"url": "http://evil.test/s", "param": "id", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope", result.summary)

    def test_dalfox_confirmed_and_negative(self):
        from app import checks
        from app.collectors import _shell
        base = {"url": "http://example.test/s?q=1", "param": "q", "confirm": "on"}
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            with patch.object(_shell, "run",
                              return_value=ShellResult(0, "[V] param q reflected", "", None)):
                self.assertEqual(checks.check_dalfox_xss(
                    self._finding(), base, self.project).verdict, "confirmed")
            with patch.object(_shell, "run",
                              return_value=ShellResult(0, "not vulnerable", "", None)):
                self.assertEqual(checks.check_dalfox_xss(
                    self._finding(), base, self.project).verdict, "not_found")
            with patch.object(_shell, "run",
                              return_value=ShellResult(0, "XSS found 0 XSS", "", None)):
                self.assertEqual(checks.check_dalfox_xss(
                    self._finding(), base, self.project).verdict, "not_found")

    def test_dalfox_uses_xss_wordlist_with_a_payload_cap(self):
        from app import checks
        from app.collectors import _shell
        seen = []

        def fake_run(cmd, timeout=None, **kwargs):
            seen.append(list(cmd))
            return ShellResult(0, "XSS found 0 XSS", "", None)

        base = {"url": "http://example.test/s?q=1", "param": "q", "confirm": "on"}
        with runtime.run_context(self.project):
            with patch.object(checks, "fetch_form_state", return_value=({}, {})):
                with patch.object(_shell, "run", side_effect=fake_run):
                    result = checks.check_dalfox_xss(self._finding(), base, self.project)
        self.assertEqual(result.verdict, "not_found")
        self.assertTrue(seen, "dalfox was not invoked")
        self.assertTrue(any("--custom-payload" in cmd for cmd in seen))
        # `--deep-scan` tests every payload even after a finding and made the
        # live run consume the gateway cap without a verdict. The explicit
        # per-parameter cap is the bounded replacement.
        self.assertFalse(any("--deep-scan" in cmd for cmd in seen))
        self.assertTrue(any(
            cmd[i:i + 2] == ["--max-payloads-per-param", "80"]
            for cmd in seen for i in range(len(cmd) - 1)))

    def test_ssti_confirmed_with_request_cap(self):
        from urllib.parse import unquote
        from app import checks
        calls = []

        def fake_http(method, url, headers=None, body=None, timeout=None):
            calls.append((method, url, body))
            text = unquote((body or b"").decode() + url)
            if "7*7" in text and "UdjatProbe" not in text:
                return 200, {}, "rendered 49 here"
            if "UdjatProbe7" in text:
                return 200, {}, "echo UdjatProbe7 ok"
            return 200, {}, "echo " + text[:100]

        with runtime.run_context(self.project), \
                patch.object(checks, "_http", side_effect=fake_http):
            result = checks.check_ssti_probe(
                self._finding(),
                {"url": "http://example.test/s", "param": "name", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "confirmed")
        self.assertLessEqual(len(calls), checks.SSTI_MAX_REQUESTS)

    def test_ssti_literal_echo_is_not_found(self):
        from app import checks

        def fake_http(method, url, headers=None, body=None, timeout=None):
            return 200, {}, "echo " + (((body or b"").decode() + url))[:200]

        with runtime.run_context(self.project), \
                patch.object(checks, "_http", side_effect=fake_http):
            result = checks.check_ssti_probe(
                self._finding(),
                {"url": "http://example.test/s", "param": "name", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "not_found")

    def test_commix_and_smuggler_parse(self):
        from app import checks
        from app.collectors import _shell
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            with patch.object(_shell, "run",
                              return_value=ShellResult(0, "checked... appears to be "
                                                           "injectable (delay)", "", None)):
                self.assertEqual(checks.check_commix_injection(
                    self._finding(),
                    {"url": "http://example.test/ping", "param": "host", "confirm": "on"},
                    self.project).verdict, "confirmed")
            with patch.object(_shell, "run",
                              return_value=ShellResult(0, "Result: Not Vulnerable", "", None)):
                with patch.object(checks, "_smuggler_entry", return_value="smuggler.py"):
                    self.assertEqual(checks.check_smuggling_probe(
                        self._finding(), {"url": "http://example.test/",
                                          "confirm": "on"},
                        self.project).verdict, "not_found")

    def test_commix_post_body_reaches_cmd_and_marker(self):
        from app import checks
        from app.collectors import _shell
        seen = {}

        def fake(cmd, timeout=None, **kwargs):
            seen["cmd"] = list(cmd)
            return ShellResult(0, "The (POST) parameter 'ip' is vulnerable to "
                                   "Results-based Command Injection.", "", None)

        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run", side_effect=fake):
            result = checks.check_commix_injection(
                self._finding(),
                {"url": "http://example.test/exec/", "param": "ip",
                 "data": "ip=127.0.0.1&Submit=Submit", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("--data=ip=127.0.0.1&Submit=Submit", seen["cmd"])
        self.assertIn("POST body supplied", result.evidence)

    def test_commix_post_body_length_capped(self):
        from app import checks
        with runtime.run_context(self.project):
            result = checks.check_commix_injection(
                self._finding(),
                {"url": "http://example.test/exec/", "param": "ip",
                 "data": "x" * 4001, "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "error")
        self.assertIn("too long", result.summary)

    def test_smuggler_missing_is_error(self):
        from app import checks
        with runtime.run_context(self.project), \
                patch.object(checks, "_smuggler_entry", return_value=None):
            result = checks.check_smuggling_probe(
                self._finding(), {"url": "http://example.test/", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "error")
        self.assertIn("smuggler", result.summary)

    def test_keyerror_becomes_error_not_crash(self):
        from app import checks

        def boom(finding, inputs, project):
            raise KeyError("simulated new-check bug")

        mid = self._match("fixture-boom")
        with runtime.run_context(self.project), \
                patch.dict(checks.CHECK_FUNCS, {"fixture-boom": boom}):
            result = checks.run_check(self.project, mid, "fixture-boom",
                                      self._finding(), {}, "tester")
        self.assertEqual(result.verdict, "error")

    def test_ai_chat_cannot_auto_run_loud_checks(self):
        from app import ai_control
        mid = self._match("sqlmap-injection-probe")
        ctx = ai_control.ControlContext(self.project, "req-142", "", "test")
        with runtime.run_context(self.project):
            out = ctx._check(mid)
        self.assertEqual(out["status"], "operator_input_required")
        self.assertIn("/approve", out["url"])


class Test142InputWhitelist(ProjectCase):
    """A-32: unknown input keys fail loudly instead of being silently ignored."""

    def _match(self, playbook_id, status="suggested"):
        from app import checks as _c
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, "example.test", "example.test", sid)
        fid = db.add_finding(self.project.db_path, sid, hid, None,
                             "INPVAL", "endpoint", "example.test/s", "{}")
        return db.add_match(self.project.db_path, fid, playbook_id, status)

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/s",
                "category": "INPVAL", "kind": "endpoint",
                "value": "example.test/s", "raw_json": "{}"}

    def test_typo_cookie_key_is_refused_and_nothing_runs(self):
        from app import checks
        from app.collectors import _shell
        mid = self._match("sqlmap-injection-probe")
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run",
                             side_effect=AssertionError("tool must not run")):
            result = checks.run_check(
                self.project, mid, "sqlmap-injection-probe", self._finding(),
                {"url": "http://example.test/s", "param": "id", "confirm": "on",
                 "cookies_a": "PHPSESSID=x"},
                "tester")
        self.assertEqual(result.verdict, "error")
        self.assertIn("unknown input field", result.summary)
        self.assertIn("cookies_a", result.summary)

    def test_runner_owned_keys_stay_accepted(self):
        from app import checks
        self.assertIsNone(checks._validate_inputs(
            "sqlmap-injection-probe",
            {"url": "http://example.test/s", "param": "id", "confirm": "on",
             "preview_digest": "d", "approved_by": "operator"}))
        self.assertIsNone(checks._validate_inputs("http-methods-xst", {}))

    def test_empty_optional_values_do_not_trip_the_whitelist(self):
        from app import checks
        from app.collectors import _shell
        mid = self._match("sqlmap-injection-probe")
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run",
                             return_value=ShellResult(0, "not injectable", "", None)):
            result = checks.run_check(
                self.project, mid, "sqlmap-injection-probe", self._finding(),
                {"url": "http://example.test/s", "param": "id", "confirm": "on",
                 "cookie": "", "preview_digest": ""},
                "tester")
        self.assertEqual(result.verdict, "not_found")


class Test142BudgetGateSurfacing(ProjectCase):
    """A-42: gate refusals (126) surface as crisp errors, never fall through
    to decide()'s misleading inconclusive; acceptance admits only the
    bounded shape; the approve form is the acceptance carrier."""

    def _match(self, playbook_id, status="suggested"):
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, "example.test", "example.test", sid)
        fid = db.add_finding(self.project.db_path, sid, hid, None,
                             "INPVAL", "endpoint", "example.test/s", "{}")
        return db.add_match(self.project.db_path, fid, playbook_id, status)

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/s",
                "category": "INPVAL", "kind": "endpoint",
                "value": "example.test/s", "raw_json": "{}"}

    # A-19 note: sqlmap/dalfox now fall back to their bounded in-house probes
    # when the gate refuses the binary, so the A-42 surfacing contract is
    # exercised on commix (no in-house fallback — the refusal must surface).
    def test_budget_blocked_surfaces_as_error_not_inconclusive(self):
        from app import checks
        from app.collectors import _shell
        mid = self._match("command-injection-probe")
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run", return_value=ShellResult(
                    126, "", "BUDGET BLOCKED: adapter has no enforceable shared "
                             "per-request transport; coverage incomplete", None)):
            result = checks.run_check(
                self.project, mid, "command-injection-probe", self._finding(),
                {"url": "http://example.test/s", "param": "id", "confirm": "on"},
                "tester")
        self.assertEqual(result.verdict, "error")
        self.assertIn("did not run", result.summary)
        self.assertIn("BUDGET BLOCKED", result.summary)

    def test_adapter_contract_refusal_surfaces_too(self):
        from app import checks
        from app.collectors import _shell
        mid = self._match("command-injection-probe")
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run", return_value=ShellResult(
                    126, "", "ADAPTER CONTRACT: commix disabled — its help probe "
                             "failed identity/required-flag checks; coverage degraded",
                    None)):
            result = checks.run_check(
                self.project, mid, "command-injection-probe", self._finding(),
                {"url": "http://example.test/s", "param": "id", "confirm": "on"},
                "tester")
        self.assertEqual(result.verdict, "error")
        self.assertIn("ADAPTER CONTRACT", result.summary)

    def test_gate_composition_end_to_end(self):
        from app.collectors import _shell
        base = ["sqlmap", "-u", "http://example.test/s?id=1", "-p", "id",
                "--batch", "--level=3", "--risk=2", "--threads=1"]
        with patch.object(_shell, "which", return_value=None):
            blocked = _shell.run(base)
            admitted = _shell.run(base + ["--proxy", "http://127.0.0.1:9000"])
        self.assertEqual(blocked.returncode, 126)
        self.assertTrue(blocked.stderr.startswith("BUDGET BLOCKED:"))
        self.assertTrue(admitted.missing_binary)

    def test_approve_form_records_live_acceptance_and_requires_note(self):
        from app import adapters, checks, web
        from app.collectors import _shell
        from fastapi.testclient import TestClient
        snap = patch.object(adapters, "snapshot_path",
                            return_value=self.root / "adapter_snapshots.json")
        snap.start()
        self.addCleanup(snap.stop)
        mid_ok = self._match("sqlmap-injection-probe")
        mid_bad = self._match("sqlmap-injection-probe")
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50007), follow_redirects=False)
        data = {"approved_by": "tester", "url": "http://example.test/s?id=1",
                "param": "id", "confirm": "on", "live_acceptance": "on",
                "live_acceptance_note": "PracticeA low local 2026-10-17, bounded BEU pass"}
        with runtime.run_context(self.project), \
                patch.object(web, "get_project_or_404", return_value=self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run",
                             return_value=ShellResult(0, "not injectable", "", None)):
            page = client.get(f"/projects/x/suggestions/{mid_ok}/approve")
            ok = client.post(f"/projects/x/suggestions/{mid_ok}/approve", data=data)
            bad = client.post(f"/projects/x/suggestions/{mid_bad}/approve",
                              data={**data, "live_acceptance_note": ""})
        self.assertIn("Record live acceptance", page.text)
        self.assertEqual(ok.status_code, 200)
        self.assertTrue(adapters.live_verified("sqlmap"))
        self.assertEqual(bad.status_code, 400)


class Test142Prefill(ProjectCase):
    """A-26: approve-form prefill from the finding's own raw_json (zero traffic)."""

    SQLMAP = "sqlmap-injection-probe"

    def _discovered(self):
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, "example.test", "example.test", sid)
        raw = json.dumps({"host": "example.test", "path": "/s", "param": "id",
                          "source": "param_discovery"})
        fid = db.add_finding(self.project.db_path, sid, hid, None, "INFO",
                             "discovered_param", "example.test/s ? id", raw)
        return db.add_match(self.project.db_path, fid, self.SQLMAP, "suggested")

    def test_url_and_param_prefilled_from_discovered_param(self):
        from app import checks
        finding = {"hostname": "example.test", "endpoint_path": "/s",
                   "raw_json": json.dumps({"host": "example.test", "path": "/s",
                                           "param": "id"})}
        by = {f.name: f for f in checks.prefill_fields(
            finding, checks.needs_input(self.SQLMAP))}
        self.assertEqual(by["url"].default, "https://example.test/s?id=")
        self.assertEqual(by["param"].default, "id")
        self.assertTrue(by["confirm"].required)
        self.assertEqual(by["confirm"].default, "")

    def test_existing_defaults_and_empty_context_untouched(self):
        from app import checks
        fields = [checks.InputField("url", "URL", default="https://keep/"),
                  checks.InputField("param", "Param", default="keep")]
        out = checks.prefill_fields({"hostname": "h", "raw_json": "not json"}, fields)
        self.assertEqual([f.default for f in out], ["https://keep/", "keep"])
        out2 = checks.prefill_fields({"hostname": "", "endpoint_path": None,
                                      "raw_json": "{}"}, fields)
        self.assertEqual([f.default for f in out2], ["https://keep/", "keep"])

    def test_approve_form_renders_prefill(self):
        from app import web
        from fastapi.testclient import TestClient
        mid = self._discovered()
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50008), follow_redirects=False)
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = client.get(f"/projects/x/suggestions/{mid}/approve")
        self.assertEqual(page.status_code, 200)
        self.assertIn('value="https://example.test/s?id="', page.text)
        self.assertIn('value="id"', page.text)


class Test143WildcardDepth(ProjectCase):
    """14.3: wildcard gate + filter + opt-in depth."""

    def _run_sub(self, resolve=None, subfinder=None, crtsh=None, deep=""):
        from app.collectors import subdomain_enum
        import os as _os
        patches = [patch.dict(_os.environ, {"UDJAT_DEEP_ENUM": deep})]
        if resolve is not None:
            patches.append(patch.object(subdomain_enum, "_resolve_ips",
                                        side_effect=resolve))
        if subfinder is not None:
            patches.append(patch.object(subdomain_enum, "_via_subfinder",
                                        return_value=subfinder))
        if crtsh is not None:
            patches.append(patch.object(subdomain_enum, "_via_crtsh",
                                        side_effect=crtsh))
        for p in patches:
            p.start()
        self.addCleanup(lambda: [p.stop() for p in reversed(patches)])
        with runtime.run_context(self.project):
            return subdomain_enum.run(self.project, self.root)

    def _wild(self, wild_ips):
        def resolve(name):
            if name.startswith("udjat-nx-"):
                return set(wild_ips) if wild_ips is not None else None
            return {"5.6.7.8"} if name == "real.example.test" else (
                set(wild_ips) if name == "fake.example.test" else set())
        return resolve

    def test_wildcard_detected_and_filtered(self):
        findings = self._run_sub(
            resolve=self._wild({"1.2.3.4"}),
            subfinder=["fake.example.test", "real.example.test", "gone.example.test"],
            crtsh=lambda q: [])
        kinds = [f.kind for f in findings]
        self.assertIn("wildcard_dns_detected", kinds)
        hosts = {f.hostname for f in findings if f.kind == "subdomain"}
        self.assertNotIn("fake.example.test", hosts)
        self.assertIn("real.example.test", hosts)
        self.assertIn("gone.example.test", hosts)  # historical: kept, live_hosts verdicts
        self.assertIn("example.test", hosts)

    def test_no_wildcard_no_filtering(self):
        seen = []
        findings = self._run_sub(
            resolve=lambda n: seen.append(n) or set(),
            subfinder=["a.example.test"],
            crtsh=lambda q: [])
        self.assertNotIn("wildcard_dns_detected", [f.kind for f in findings])
        # filter loop never ran: only the probe itself was resolved
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0].startswith("udjat-nx-"))
        self.assertTrue(any(f.hostname == "a.example.test" for f in findings))

    def test_transient_probe_is_unknown(self):
        findings = self._run_sub(
            resolve=lambda n: None,
            subfinder=["a.example.test"],
            crtsh=lambda q: [])
        self.assertNotIn("wildcard_dns_detected", [f.kind for f in findings])
        self.assertTrue(any(f.hostname == "a.example.test" for f in findings))

    def test_deep_off_by_default(self):
        from app.collectors import subdomain_enum
        with patch.object(subdomain_enum, "_via_alterx",
                          side_effect=AssertionError("must not run")), \
             patch.object(subdomain_enum, "_via_gotator",
                          side_effect=AssertionError("must not run")):
            self._run_sub(resolve=lambda n: set(),
                          subfinder=["a.example.test"],
                          crtsh=lambda q: [])

    def test_deep_alterx_adds_resolved(self):
        from app.collectors import subdomain_enum
        with patch.object(subdomain_enum, "_via_alterx",
                          return_value=["perm.example.test", "junk.example.test"]), \
             patch.object(subdomain_enum, "_resolve_candidates",
                          return_value=["perm.example.test"]) as rc:
            findings = self._run_sub(resolve=lambda n: set(),
                                     subfinder=["a.example.test"],
                                     crtsh=lambda q: [], deep="1")
        rc.assert_called_once()
        self.assertTrue(any(f.hostname == "perm.example.test" for f in findings))
        self.assertFalse(any(f.hostname == "junk.example.test" for f in findings))

    def test_deep_gotator_fallback(self):
        from app.collectors import subdomain_enum
        with patch.object(subdomain_enum, "_via_alterx", return_value=None), \
             patch.object(subdomain_enum, "_via_gotator",
                          return_value=["g.example.test"]) as got, \
             patch.object(subdomain_enum, "_resolve_candidates",
                          return_value=["g.example.test"]):
            findings = self._run_sub(resolve=lambda n: set(),
                                     subfinder=["a.example.test"],
                                     crtsh=lambda q: [], deep="1")
        got.assert_called_once()
        self.assertTrue(any(f.hostname == "g.example.test" for f in findings))

    def test_deep_skips_brute_under_wildcard_but_keeps_recursive(self):
        from app.collectors import subdomain_enum
        with patch.object(subdomain_enum, "_via_alterx",
                          side_effect=AssertionError("brute must not run")), \
             patch.object(subdomain_enum, "_via_gotator",
                          side_effect=AssertionError("brute must not run")):
            findings = self._run_sub(
                resolve=self._wild({"1.2.3.4"}),
                subfinder=["a.example.test"],
                crtsh=lambda q: ["deep.example.test"] if q == "a.example.test" else [],
                deep="1")
        self.assertTrue(any(f.hostname == "deep.example.test" for f in findings))

    def test_recursive_crtsh_only_when_deep(self):
        seen = []
        self._run_sub(resolve=lambda n: set(),
                      subfinder=["a.example.test"],
                      crtsh=lambda q: seen.append(q) or [])
        self.assertEqual(seen, [])

    def test_dnsx_output_parsing(self):
        from app.collectors import subdomain_enum
        from app.collectors import _shell
        out = ("a.example.test [A, 1.1.1.1]\n"
               "evil.test [A, 2.2.2.2]\n"
               "not-a-host-line\n")
        with patch.object(_shell, "run",
                          return_value=ShellResult(0, out, "", None)):
            got = subdomain_enum._resolve_candidates(
                ["a.example.test", "evil.test"], "example.test", "test")
        self.assertEqual(got, ["a.example.test"])

    def test_resolve_candidates_socket_fallback(self):
        from app.collectors import subdomain_enum
        from app.collectors import _shell
        with patch.object(_shell, "run", return_value=_missing("dnsx")), \
             patch.object(subdomain_enum, "_resolve_ips",
                          side_effect=lambda n: {"9.9.9.9"} if n == "up.example.test" else set()):
            got = subdomain_enum._resolve_candidates(
                ["up.example.test", "down.example.test"], "example.test", "test")
        self.assertEqual(got, ["up.example.test"])

    def test_resolve_ips_taxonomy(self):
        from app.collectors import subdomain_enum
        import dns.resolver
        with patch.object(dns.resolver.Resolver, "resolve",
                          side_effect=dns.resolver.NXDOMAIN()):
            self.assertEqual(subdomain_enum._resolve_ips("nx.example.test"), set())
        with patch.object(dns.resolver.Resolver, "resolve",
                          side_effect=dns.resolver.Timeout()):
            self.assertIsNone(subdomain_enum._resolve_ips("t.example.test"))


class Test144FuzzerDepth(ProjectCase):
    """14.4: -ac default, fs/fw filters, backups preset, POST/headers/proxy."""

    def test_form_options_ok_and_bad(self):
        from app.fuzzer import runner
        opts = runner._form_options("POST", "q=FUZZ", "Cookie: abc=123\n# c\nX-A: b",
                                    "http://127.0.0.1:8080", "123 456", "7", "on")
        self.assertEqual(opts["method"], "POST")
        self.assertEqual(opts["headers"], {"Cookie": "abc=123", "X-A": "b"})
        self.assertEqual(opts["filter_sizes"], [123, 456])
        self.assertTrue(opts["calibrate"])
        self.assertEqual(runner._form_options("GET", "", "", "", "", "", None)["calibrate"],
                         False)
        for bad in (dict(method="PUT"), dict(headers_text="no-colon"),
                    dict(proxy="ftp://h:1"), dict(proxy="http://u:p@h:1"),
                    dict(filter_sizes="abc")):
            kwargs = {"method": "GET", "post_data": "", "headers_text": "",
                      "proxy": "", "filter_sizes": "", "filter_words": "",
                      "calibrate_flag": "on"}
            kwargs.update(bad)
            with self.assertRaises(ValueError):
                runner._form_options(kwargs["method"], kwargs["post_data"],
                                     kwargs["headers_text"], kwargs["proxy"],
                                     kwargs["filter_sizes"], kwargs["filter_words"],
                                     kwargs["calibrate_flag"])

    def test_start_job_post_and_validation(self):
        from app.fuzzer import runner
        with runtime.run_context(self.project):
            jid = runner.start_job(self.project, "http://example.test/login",
                                   "single", ["dirs/dirs.txt"], None, 20, "tester",
                                   method="POST", post_data="user=FUZZ",
                                   headers={"Cookie": "s=1"},
                                   calibrate=False)
            job = __import__("app").db.get_fuzz_job(self.project.db_path, jid)
            import json as _json
            stored = _json.loads(job["options"])
            self.assertEqual(stored["method"], "POST")
            self.assertEqual(stored["headers"], {"Cookie": "s=1"})
            with self.assertRaises(ValueError):
                runner.start_job(self.project, "http://example.test/FUZZ",
                                 "single", ["dirs/dirs.txt"], None, 20, "t",
                                 method="PUT")
            with self.assertRaises(ValueError):
                runner.start_job(self.project, "http://example.test/static",
                                 "single", ["dirs/dirs.txt"], None, 20, "t")
            with self.assertRaises(ValueError):
                runner.start_job(self.project, "http://example.test/FUZZ",
                                 "single", ["dirs/dirs.txt"], None, 20, "t",
                                 proxy="http://user:pw@127.0.0.1:8080")

    def _ffuf_ok(self, job_dir, results):
        from app.collectors._shell import ShellResult

        def fake(cmd, timeout=None, **kwargs):
            (job_dir / "ffuf_out.json").write_text(
                __import__("json").dumps({"results": results}), encoding="utf-8")
            return ShellResult(0, "", "", False)
        return fake

    def test_ffuf_cmd_flags(self):
        from app.fuzzer import runner
        from app.collectors import _shell
        from pathlib import Path as _P
        job_dir = self.root / "fakejob"
        job_dir.mkdir(exist_ok=True)
        words = job_dir / "w.txt"
        words.write_text("a\n", encoding="utf-8")
        seen = {}
        results = [{"url": "http://example.test/a", "input": {"FUZZ": "a"},
                    "status": 200, "length": 10}]
        options = {"method": "POST", "post_data": "q=FUZZ",
                   "headers": {"Cookie": "s=1"}, "proxy": "http://127.0.0.1:8080",
                   "calibrate": True, "filter_sizes": [123], "filter_words": [7]}

        def fake(cmd, timeout=None, **kwargs):
            seen["cmd"] = list(cmd)
            return self._ffuf_ok(job_dir, results)(cmd, timeout)

        with patch.object(_shell, "run", side_effect=fake):
            hits = runner._ffuf_fuzz("http://example.test/FUZZ",
                                     [(words, "FUZZ")], 5, job_dir, None,
                                     recursion_depth=0, options=options)
        cmd = seen["cmd"]
        for flag in ("-ac", "-fs", "123", "-fw", "7", "-X", "POST",
                     "-d", "q=FUZZ", "-x", "http://127.0.0.1:8080"):
            self.assertIn(flag, cmd)
        self.assertIn("-H", cmd)
        self.assertNotIn("-silent", cmd)
        self.assertEqual(hits[0]["url"], "http://example.test/a")
        log = (job_dir / "fuzz.log").read_text(encoding="utf-8")
        self.assertIn("Cookie:", log)
        self.assertNotIn("s=1", log.split("cmd:")[1].split("\n")[0])

    def test_ffuf_unknown_flag_retry(self):
        from app import db as _db
        from app.fuzzer import runner
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        job_dir = self.root / "fakejob2"
        job_dir.mkdir(exist_ok=True)
        words = job_dir / "w.txt"
        words.write_text("a\n", encoding="utf-8")
        import json as _json
        calls = []

        def fake(cmd, timeout=None, **kwargs):
            calls.append(list(cmd))
            if "-u" not in cmd:
                return ShellResult(0, "ffuf v9.9", "", False)
            if sum(1 for c in calls if "-u" in c) <= 2:
                return ShellResult(1, "", "unknown flag: -ac", False)
            (job_dir / "ffuf_out.json").write_text(
                _json.dumps({"results": []}), encoding="utf-8")
            return ShellResult(0, "", "", False)

        options = {"method": "GET", "post_data": "", "headers": {},
                   "proxy": "", "calibrate": True,
                   "filter_sizes": [], "filter_words": []}
        with patch.object(_shell, "run", side_effect=fake):
            hits = runner._ffuf_fuzz("http://example.test/FUZZ",
                                     [(words, "FUZZ")], 5, job_dir, None,
                                     recursion_depth=0, options=options)
        self.assertEqual(hits, [])
        runs = [c for c in calls if "-u" in c]  # skip the `ffuf -V` probe
        self.assertEqual(len(runs), 3)  # full -> legacy -> no-calibration
        self.assertIn("-ac", runs[0])
        self.assertIn("-ac", runs[1])  # legacy keeps -ac first
        self.assertNotIn("-ac", runs[2])
        self.assertNotIn("-fs", runs[2])
        self.assertIn("fallback-nocalib", (job_dir / "fuzz.log").read_text(encoding="utf-8"))

    def test_ffuf_retry_on_go_flag_phrasing(self):
        from app.fuzzer import runner
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        job_dir = self.root / "fakejob3"
        job_dir.mkdir(exist_ok=True)
        words = job_dir / "w.txt"
        words.write_text("a\n", encoding="utf-8")
        import json as _json
        calls = []

        def fake(cmd, timeout=None, **kwargs):
            calls.append(list(cmd))
            if "-u" not in cmd:
                return ShellResult(0, "ffuf v2.1.0-dev", "", False)
            if sum(1 for c in calls if "-u" in c) == 1:
                return ShellResult(2, "", "flag provided but not defined: -ac", False)
            (job_dir / "ffuf_out.json").write_text(
                _json.dumps({"results": []}), encoding="utf-8")
            return ShellResult(0, "", "", False)

        options = {"method": "GET", "post_data": "", "headers": {},
                   "proxy": "", "calibrate": True,
                   "filter_sizes": [], "filter_words": []}
        with patch.object(_shell, "run", side_effect=fake):
            hits = runner._ffuf_fuzz("http://example.test/FUZZ",
                                     [(words, "FUZZ")], 5, job_dir, None,
                                     recursion_depth=0, options=options)
        self.assertEqual(hits, [])
        runs = [c for c in calls if "-u" in c]
        self.assertEqual(len(runs), 2)
        self.assertIn("-json", runs[1])

    def test_python_post_and_calibration_live(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from app.fuzzer import runner

        class Handler(BaseHTTPRequestHandler):
            def _send(self, body):
                data = body.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path.startswith("/real-admin"):
                    self._send("admin console page v2")
                else:
                    self._send("site error page not found sorry")

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        port = server.server_port
        job_dir = self.root / "fakejob3"
        job_dir.mkdir(exist_ok=True)
        from app.models import Project
        project = Project("f144", "127.0.0.1", self.root,
                          self.root / "project.db", self.root / ".scope")
        from app import scope
        scope.write_scope(self.root, ["=127.0.0.1"])
        options = {"method": "GET", "post_data": "", "headers": {},
                   "proxy": "", "calibrate": True,
                   "filter_sizes": [], "filter_words": []}
        with runtime.run_context(project, scope_lines=["=127.0.0.1"]):
            hits = runner._python_fuzz(f"http://127.0.0.1:{port}/FUZZ", "FUZZ",
                                       ["nope1", "real-admin", "nope2"], 50,
                                       job_dir, None, options=options)
        self.assertEqual([h["url"] for h in hits],
                         [f"http://127.0.0.1:{port}/real-admin"])

    def test_python_filters_drop(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from app.fuzzer import runner

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                data = b"x" * 100
                self.send_response(200)
                self.send_header("Content-Length", "100")
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        port = server.server_port
        job_dir = self.root / "fakejob4"
        job_dir.mkdir(exist_ok=True)
        from app.models import Project
        project = Project("f144b", "127.0.0.1", self.root,
                          self.root / "project.db", self.root / ".scope")
        from app import scope
        scope.write_scope(self.root, ["=127.0.0.1"])
        options = {"method": "GET", "post_data": "", "headers": {},
                   "proxy": "", "calibrate": False,
                   "filter_sizes": [100], "filter_words": []}
        with runtime.run_context(project, scope_lines=["=127.0.0.1"]):
            hits = runner._python_fuzz(f"http://127.0.0.1:{port}/FUZZ", "FUZZ",
                                       ["anything"], 50, job_dir, None,
                                       options=options)
        self.assertEqual(hits, [])

    def test_backups_wordlist_and_endpoint_kind(self):
        from app import db as _db
        from app.fuzzer import runner, words
        from app.fuzzer.runner import _record_hits
        inventory = words.list_wordlists()
        self.assertIn("backups", inventory)
        self.assertTrue(any(n.endswith("backups.txt") for n in
                            [w["name"] for w in inventory["backups"]]))
        resolved = words.resolve(["backups/backups.txt"])
        self.assertTrue(resolved[0].is_file())
        with runtime.run_context(self.project):
            jid = runner.start_job(self.project, "http://example.test/FUZZ",
                                   "single", ["backups/backups.txt"], None,
                                   20, "tester")
            job = _db.get_fuzz_job(self.project.db_path, jid)
            n = _record_hits(self.project, job,
                             [{"url": "http://example.test/admin.bak",
                               "status": 200, "length": 10, "payload": "admin.bak"}],
                             "python-fallback")
        self.assertEqual(n, 0)  # no playbook matched a bare backup path — fine
        rows = _db.query_findings(self.project.db_path, kind="endpoint")
        self.assertTrue(any("admin.bak" in r["value"] for r in rows))

    def test_post_dedup_keeps_variants_get_merges(self):
        from app import db as _db
        from app.fuzzer import runner
        canned = [{"url": "http://example.test/s", "status": 200, "length": 5,
                   "payload": "a"},
                  {"url": "http://example.test/s", "status": 200, "length": 5,
                   "payload": "b"}]
        # The engine is a HOST fact (ffuf installed or not), and this test is
        # about dedup semantics, not about which engine ran. Without pinning it,
        # the test passed on a host without ffuf and hung for an hour on a host
        # with it: _ffuf_fuzz shells out with timeout=3600 against
        # http://example.test, which never resolves. Measured 2026-11-07.
        with runtime.run_context(self.project), \
                patch.object(runner, "ffuf_available", return_value=False), \
                patch.object(runner, "_python_fuzz", return_value=list(canned)), \
                patch.object(runner, "_record_hits", return_value=0):
            get_id = runner.start_job(self.project, "http://example.test/FUZZ",
                                      "single", ["dirs/dirs.txt"], None, 50, "t")
            runner.run_job(self.project, get_id)
            post_id = runner.start_job(self.project, "http://example.test/s",
                                       "single", ["dirs/dirs.txt"], None, 50, "t",
                                       method="POST", post_data="q=FUZZ")
            runner.run_job(self.project, post_id)
        import json as _json
        get_hits = _json.loads((runner._job_dir(self.project, get_id)
                                / "hits.json").read_text(encoding="utf-8"))
        post_hits = _json.loads((runner._job_dir(self.project, post_id)
                                 / "hits.json").read_text(encoding="utf-8"))
        self.assertEqual(len(get_hits), 1)
        self.assertEqual(len(post_hits), 2)

    def test_legacy_row_defaults(self):
        from app.fuzzer import runner
        self.assertEqual(runner._job_options({})["method"], "GET")
        self.assertEqual(runner._job_options({"options": "garbage"})["calibrate"], True)

    def test_preset_options_roundtrip(self):
        from app import db as _db
        from app.fuzzer import runner
        pid = _db.create_preset(self.project.db_path, "post-quick",
                                "http://example.test/s", "single",
                                ["dirs/dirs.txt"], None, 10,
                                options={"method": "POST", "post_data": "q=FUZZ",
                                         "headers": {}, "proxy": "",
                                         "calibrate": True, "filter_sizes": [],
                                         "filter_words": []})
        preset = _db.get_preset(self.project.db_path, pid)
        self.assertEqual(runner._job_options(preset)["method"], "POST")


class Test145OsvEpss(ProjectCase):
    """14.5: OSV.dev second source + EPSS triage signal."""

    def setUp(self):
        super().setUp()
        from app.watchlist import store
        self.watch = self.root / "watch.db"
        self._wb = patch.object(store, "WATCHLIST_DB", self.watch)
        self._wb.start()
        self.addCleanup(self._wb.stop)
        store.init_db(self.watch)

    def _tech(self, name="lodash", version="4.17.20"):
        from app.watchlist import store
        return store.upsert_tech("p", "h", name, version, db_path=self.watch)

    def test_osv_matches_ranges(self):
        from app.watchlist import sync
        aff = lambda events: [{"package": {"name": "x", "ecosystem": "npm"},
                               "ranges": [{"type": "ECOSYSTEM", "events": events}]}]
        fixed = [{"introduced": "0", "fixed": "4.17.21"}]
        self.assertTrue(sync._osv_matches(aff(fixed), "4.17.20"))
        self.assertFalse(sync._osv_matches(aff(fixed), "4.17.21"))
        self.assertFalse(sync._osv_matches(aff(fixed), "99.0"))
        self.assertTrue(sync._osv_matches(aff([{"introduced": "1.0"}]), "2.0"))
        self.assertFalse(sync._osv_matches(aff([{"introduced": "3.0"}]), "2.0"))
        self.assertTrue(sync._osv_matches([{"versions": ["1.2.3"]}], "1.2.3"))
        self.assertFalse(sync._osv_matches([{"versions": ["1.2.3"]}], "1.2.4"))
        self.assertTrue(sync._osv_matches(aff(fixed), None))
        self.assertFalse(sync._osv_matches(aff(fixed), "not-a-version"))
        self.assertFalse(sync._osv_matches([], "1.0"))
        self.assertFalse(sync._osv_matches("garbage", "1.0"))

    def _osv_payload(self):
        return {"vulns": [
            {"id": "GHSA-35jh-r3h4-6jhm",
             "summary": "Command injection in lodash",
             "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                            "ranges": [{"type": "ECOSYSTEM",
                                        "events": [{"introduced": "0"},
                                                   {"fixed": "4.17.21"}]}]}],
             "severity": [{"type": "CVSS_V3", "score": "7.2"}]},
            {"id": "CVE-2020-8203",
             "summary": "Prototype pollution",
             "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                            "ranges": [{"type": "ECOSYSTEM",
                                        "events": [{"introduced": "0"},
                                                   {"fixed": "4.17.21"}]}]}],
             "severity": []},
        ]}

    def test_sync_osv_row_creates_and_dedupes(self):
        from app.watchlist import store, sync
        tech_id = self._tech()
        row = {"id": tech_id, "software_name": "lodash", "version": "4.17.20"}
        with patch.object(sync, "_osv_post", return_value=self._osv_payload()), \
             patch.object(sync.time, "sleep"):
            new, matched = sync._sync_osv_row(row)
            self.assertEqual(new, 2)
            self.assertEqual(set(matched), {"GHSA-35jh-r3h4-6jhm", "CVE-2020-8203"})
            new2, _ = sync._sync_osv_row(row)
            self.assertEqual(new2, 0)
        alerts = [a for a in store.list_alerts(db_path=self.watch)
                  if a["source"] == "osv"]
        self.assertEqual(len(alerts), 2)
        by_id = {a["identifier"]: a for a in alerts}
        self.assertEqual(by_id["GHSA-35jh-r3h4-6jhm"]["severity"], "score 7.2")

    def test_sync_osv_row_skips_non_package_names(self):
        from app.watchlist import sync
        tech_id = self._tech("Apache httpd", "2.4.1")
        with patch.object(sync, "_osv_post",
                          side_effect=AssertionError("must not query")):
            self.assertEqual(sync._sync_osv_row(
                {"id": tech_id, "software_name": "Apache httpd",
                 "version": "2.4.1"}), (0, []))

    def test_sync_osv_row_failure_raises(self):
        from app.watchlist import sync
        tech_id = self._tech()
        with patch.object(sync, "_osv_post", return_value=None), \
             patch.object(sync.time, "sleep"):
            with self.assertRaises(RuntimeError):
                sync._sync_osv_row({"id": tech_id, "software_name": "lodash",
                                    "version": "4.17.20"})

    def _fake_urlopen(self, payload=None, fail=False):
        import io as _io
        import urllib.error as _ue

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                if fail:
                    raise _ue.HTTPError("url", 500, "err", {}, None)
                return __import__("json").dumps(payload).encode()

        return FakeResp()

    def test_fetch_epss_parsing(self):
        from app.watchlist import sync
        payload = {"data": [
            {"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.99"},
            {"cve": "CVE-0000-0000", "epss": "bad", "percentile": "0.1"},
            {"nope": True},
        ]}
        with patch.object(sync.urllib.request, "urlopen",
                          return_value=self._fake_urlopen(payload)):
            out = sync.fetch_epss({"cve-2021-44228", "not-a-cve"})
        self.assertEqual(out, {"CVE-2021-44228": (0.97, 0.99)})

    def test_fetch_epss_failure_is_empty(self):
        from app.watchlist import sync
        with patch.object(sync.urllib.request, "urlopen",
                          return_value=self._fake_urlopen(fail=True)):
            self.assertEqual(sync.fetch_epss({"CVE-2021-44228"}), {})

    def test_set_epss(self):
        from app.watchlist import store
        tech_id = self._tech("log4j", "2.14.0")
        store.add_alert(tech_id, "nvd", "CVE-2021-44228", "Log4Shell", "critical",
                        db_path=self.watch)
        self.assertEqual(store.set_epss("cve-2021-44228", 0.97, 0.99,
                                        db_path=self.watch), 1)
        rows = store.list_alerts(db_path=self.watch)
        self.assertAlmostEqual(rows[0]["epss"], 0.97)
        self.assertAlmostEqual(rows[0]["epss_percentile"], 0.99)
        self.assertEqual(store.set_epss("GHSA-xxxx", 0.5, 0.5, db_path=self.watch), 0)
        self.assertEqual(store.set_epss("CVE-2021-44228", 9.9, 0.5, db_path=self.watch), 0)

    def test_epss_column_migration(self):
        import sqlite3
        from app.watchlist import store
        legacy = self.root / "legacy-watch.db"
        conn = sqlite3.connect(str(legacy))
        conn.execute("CREATE TABLE tech_watchlist (id INTEGER PRIMARY KEY, project_name TEXT, host TEXT, software_name TEXT, version TEXT, cpe TEXT, first_seen TEXT, last_checked TEXT)")
        conn.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, tech_watchlist_id INTEGER, source TEXT, identifier TEXT, title TEXT, severity TEXT, is_kev BOOLEAN DEFAULT 0, found_at TEXT, acknowledged BOOLEAN DEFAULT 0)")
        conn.commit()
        conn.close()
        conn2 = store.get_conn(legacy)
        cols = {r[1] for r in conn2.execute("PRAGMA table_info(alerts)")}
        conn2.close()
        self.assertIn("epss", cols)
        self.assertIn("epss_percentile", cols)


class Test146NucleiPorts(ProjectCase):
    """14.6: nuclei -rl floor, naabu top-1000, nmap NSE, degraded marker."""

    def test_nuclei_rate_default_and_meta(self):
        from app.collectors import nuclei_scan
        from app import db as _db
        self.assertEqual(nuclei_scan._rate_limit(self.project), 50)
        _db.set_meta(self.project.db_path, "nuclei_rate", "200")
        self.assertEqual(nuclei_scan._rate_limit(self.project), 200)
        _db.set_meta(self.project.db_path, "nuclei_rate", "99999")
        self.assertEqual(nuclei_scan._rate_limit(self.project), 1000)
        _db.set_meta(self.project.db_path, "nuclei_rate", "junk")
        self.assertEqual(nuclei_scan._rate_limit(self.project), 50)

    def test_nuclei_wave_carries_rl_and_keeps_it_on_retry(self):
        from app.collectors import nuclei_scan
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        out = self.root / "w.json"
        out.write_text("", encoding="utf-8")
        calls = []

        def fake(cmd, timeout=None, **kwargs):
            calls.append(list(cmd))
            if len(calls) == 1:
                return ShellResult(1, "", "unknown flag: -jsonl", False)
            return ShellResult(0, "", "", False)

        with patch.object(_shell, "run", side_effect=fake):
            hits = nuclei_scan._run_wave(self.root / "t.txt", out, "critical,high",
                                         [], 25)
        self.assertEqual(hits, [])
        self.assertIn("-rl", calls[0])
        self.assertIn("25", calls[0])
        self.assertIn("-jsonl", calls[0])
        self.assertIn("-rl", calls[1])
        self.assertIn("-json", calls[1])
        self.assertNotIn("-jsonl", calls[1])

    def test_cli_nuclei_rate(self):
        from app import cli
        from app import db as _db
        args = cli.build_parser().parse_args(["--nuclei-rate", "80"])
        cli._apply_nuclei_opts(self.project, args)
        self.assertEqual(_db.get_meta(self.project.db_path, "nuclei_rate"), "80")

    def test_naabu_top1000_default_and_full_opt_in(self):
        from app.collectors import port_scan
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        import os as _os
        seen = []

        def fake(cmd, timeout=None, **kwargs):
            seen.append(list(cmd))
            return ShellResult(0, "", "", False)

        with patch.object(_shell, "run", side_effect=fake), \
             patch.dict(_os.environ, {"UDYAT_FULL_PORTS": ""}):
            port_scan._naabu(["example.test"], self.root)
        self.assertIn("1000", seen[0][seen[0].index("-top-ports") + 1])
        with patch.object(_shell, "run", side_effect=fake), \
             patch.dict(_os.environ, {"UDYAT_FULL_PORTS": "1"}):
            port_scan._naabu(["example.test"], self.root)
        self.assertIn("-ports", seen[1])
        self.assertIn("-", seen[1])
        self.assertNotIn("-top-ports", seen[1])

    def test_nmap_scripts_default_and_vuln_opt_in(self):
        from app.collectors import port_scan
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        import os as _os
        seen = []
        nmap_out = ("80/tcp open http nginx 1.24\n"
                    "|_http-title: Welcome\n"
                    "443/tcp open ssl/http\n")
        fake = lambda cmd, timeout=None: seen.append(list(cmd)) or ShellResult(
            0, nmap_out, "", False)
        with patch.object(_shell, "run", side_effect=fake), \
             patch.dict(_os.environ, {"UDYAT_NMAP_VULN": ""}):
            out = port_scan._nmap_versions("example.test", [80, 443])
        flat = " ".join(seen[0])
        self.assertIn("http-title,http-headers,ssl-cert", flat)
        self.assertNotIn("cve2017-5638", flat)
        self.assertEqual(out[0][:3], (80, "http", "nginx 1.24"))
        self.assertIn("http-title: Welcome", out[0][3])
        with patch.object(_shell, "run", side_effect=fake), \
             patch.dict(_os.environ, {"UDYAT_NMAP_VULN": "1"}):
            port_scan._nmap_versions("example.test", [80])
        self.assertIn("cve2017-5638", " ".join(seen[1]))

    def test_nmap_missing_shape(self):
        from app.collectors import port_scan
        from app.collectors import _shell
        with patch.object(_shell, "run", return_value=_missing("nmap")):
            self.assertEqual(port_scan._nmap_versions("example.test", [80]),
                             [(80, "unknown", "", "")])

    def test_stdlib_findings_marked_degraded(self):
        import json as _json
        from app.collectors import port_scan
        sid = db.create_scan(self.project.db_path)
        db.upsert_host(self.project.db_path, "example.test", "example.test", sid)
        with runtime.run_context(self.project), \
             patch.object(port_scan, "_naabu", return_value=None), \
             patch.object(port_scan, "_stdlib_scan", return_value=[80]), \
             patch.object(db, "tech_for_host", return_value=[]):
            findings = port_scan.run(self.project, self.root)
        open_ports = [f for f in findings if f.kind == "open_port"]
        self.assertEqual(len(open_ports), 1)
        raw = _json.loads(open_ports[0].raw_json)
        self.assertEqual(raw["source"], "stdlib-connect")
        self.assertIn("degraded", raw["coverage"])


class Test147HttpxTd(ProjectCase):
    """14.7: httpx -td merged with banner/body signatures."""

    def test_td_parsing(self):
        from app.collectors import tech_fingerprint
        from app.collectors._shell import ShellResult
        from app.collectors import _shell
        lines = ('{"host": "a.example.test", "tech": ["nginx", "WordPress"]}\n'
                 'not json\n'
                 '{"host": "b.example.test", "tech": "nginx"}\n'
                 '{"nonsense": 1}\n')
        with patch.object(_shell, "run",
                          return_value=ShellResult(0, lines, "", False)):
            out = tech_fingerprint._via_httpx_td(["a.example.test"], self.root)
        self.assertEqual(out, {"a.example.test": ["WordPress", "nginx"]})

    def test_td_missing_binary_is_none(self):
        from app.collectors import tech_fingerprint
        with patch.object(tech_fingerprint._shell, "run", return_value=_missing("httpx")):
            self.assertIsNone(tech_fingerprint._via_httpx_td(["a.example.test"],
                                                             self.root))

    def test_merge_with_banner(self):
        from app.collectors import tech_fingerprint
        sid = db.create_scan(self.project.db_path)
        db.upsert_host(self.project.db_path, "example.test", "example.test", sid)
        with runtime.run_context(self.project), \
             patch.object(tech_fingerprint, "_via_httpx_td",
                          return_value={"example.test": ["nginx", "WordPress"]}), \
             patch.object(tech_fingerprint, "_via_whatweb", return_value=None), \
             patch.object(tech_fingerprint, "_probe",
                          return_value=({"server": "nginx/1.24"}, "<html>wp-content</html>", [])):
            findings = tech_fingerprint.run(self.project, self.root)
        by_value = {f.value for f in findings}
        self.assertIn("nginx/1.24", by_value)   # banner (versioned)
        self.assertIn("nginx", by_value)        # httpx-td (confirmation)
        self.assertIn("WordPress", by_value)    # both agree, one row
        self.assertEqual(len([f for f in findings if f.value == "WordPress"]), 1)
        sources = {f.value: __import__("json").loads(f.raw_json)["source"]
                   for f in findings}
        self.assertEqual(sources["nginx"], "httpx-td")
        self.assertEqual(sources["nginx/1.24"], "banner-grab")

    def test_absent_httpx_keeps_current_behavior(self):
        from app.collectors import tech_fingerprint
        sid = db.create_scan(self.project.db_path)
        db.upsert_host(self.project.db_path, "example.test", "example.test", sid)
        with runtime.run_context(self.project), \
             patch.object(tech_fingerprint, "_via_httpx_td", return_value=None), \
             patch.object(tech_fingerprint, "_via_whatweb", return_value=None), \
             patch.object(tech_fingerprint, "_probe",
                          return_value=({"server": "nginx"}, "plain", [])):
            findings = tech_fingerprint.run(self.project, self.root)
        self.assertEqual([(f.value, __import__("json").loads(f.raw_json)["source"])
                          for f in findings], [("nginx", "banner-grab")])


class Test148CsrfJar(ProjectCase):
    """14.8: shared cookie-jar + CSRF fetch lets checks reach real verdicts."""

    TOKEN = "tok-k7-secret-value"

    def _serve(self):
        token = self.TOKEN

        class Handler(BaseHTTPRequestHandler):
            def _form(self):
                return ('<form><input type="hidden" name="csrfmiddlewaretoken" '
                        f'value="{token}">'
                        '<meta name="csrf-token" content="meta-abc-1">'
                        '<input name="otp"></form>').encode()

            def _check(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length).decode()
                cookies = self.headers.get("Cookie", "")
                params = urllib.parse.parse_qs(body)
                good = (f"csrfmiddlewaretoken={token}" in body.replace("%3D", "=")
                        or params.get("csrfmiddlewaretoken") == [token])
                return good and "sid=sess-1" in cookies, params

            def do_GET(self):
                data = self._form()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Set-Cookie", "sid=sess-1; Path=/")
                self.send_header("Set-Cookie", "csrftoken=ct-9; Path=/")
                self.end_headers()
                self.wfile.write(data)

            def _reply(self, code, body, cookie=None, location=None):
                data = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data)))
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                if location:
                    self.send_header("Location", location)
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                ok, params = self._check()
                if not ok:
                    self._reply(419, "csrf required")
                    return
                if self.path == "/otp":
                    self._reply(200, "wrong code, try again")
                elif urllib.parse.urlsplit(self.path).path == "/login":
                    self._reply(302, "", cookie="sid=sess-2; Path=/",
                                location="/home")
                elif self.path == "/spray":
                    user = (params.get("username") or [""])[0]
                    pw = (params.get("password") or [""])[0]
                    if user == "victim" and pw == "Password123":
                        self._reply(302, "", location="/dashboard")
                    else:
                        self._reply(200, "login failed")
                else:
                    self._reply(404, "nope")

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        return server.server_port

    def _project127(self):
        from app.models import Project
        from app import scope
        scope.write_scope(self.root, ["=127.0.0.1"])
        return Project("f148", "127.0.0.1", self.root,
                       self.root / "project.db", self.root / ".scope")

    def test_fetch_form_state_parsing(self):
        from app import checks
        port = self._serve()
        project = self._project127()
        with runtime.run_context(project, scope_lines=["=127.0.0.1"]):
            cookies, fields = checks.fetch_form_state(
                f"http://127.0.0.1:{port}/otp", project)
        self.assertEqual(cookies, {"sid": "sess-1", "csrftoken": "ct-9"})
        self.assertEqual(fields["csrfmiddlewaretoken"], self.TOKEN)
        self.assertEqual(fields["meta-csrf-token"], "meta-abc-1")

    def test_fetch_form_state_unreachable_and_scope(self):
        from app import checks
        project = self._project127()
        with runtime.run_context(project, scope_lines=["=127.0.0.1"]):
            self.assertEqual(checks.fetch_form_state("http://127.0.0.1:9/nope", project),
                             ({}, {}))
            with self.assertRaises(PermissionError):
                checks.fetch_form_state("http://evil.test/", project)

    def test_otp_reaches_verdict_with_csrf(self):
        from app import checks
        port = self._serve()
        project = self._project127()
        with runtime.run_context(project, scope_lines=["=127.0.0.1"]):
            result = checks.check_otp_rate_limit(
                {"hostname": "127.0.0.1"},
                {"url": f"http://127.0.0.1:{port}/otp", "attempts": "2",
                 "delay": "1", "confirm": "on"}, project)
        # identical 200s, no throttle: a REAL confirmed verdict, not inconclusive
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("csrf_fields", result.evidence)
        self.assertNotIn(self.TOKEN, result.evidence)

    def test_session_rotation_with_csrf(self):
        from app import checks
        port = self._serve()
        project = self._project127()
        with runtime.run_context(project, scope_lines=["=127.0.0.1"]):
            result = checks.check_session_fixation(
                {"hostname": "127.0.0.1"},
                {"url": f"http://127.0.0.1:{port}/login", "username": "victim",
                 "password": "testpass", "confirm": "on"}, project)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("rotated", result.evidence)
        self.assertNotIn(self.TOKEN, result.evidence)

    def test_spray_confirms_weak_password_with_csrf(self):
        from app import checks
        port = self._serve()
        project = self._project127()
        with runtime.run_context(project, scope_lines=["=127.0.0.1"]):
            result = checks.check_password_spray(
                {"hostname": "127.0.0.1"},
                {"url": f"http://127.0.0.1:{port}/spray",
                 "usernames": "nobody\nvictim", "passwords": "Password123",
                 "confirm": "on"}, project)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("victim", result.summary)
        self.assertNotIn("Password123", result.evidence)
        self.assertNotIn(self.TOKEN, result.evidence)


class TestLookAuthenticated(unittest.TestCase):
    """C-4: login success is decided structurally, not by English words."""

    def test_redirect_away_from_the_login_path_is_granted(self):
        from app import checks
        self.assertTrue(checks._looks_authenticated(
            302, {"location": "/workspace"}, "", login_path="/login"))

    def test_redirect_back_to_the_login_path_is_denied(self):
        from app import checks
        self.assertFalse(checks._looks_authenticated(
            302, {"location": "/login?error=1"}, "", login_path="/login"))

    def test_redirect_to_a_failure_path_is_denied(self):
        from app import checks
        self.assertFalse(checks._looks_authenticated(
            302, {"location": "/failed"}, "", login_path="/anmelden"))

    def test_non_english_page_with_a_new_session_cookie_is_granted(self):
        from app import checks
        body = "<html><body>\u0645\u0631\u062d\u0628\u0627 \u0645\u062d\u0645\u062f</body></html>"
        self.assertTrue(checks._looks_authenticated(
            200, {"set-cookie": "sid=abc; Path=/"}, body,
            login_path="/login", prior_cookies={"csrf": "t"}))

    def test_analytics_cookie_alone_is_not_session_evidence(self):
        from app import checks
        body = "<html><body>please try again</body></html>"
        self.assertFalse(checks._looks_authenticated(
            200, {"set-cookie": "_ga=GA1.2.3; Path=/"}, body,
            login_path="/login"))

    def test_json_api_token_is_granted(self):
        from app import checks
        self.assertTrue(checks._looks_authenticated(
            200, {}, '{"access_token": "eyJhbGciOiJIUzI1NiJ9.abc"}',
            login_path="/api/login"))

    def test_json_error_bodies_are_denied(self):
        from app import checks
        for body in ('{"error": "invalid"}',
                     '{"authenticated": false}',
                     '{"token": ""}',
                     '{"auth": "invalid credentials"}'):
            self.assertFalse(checks._looks_authenticated(
                200, {}, body, login_path="/api/login"), body)

    def test_login_form_still_present_is_denied(self):
        from app import checks
        body = ('<form><input type="text" name="u">'
                '<input type="password" name="p"></form>')
        self.assertFalse(checks._looks_authenticated(
            200, {"set-cookie": "sid=abc"}, body, login_path="/login"))

    def test_legacy_english_marker_with_cookie_still_works(self):
        from app import checks
        self.assertTrue(checks._looks_authenticated(
            200, {"set-cookie": "sid=abc"}, "<h1>Welcome back</h1>"))

    def test_plain_body_text_alone_is_never_granted(self):
        from app import checks
        self.assertFalse(checks._looks_authenticated(
            200, {}, "<h1>Welcome to your dashboard</h1>"))


class Test149TlsContext(ProjectCase):
    """14.9: detection-only TLS context + real HTTPS ports (never just 443)."""

    def test_detection_context_is_permissive_and_single_use(self):
        import inspect
        import ssl as _ssl
        from app import checks
        ctx = checks._detection_tls_context()
        self.assertIsInstance(ctx, _ssl.SSLContext)
        self.assertFalse(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, _ssl.CERT_NONE)
        self.assertLessEqual(ctx.minimum_version.value,
                             _ssl.TLSVersion.TLSv1_2.value)
        callers = []
        for name, fn in vars(checks).items():
            if not (inspect.isfunction(fn) and getattr(fn, "__module__", "")
                    == "app.checks"):
                continue
            try:
                src = inspect.getsource(fn)
            except (OSError, TypeError, KeyError):
                continue
            if "_detection_tls_context" in src and name != "_detection_tls_context":
                callers.append(name)
        self.assertEqual(callers, ["_tls_info"])
        self.assertNotIn("ssl.create_default_context(",
                         inspect.getsource(checks._tls_info))

    def _seed_ports(self, *ports):
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, "example.test", "example.test", sid)
        import json as _json
        for port, service in ports:
            db.add_finding(self.project.db_path, sid, hid, None, "CONFIG",
                           "open_port", f"example.test:{port}",
                           _json.dumps({"port": port, "service": service}))

    def test_https_ports_from_findings(self):
        from app import checks
        self._seed_ports((443, "https"), (8443, "http"), (22, "ssh"),
                         (3306, "mysql"), (9443, "https"))
        self.assertEqual(checks._https_ports(self.project, "example.test"),
                         [443, 8443, 9443])
        self.assertEqual(checks._https_ports(self.project, "other.test"), [443])

    def test_https_ports_capped(self):
        from app import checks
        self._seed_ports(*[(8000 + i, "https") for i in range(6)])
        self.assertEqual(len(checks._https_ports(self.project, "example.test")), 4)

    def test_weak_tls11_on_8443_confirmed(self):
        from app import checks
        self._seed_ports((443, "https"), (8443, "https"))
        def fake_tls(host, port=443):
            if port == 8443:
                return {"tls_version": "TLSv1.1", "cipher": "ECDHE-RSA-AES256-SHA"}
            return {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"}
        with runtime.run_context(self.project), \
             patch.object(checks, "_tls_info", side_effect=fake_tls):
            result = checks.check_heartbleed_weak_ssl({"hostname": "example.test"},
                                                      {}, self.project)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("8443:TLSv1.1", result.summary)

    def test_all_ports_fail_is_inconclusive(self):
        from app import checks
        with runtime.run_context(self.project), \
             patch.object(checks, "_tls_info", side_effect=OSError("no route")):
            result = checks.check_heartbleed_weak_ssl({"hostname": "example.test"},
                                                      {}, self.project)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("handshake failed", result.summary)

    def test_heartbleed_fingerprint_half_kept(self):
        from app import checks
        with runtime.run_context(self.project), \
             patch.object(checks, "_tls_info",
                          return_value={"tls_version": "TLSv1.2",
                                        "cipher": "ECDHE-RSA-AES128-SHA"}), \
             patch.object(db, "tech_for_host",
                          return_value=[{"software_name": "OpenSSL",
                                         "version": "1.0.1f"}]):
            result = checks.check_heartbleed_weak_ssl({"hostname": "example.test"},
                                                      {}, self.project)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("Heartbleed range", result.summary)


class Test1410MatcherLfiBudget(ProjectCase):
    """14.10: word-boundary matcher, wider LFI signs, per-host param budget."""

    def _pb(self, indicator, context=None):
        from app.playbook_engine import Playbook
        return Playbook.model_validate({
            "id": "t-probe", "category": "INFO",
            "trigger": {"indicator": indicator, "context": context},
            "technique": "probe the thing",
            "confidence": "low", "severity": "info", "source": "test"})

    def _finding(self, value, kind="endpoint", raw="{}", path=None):
        return {"id": 1, "hostname": "example.test", "kind": kind,
                "value": value, "endpoint_path": path,
                "category": "INFO", "raw_json": raw}

    def test_substring_no_longer_matches(self):
        from app.playbook_engine import match_score
        pb = self._pb("auth bypass on login")
        score, _ = match_score(pb, self._finding("author bio page"))
        self.assertEqual(score, 0.0)
        score2, _ = match_score(self._pb("OAuth authorization flow"),
                                self._finding("author bio page"))
        self.assertEqual(score2, 0.0)

    @staticmethod
    def _pe_threshold():
        from app.playbook_engine import SUGGEST_THRESHOLD
        return SUGGEST_THRESHOLD

    def test_token_positive_control(self):
        from app.playbook_engine import match_score, SUGGEST_THRESHOLD
        pb = self._pb("auth bypass on login", context="HTTP 401")
        # Two independent Tier A signals from DIFFERENT fields (value + path)
        # are the documented threshold; one field's words alone never admit,
        # and a bare status no longer corroborates route words.
        score, matched = match_score(
            pb, self._finding("auth bypass attempt at login HTTP 401",
                              path="/login"))
        self.assertGreaterEqual(score, SUGGEST_THRESHOLD)
        self.assertIn("auth [Tier A]", matched)

    def test_raw_json_weight_reduced(self):
        from app.playbook_engine import match_all, match_score
        # Evidence-tier era: the pair needs a Tier B token, so the fixture
        # carries a CVE; raw_json-only evidence keeps its documented 0.25
        # multiplier and stays below the gate.
        pb = self._pb("xyzzy", context="CVE-2020-0001")
        direct = self._finding("xyzzy here CVE-2020-0001")
        via_json = self._finding("nothing relevant",
                                 raw='{"note": "xyzzy inside"}')
        score_direct, _ = match_score(pb, direct)
        score_json, _ = match_score(pb, via_json)
        self.assertGreaterEqual(score_direct, self._pe_threshold())
        self.assertLess(score_json, self._pe_threshold())
        got = match_all([pb], [dict(direct, id=1), dict(via_json, id=2)])
        self.assertEqual([(s.finding_id, s.playbook_id) for s in got],
                         [(1, "t-probe")])

    def test_seed_playbooks_still_fire(self):
        from app import playbook_engine
        lib = {pb.id: pb for pb in playbook_engine.load_playbooks()}
        self.assertGreaterEqual(len(lib), 16)
        pairs = [
            ("heartbleed-weak-ssl", self._finding(
                "webhost serves HTTPS on 443 CVE-2014-0160", kind="live_host")),
            # The draft documents the Allow/Public header of the OPTIONS
            # response, so the fixture carries that observed header: prose
            # about OPTIONS alone is not a mechanism.
            ("http-methods-xst", self._finding(
                "live host responds to OPTIONS", kind="live_host",
                raw='{"response": {"anon": {"status": 200, "headers": '
                    '{"allow": "GET, POST, OPTIONS, TRACE"}}}}')),
            ("shellshock-cgi-probe", self._finding(
                "host/cgi-bin/run CVE-2014-6271", kind="endpoint")),
            ("jwt-alg-none-bypass", self._finding(
                "JWT token found in Authorization header cookie")),
        ]
        for pid, finding in pairs:
            score, _ = playbook_engine.match_score(lib[pid], finding)
            self.assertGreaterEqual(
                score, playbook_engine.SUGGEST_THRESHOLD, pid)

    def test_lfi_signatures(self):
        import re
        from app.fuzzer.runner import LFI_SIGNS
        bodies = [
            "root:$6$saltsalt$hashhash:18000:0:99999:7:::",
            "[boot loader]\ntimeout=30",
            "[fonts]\nvgafix.fon",
            "DOCUMENT_ROOT=/x PATH=/proc/self/environ end",
            '<?php echo "pwned";',
            "C:\\windows\\win.ini loaded",
        ]
        for body in bodies:
            self.assertTrue(any(re.search(p, body) for p in LFI_SIGNS), body)
        clean = "<html><body>hello world</body></html>"
        self.assertFalse(any(re.search(p, clean) for p in LFI_SIGNS))

    def test_param_budget_is_per_host(self):
        from app.collectors import param_discovery
        sid = db.create_scan(self.project.db_path)
        hosts = {}
        for host in ("a.example.test", "b.example.test"):
            hid = db.upsert_host(self.project.db_path, host, "example.test", sid)
            hosts[host] = hid
            for path in ("/p1", "/p2", "/p3"):
                db.add_endpoint(self.project.db_path, hid, path, sid, source="crawler")
        calls: dict[str, int] = {}

        def fake_get(url):
            if "?" in url:
                host = urllib.parse.urlsplit(url).hostname or ""
                calls[host] = calls.get(host, 0) + 1
                return 200, url, ""  # URL carries the canary marker -> reflected
            return 200, "base ok", ""

        with runtime.run_context(self.project), \
             patch.object(param_discovery, "_get", side_effect=fake_get), \
             patch.object(param_discovery, "_param_names",
                          return_value=["a", "b", "c", "d"]), \
             patch.object(param_discovery, "MAX_PROBES_PER_HOST", 3), \
             patch.object(param_discovery, "SLEEP", 0):
            findings = param_discovery.run(self.project, self.root)
        # each host mined its fair share — the second host is never starved
        self.assertEqual(calls.get("a.example.test"), 3)
        self.assertEqual(calls.get("b.example.test"), 3)
        self.assertEqual(len(findings), 6)


class TestDoubleGateLoudChecks(ProjectCase):
    """Closing guard for the §14.0 residual: every loud check must carry
    BOTH gates — requires_second_confirmation:true in its YAML file AND a
    required confirm checkbox in INPUT_SPECS. Either one alone still blocks
    chat auto-execution, but losing one silently would halve the defense;
    this test fails loudly on the first missing gate so no future edit can
    drop either without noticing. It also proves the chat layer refuses every
    one of them end-to-end (operator_input_required, never execution).

    Beyond the six loud §14.2 tools, the list carries the two playbooks the
    classification rule (AGENTS.md) also makes critical: an AUTHN-category
    token forgery and an RCE-family CGI probe. Both used to run on a single
    Approve click."""

    LOUD = ("sqlmap-injection-probe", "dalfox-xss-probe", "ssti-probe",
            "command-injection-probe", "http-smuggling-probe",
            "password-spray-check", "jwt-alg-none-bypass",
            "shellshock-cgi-probe")

    def test_both_gates_on_all_loud(self):
        from app import checks
        from app.playbook_engine import load_playbooks
        lib = {pb.id: pb for pb in load_playbooks()}
        failures = []
        for pid in self.LOUD:
            pb = lib.get(pid)
            if pb is None:
                failures.append(f"{pid}: playbook YAML missing from library")
                continue
            if not pb.requires_second_confirmation:
                failures.append(f"{pid}: YAML requires_second_confirmation is not true")
            confirms = [f for f in checks.needs_input(pid) if f.name == "confirm"]
            if not confirms:
                failures.append(f"{pid}: no confirm field in INPUT_SPECS")
            elif not (confirms[0].required and confirms[0].kind == "checkbox"):
                failures.append(f"{pid}: confirm field is not a required checkbox")
            if not checks.needs_second_confirmation(pid):
                failures.append(f"{pid}: needs_second_confirmation() disagrees "
                                f"with the YAML file")
        self.assertEqual(failures, [])

    def test_chat_refuses_all_loud(self):
        from app import ai_control
        refused = []
        with runtime.run_context(self.project):
            ctx = ai_control.ControlContext(self.project, "req-gate", "", "test")
            for pid in self.LOUD:
                sid = db.create_scan(self.project.db_path)
                hid = db.upsert_host(self.project.db_path, "example.test",
                                     "example.test", sid)
                fid = db.add_finding(self.project.db_path, sid, hid, None,
                                     "INFO", "test", "value", "{}")
                mid = db.add_match(self.project.db_path, fid, pid, "suggested")
                out = ctx._check(mid)
                if out.get("status") != "operator_input_required" or "/approve" not in out.get("url", ""):
                    refused.append(f"{pid}: got {out.get('status')}")
        self.assertEqual(refused, [])


class TestToolCookieCarriage(ProjectCase):
    """Tool checks reuse the shared cookie jar (fix verification).

    With a jar: the --cookie flag + value reach the tool command, and only
    cookie NAMES reach the evidence. Without: the command is byte-identical
    to the pre-fix shape (additive, no behavior change).
    """

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/s",
                "category": "INPVAL", "kind": "endpoint",
                "value": "example.test/s", "raw_json": "{}"}

    def _run_cmd(self, func, url, param):
        from app import checks
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        seen = {}

        def fake(cmd, timeout=None, **kwargs):
            seen["cmd"] = list(cmd)
            if "-r" in cmd:
                path = cmd[cmd.index("-r") + 1]
                seen["request"] = Path(path).read_text(encoding="utf-8")
                seen["request_path"] = path
            return ShellResult(0, "checked... appears to be injectable (delay)",
                               "", None)

        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state",
                             return_value=({"sid": "sess-1", "csrftoken": "ct-9"}, {})), \
                patch.object(_shell, "run", side_effect=fake):
            result = func(self._finding(),
                          {"url": url, "param": param, "confirm": "on"},
                          self.project)
        return result, seen

    def test_sqlmap_sends_cookie(self):
        from app import checks
        self.addCleanup(lambda: None)
        result, seen = self._run_cmd(checks.check_sqlmap_injection,
                                     "http://example.test/s?id=1", "id")
        cmd = seen["cmd"]
        # A-11: cookies ride the -r request file, never the argv.
        self.assertIn("-r", cmd)
        self.assertNotIn("--cookie", cmd)
        self.assertIn("Cookie: sid=sess-1; csrftoken=ct-9", seen["request"])
        self.assertNotIn("sess-1", " ".join(cmd))
        self.assertFalse(Path(seen["request_path"]).exists())
        self.assertNotIn("sess-1", result.evidence)
        self.assertIn("cookies=[csrftoken,sid]", result.evidence)

    def test_dalfox_sends_cookie(self):
        from app import checks
        _, seen = self._run_cmd(checks.check_dalfox_xss,
                                "http://example.test/s?q=1", "q")
        cmd = seen["cmd"]
        self.assertIn("--cookies", cmd)
        self.assertNotIn("--cookie", cmd)
        self.assertIn("sid=sess-1", " ".join(cmd))

    def test_dalfox_flag_drift_retries_with_v2_cookie(self):
        from app import checks
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        seen = []

        def fake(cmd, timeout=None, **kwargs):
            seen.append(list(cmd))
            if len(seen) == 1:
                return ShellResult(1, "", "Error: unknown flag: --cookies", None)
            return ShellResult(0, "[V] param q reflected", "", None)

        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state",
                             side_effect=AssertionError("jar fetched")), \
                patch.object(_shell, "run", side_effect=fake):
            result = checks.check_dalfox_xss(
                self._finding(),
                {"url": "http://example.test/s?q=1", "param": "q",
                 "cookie": "sid=sess-1", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(seen), 2)
        self.assertIn("--cookies", seen[0])
        self.assertIn("--cookie", seen[1])
        self.assertNotIn("--cookies", seen[1])
        self.assertIn("sid=sess-1", " ".join(seen[1]))
        self.assertIn("v2 fallback used (url --cookie)", result.evidence)

    def test_dalfox_flag_drift_on_both_passes_stays_inconclusive(self):
        from app import checks
        from app.collectors import _shell
        from app.collectors._shell import ShellResult

        def fake(cmd, timeout=None, **kwargs):
            return ShellResult(2, "", "error: unexpected argument '--cookie' found",
                               None)

        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state",
                             side_effect=AssertionError("jar fetched")), \
                patch.object(_shell, "run", side_effect=fake):
            result = checks.check_dalfox_xss(
                self._finding(),
                {"url": "http://example.test/s?q=1", "param": "q",
                 "cookie": "sid=sess-1", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("version drift", result.summary)
        self.assertIn("pass1:", result.evidence)
        self.assertIn("pass2:", result.evidence)

    def test_commix_sends_cookie(self):
        from app import checks
        _, seen = self._run_cmd(checks.check_commix_injection,
                                "http://example.test/ping", "host")
        cmd = seen["cmd"]
        self.assertIn("--cookie", cmd)
        self.assertIn("sid=sess-1", " ".join(cmd))
        self.assertIn("--technique=rt", cmd)
        self.assertIn("--disable-coloring", cmd)

    def test_empty_jar_keeps_old_command(self):
        from app import checks
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        seen = {}

        def fake(cmd, timeout=None, **kwargs):
            seen["cmd"] = list(cmd)
            return ShellResult(0, "not vulnerable", "", None)

        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run", side_effect=fake):
            result = checks.check_dalfox_xss(
                self._finding(),
                {"url": "http://example.test/s?q=1", "param": "q", "confirm": "on"},
                self.project)
        self.assertNotIn("--cookie", seen["cmd"])
        self.assertEqual(seen["cmd"][:4],
                         ["dalfox", "scan", "http://example.test/s?q=1", "-p"])
        self.assertIn("cookies=none", result.evidence)

    def test_fetch_scope_refusal_is_error(self):
        from app import checks
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state",
                             side_effect=PermissionError("out of scope")):
            result = checks.check_sqlmap_injection(
                self._finding(),
                {"url": "http://example.test/s", "param": "id", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope", result.summary)


class TestOperatorCookieInputs(ProjectCase):
    """The optional `cookie` input wins over the anonymous jar (lab fix).

    Authenticated modules (PracticeA) can never be reached with fetched
    anonymous cookies, so the operator can paste their own session cookie
    — sent to the tool as-is, names only in evidence, CR/LF refused.
    """

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/s",
                "category": "INPVAL", "kind": "endpoint",
                "value": "example.test/s", "raw_json": "{}"}

    def test_sqlmap_operator_cookie_wins_and_jar_skipped(self):
        from app import checks
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        seen = {}

        def fake(cmd, timeout=None, **kwargs):
            seen["cmd"] = list(cmd)
            if "-r" in cmd:
                seen["request"] = Path(
                    cmd[cmd.index("-r") + 1]).read_text(encoding="utf-8")
            return ShellResult(0, "Parameter 'id' is 'Generic UNION query' "
                                   "injectable", "", None)

        def jar_must_not_run(*args, **kwargs):
            raise AssertionError("fetch_form_state ran despite operator cookie")

        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state",
                             side_effect=jar_must_not_run), \
                patch.object(_shell, "run", side_effect=fake):
            result = checks.check_sqlmap_injection(
                self._finding(),
                {"url": "http://example.test/s?id=1", "param": "id",
                 "cookie": "PHPSESSID=abc123; security=low", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "confirmed")
        # A-11: operator cookie also rides the -r file, not the argv.
        self.assertNotIn("--cookie", seen["cmd"])
        self.assertNotIn("abc123", " ".join(seen["cmd"]))
        self.assertIn("Cookie: PHPSESSID=abc123; security=low",
                      seen["request"])
        self.assertIn("cookies=[operator:PHPSESSID,security]", result.evidence)
        self.assertNotIn("abc123", result.evidence)

    def test_dalfox_and_commix_operator_cookie_reach_cmd(self):
        from app import checks
        from app.collectors import _shell
        from app.collectors._shell import ShellResult
        cases = (
            (checks.check_dalfox_xss, "http://example.test/s?q=1", "q",
             "not vulnerable", "--cookies"),
            (checks.check_commix_injection, "http://example.test/ping", "host",
             "do not appear to be injectable", "--cookie"),
        )
        for func, url, param, output, flag in cases:
            seen = {}

            def fake(cmd, timeout=None, _out=output):
                seen["cmd"] = list(cmd)
                return ShellResult(0, _out, "", None)

            with runtime.run_context(self.project), \
                    patch.object(checks, "fetch_form_state",
                                 side_effect=AssertionError("jar fetched")), \
                    patch.object(_shell, "run", side_effect=fake):
                result = func(self._finding(),
                              {"url": url, "param": param,
                               "cookie": "sid=sess-op; csrftoken=ct-1",
                               "confirm": "on"},
                              self.project)
            self.assertEqual(result.verdict, "not_found")
            self.assertIn(flag, seen["cmd"])
            self.assertIn("sid=sess-op; csrftoken=ct-1", " ".join(seen["cmd"]))
            self.assertNotIn("sess-op", result.evidence)

    def test_cookie_crlf_rejected_before_any_request(self):
        from app import checks
        with runtime.run_context(self.project):
            result = checks.check_dalfox_xss(
                self._finding(),
                {"url": "http://example.test/s?q=1", "param": "q",
                 "cookie": "sid=1\r\nX-Inject: 1", "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "error")
        self.assertIn("single line", result.summary)

    def test_cookie_field_present_on_the_three_tool_checks(self):
        from app import checks
        for pid in ("sqlmap-injection-probe", "dalfox-xss-probe",
                    "command-injection-probe"):
            names = [f.name for f in checks.needs_input(pid)]
            self.assertIn("cookie", names)
        names = [f.name for f in checks.needs_input("command-injection-probe")]
        self.assertIn("data", names)


if __name__ == "__main__":
    unittest.main()
