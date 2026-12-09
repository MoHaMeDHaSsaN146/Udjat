"""Named request-header profiles: store, selection, injection and warnings."""

import os
import threading
import urllib.request
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from app import headers, runtime, scope
from app.collectors import _shell
from test_regressions import ProjectCase


class HeaderStoreTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.store = self.root / "header_profiles.json"
        patcher = patch.dict(os.environ, {headers.STORE_ENV: str(self.store)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_create_list_update_delete(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"})
        self.assertEqual(profile["id"], "intigriti")
        self.assertTrue(profile["required"])
        self.assertEqual(headers.get("intigriti")["headers"],
                         {"X-Intigriti-Username": "anubis_x"})

        updated = headers.create("Intigriti researcher",
                                 {"X-Intigriti-Username": "anubis_x"},
                                 profile_id="intigriti", required=False)
        self.assertFalse(updated["required"])
        self.assertEqual(headers.list_profiles()[0]["name"],
                         "Intigriti researcher")

        self.assertTrue(headers.delete("intigriti"))
        self.assertIsNone(headers.get("intigriti"))
        self.assertFalse(headers.delete("intigriti"))

    def test_invalid_inputs_are_refused(self):
        for name, values in [
            ("", {"X-A": "1"}),
            ("ok", {}),
            ("ok", {"Bad Header": "1"}),
            ("ok", {"X-A": ""}),
            ("ok", {"X-A": "v\r\nX-B: 2"}),
            ("ok", {"Authorization": "token\nX-Evil: 1"}),
        ]:
            with self.subTest(name=name, headers=values):
                with self.assertRaises(headers.ProfileError):
                    headers.create(name, values)

    def test_duplicate_names_are_refused(self):
        headers.create("Intigriti", {"X-A": "1"})
        with self.assertRaises(headers.ProfileError):
            headers.create("intigriti", {"X-B": "2"})

    def test_project_selection_and_missing_profile(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"})
        headers.set_project_profile(self.project, profile["id"])
        self.assertEqual(headers.project_headers(self.project),
                         {"X-Intigriti-Username": "anubis_x"})
        self.assertEqual(headers.project_problem(self.project), "")
        self.assertTrue(headers.project_required(self.project))

        headers.delete(profile["id"])
        self.assertEqual(headers.project_headers(self.project), {})
        self.assertIn("no longer exists", headers.project_problem(self.project))

    def test_corrupt_store_reads_as_empty(self):
        self.store.write_text("{not json", encoding="utf-8")
        self.assertEqual(headers.list_profiles(), [])


class ShellHeaderTests(HeaderStoreTests):
    def _httpx(self):
        return ["httpx", "-l", "in.txt", "-silent", "-json", "-td",
                "-http-proxy", "http://127.0.0.1:9", "-rl", "5"]

    def _wpscan(self):
        return ["wpscan", "--url", "https://example.test", "--format", "json",
                "--output", "o.json", "--stealthy", "--disable-tls-checks",
                "--enumerate", "vp"]

    def test_httpx_gets_every_header(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"})
        headers.set_project_profile(self.project, profile["id"])
        with patch.object(_shell, "_run_ctx",
                          return_value={"project": self.project}):
            cmd, warning, level = _shell._project_header_flags(self._httpx())
        self.assertIsNone(warning)
        self.assertIsNone(level)
        self.assertIn("-H", cmd)
        self.assertIn("X-Intigriti-Username: anubis_x", cmd)

    def test_required_profile_blocks_a_tool_that_cannot_carry_the_header(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"})
        headers.set_project_profile(self.project, profile["id"])
        with patch.object(_shell, "_run_ctx",
                          return_value={"project": self.project}):
            cmd, warning, level = _shell._project_header_flags(self._wpscan())
        self.assertIsNone(cmd)
        self.assertIn("HEADER NOT APPLIED", warning)
        self.assertIn("wpscan", warning)
        self.assertIn("not run", warning)
        # The value must never appear in a warning/log line.
        self.assertNotIn("anubis_x", warning)
        self.assertEqual(level, "blocked")

    def test_dns_tool_is_not_warned_about_an_http_header(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"})
        headers.set_project_profile(self.project, profile["id"])
        cmd = ["dnsx", "-l", "in.txt", "-json", "-silent", "-rl", "5"]
        with patch.object(_shell, "_run_ctx",
                          return_value={"project": self.project}):
            out, warning, level = _shell._project_header_flags(cmd)
        self.assertEqual(out, cmd)
        self.assertIsNone(warning)
        self.assertIsNone(level)

    def test_optional_profile_runs_the_tool_with_a_note(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"},
                                 required=False)
        headers.set_project_profile(self.project, profile["id"])
        original = self._wpscan()
        with patch.object(_shell, "_run_ctx",
                          return_value={"project": self.project}):
            cmd, warning, level = _shell._project_header_flags(original)
        self.assertEqual(cmd, original)
        self.assertIn("optional", warning)
        self.assertEqual(level, "note")


class UrlopenHeaderTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.store = self.root / "headers.json"
        patcher = patch.dict(os.environ, {headers.STORE_ENV: str(self.store)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.seen = {}
        seen = self.seen

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen["profile"] = self.headers.get("X-Intigriti-Username")
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/page"
        scope.write_scope(self.root, [self.url])

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(3)
        self.server.server_close()
        super().tearDown()

    def test_profile_header_reaches_the_request(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"})
        headers.set_project_profile(self.project, profile["id"])
        with runtime.run_context(self.project):
            with scope.urlopen(self.url, timeout=3) as response:
                self.assertEqual(response.status, 200)
                response.read()
        self.assertEqual(self.seen["profile"], "anubis_x")

    def test_explicit_header_wins(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"})
        headers.set_project_profile(self.project, profile["id"])
        request = urllib.request.Request(
            self.url, headers={"X-Intigriti-Username": "explicit"})
        with runtime.run_context(self.project):
            with scope.urlopen(request, timeout=3) as response:
                response.read()
        self.assertEqual(self.seen["profile"], "explicit")

    def test_missing_optional_profile_warns_and_still_sends(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"},
                                 required=False)
        headers.set_project_profile(self.project, profile["id"])
        headers.delete(profile["id"])
        with runtime.run_context(self.project):
            with scope.urlopen(self.url, timeout=3) as response:
                self.assertEqual(response.status, 200)
                response.read()
        self.assertIsNone(self.seen["profile"])

    def test_missing_required_profile_refuses_the_request(self):
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"})
        headers.set_project_profile(self.project, profile["id"])
        headers.delete(profile["id"])
        with runtime.run_context(self.project):
            with self.assertRaises(PermissionError):
                scope.urlopen(self.url, timeout=3)
        self.assertIsNone(self.seen.get("profile"))


if __name__ == "__main__":
    unittest.main()
