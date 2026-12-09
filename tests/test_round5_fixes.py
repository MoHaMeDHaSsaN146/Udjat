"""Regression tests for the 2026-12-09 precision and compliance round.

These are the negative controls for the fixes that changed a verdict or a
gate.  They are pure/local: no target request, no external binary.
"""

from __future__ import annotations

import json
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from app import headers as header_store
from app import program
from app.collectors import _shell, dns_enum, saas_tool_detect, wayback_urls
from app.models import Project


def _project(tmp: str) -> Project:
    root = Path(tmp)
    return Project(name="round5", root_target="example.test",
                   project_dir=root, db_path=root / "project.db",
                   scope_path=root / ".scope")


class HeaderGateTests(unittest.TestCase):
    def setUp(self):
        self.project = object()

    def _gate(self, argv, *, required=True, pairs=None):
        pairs = {"X-Intigriti-Username": "anubis_x"} if pairs is None else pairs
        with mock.patch.object(_shell, "_run_ctx",
                               return_value={"project": self.project}), \
             mock.patch.object(header_store, "project_problem", return_value=""), \
             mock.patch.object(header_store, "project_headers", return_value=pairs), \
             mock.patch.object(header_store, "project_required",
                               return_value=required):
            return _shell._project_header_flags(list(argv))

    def test_sqlmap_receives_the_required_header(self):
        cmd, warning, level = self._gate(["sqlmap", "-u", "http://example.test/"])
        self.assertIsNotNone(cmd)
        self.assertIsNone(warning)
        self.assertIsNone(level)
        self.assertEqual(cmd[-2:], ["--headers",
                                    "X-Intigriti-Username: anubis_x"])

    def test_unknown_http_tool_is_refused_when_required(self):
        cmd, warning, level = self._gate(["mystery-scanner", "http://example.test/"])
        self.assertIsNone(cmd)
        self.assertEqual(level, "blocked")
        self.assertIn("fail-closed", warning)

    def test_dns_tool_is_exempt(self):
        cmd, warning, level = self._gate(["dnsx", "-l", "hosts.txt"])
        self.assertEqual(cmd, ["dnsx", "-l", "hosts.txt"])
        self.assertIsNone(warning)
        self.assertIsNone(level)

    def test_optional_profile_notes_instead_of_refusing(self):
        cmd, warning, level = self._gate(["mystery-scanner", "http://example.test/"],
                                         required=False)
        self.assertIsNotNone(cmd)
        self.assertEqual(level, "note")
        self.assertIn("HEADER NOT APPLIED", warning)

    def test_no_profile_keeps_the_command_unchanged(self):
        cmd, warning, level = self._gate(["sqlmap", "-u", "http://example.test/"],
                                         pairs={})
        self.assertEqual(cmd, ["sqlmap", "-u", "http://example.test/"])
        self.assertIsNone(warning)

    def test_wpscan_stays_blocked_because_its_flag_is_json(self):
        cmd, warning, level = self._gate(["wpscan", "--url", "http://example.test/"])
        self.assertIsNone(cmd)
        self.assertEqual(level, "blocked")

    def test_hakrawler_uses_its_custom_headers_flag(self):
        cmd, _, _ = self._gate(["hakrawler", "-u", "http://example.test/"])
        self.assertEqual(cmd[-2:], ["-h", "X-Intigriti-Username: anubis_x"])


class DnsFallbackTests(unittest.TestCase):
    def test_blocked_dnsx_returns_none(self):
        blocked = types.SimpleNamespace(
            missing_binary=None, returncode=126, stderr="BUDGET BLOCKED",
            stdout="", timed_out=False)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(dns_enum._shell, "run", return_value=blocked):
            self.assertIsNone(
                dns_enum._via_dnsx(["example.test"], Path(tmp)))

    def test_empty_success_still_returns_a_list(self):
        empty = types.SimpleNamespace(
            missing_binary=None, returncode=0, stderr="", stdout="",
            timed_out=False)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(dns_enum._shell, "run", return_value=empty):
            self.assertEqual(
                dns_enum._via_dnsx(["example.test"], Path(tmp)), [])


class SaasSignatureTests(unittest.TestCase):
    def test_404_html_is_not_a_portainer_hit(self):
        matched, _ = saas_tool_detect.detect_tool(
            "<html><h1>Not Found</h1></html>", {}, 404, "Portainer")
        self.assertFalse(matched)

    def test_generic_version_word_is_not_a_portainer_hit(self):
        matched, _ = saas_tool_detect.detect_tool(
            "<html>version 1.0</html>", {}, 200, "Portainer")
        self.assertFalse(matched)

    def test_portainer_api_json_is_a_hit(self):
        matched, version = saas_tool_detect.detect_tool(
            '{"Edition":"CE","Version":"2.19"}', {}, 200, "Portainer")
        self.assertTrue(matched)
        self.assertEqual(version, "2.19")

    def test_jenkins_login_page_is_a_hit(self):
        matched, _ = saas_tool_detect.detect_tool(
            "<title>Jenkins</title> jenkins.io", {}, 200, "Jenkins")
        self.assertTrue(matched)


class WaybackTests(unittest.TestCase):
    def test_cdx_transport_failure_is_none(self):
        with mock.patch.object(wayback_urls, "provider_urlopen",
                               side_effect=OSError("connection refused")):
            self.assertIsNone(wayback_urls._via_cdx("example.test"))


class HeaderVerifyTests(unittest.TestCase):
    def test_no_profile_cannot_be_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = header_store.verify_transport(_project(tmp))
        self.assertFalse(result["ok"])
        self.assertIn("no header profile", result["reason"])

    def test_loopback_echo_receives_the_profile_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "profiles.json"
            project = _project(tmp)
            with mock.patch.dict(os.environ,
                                 {header_store.STORE_ENV: str(store)}):
                profile = header_store.create(
                    "Intigriti", {"X-Intigriti-Username": "anubis_x"})
                header_store.set_project_profile(project, profile["id"])
                result = header_store.verify_transport(project)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["headers"], ["X-Intigriti-Username"])
            self.assertEqual(result["missing"], [])
            self.assertNotIn("anubis_x", json.dumps(result))
            self.assertIn("target did not confirm", result["scope"])


class ProgramRulesTests(unittest.TestCase):
    def test_defaults_when_file_is_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = program.load(_project(tmp))
        self.assertEqual(rules["rate_cap"], 10)
        self.assertEqual(rules["out_of_scope_classes"], [])

    def test_out_of_scope_matches_the_wstg_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(tmp)
            (Path(tmp) / "program.yaml").write_text(
                "rate_cap: 5\nout_of_scope_classes:\n  - CONFIG\n",
                encoding="utf-8")
            self.assertTrue(program.out_of_scope(project, "config"))
            self.assertFalse(program.out_of_scope(project, "AUTHZ"))

    def test_bad_rate_cap_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(tmp)
            (Path(tmp) / "program.yaml").write_text(
                "rate_cap: fast\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                program.load(project)


if __name__ == "__main__":
    unittest.main()
