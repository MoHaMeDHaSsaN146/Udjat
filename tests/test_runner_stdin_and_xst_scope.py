"""Regressions from the 2026-11-12 PracticeB mapping run.

Three defects were measured live and are pinned here:

* dalfox read the caller's script from inherited stdin and treated a shell
  fragment as a target ("Error parsing target 'echo RETRY=...'");
* the host-only XST check probed port 80 because it rebuilt the URL from the
  hostname and dropped ``:8081``;
* the LFI payload set stopped at four ``../`` segments, while the lab app sits
  six levels below ``/``.
"""
from __future__ import annotations

import subprocess
import unittest
from unittest import mock

from app import checks
from app.collectors import _shell


class ShellStdinTest(unittest.TestCase):
    def test_run_gives_the_child_devnull_when_no_input_is_supplied(self):
        captured = {}

        class _Proc:
            returncode = 0
            pid = 4242

            def communicate(self, input=None, timeout=None):
                captured["input"] = input
                return "", ""

            def kill(self):
                pass

        def fake_run(cmd, **kwargs):
            captured.update(kwargs)
            return _Proc()

        with mock.patch.object(_shell, "which", return_value="/usr/bin/dalfox"), \
                mock.patch.object(_shell.adapters, "blocked_by_contract",
                                  return_value=""), \
                mock.patch.object(_shell, "_start_metering",
                                  side_effect=lambda command, env: (command, env, None)), \
                mock.patch.object(_shell, "budget_blocked", return_value=False), \
                mock.patch.object(_shell.subprocess, "Popen", side_effect=fake_run):
            result = _shell.run(["dalfox", "scan", "http://127.0.0.1:8081/x.php"])

        self.assertEqual(result.returncode, 0)
        self.assertIs(captured.get("stdin"), subprocess.DEVNULL)
        self.assertIsNone(captured.get("input"))

    def test_explicit_input_text_is_still_delivered(self):
        captured = {}

        class _Proc:
            returncode = 0
            pid = 4242

            def communicate(self, input=None, timeout=None):
                captured["input"] = input
                return "", ""

            def kill(self):
                pass

        def fake_run(cmd, **kwargs):
            captured.update(kwargs)
            return _Proc()

        with mock.patch.object(_shell, "which", return_value="/usr/bin/tool"), \
                mock.patch.object(_shell.adapters, "blocked_by_contract",
                                  return_value=""), \
                mock.patch.object(_shell, "_start_metering",
                                  return_value=(["tool"], None, None)), \
                mock.patch.object(_shell, "budget_blocked", return_value=False), \
                mock.patch.object(_shell.subprocess, "Popen", side_effect=fake_run):
            _shell.run(["tool"], input_text="stdin payload")

        self.assertEqual(captured.get("input"), "stdin payload")
        self.assertIs(captured.get("stdin"), subprocess.PIPE)


class XstPortTest(unittest.TestCase):
    def test_the_origin_url_keeps_its_port(self):
        seen = []

        def fake_http(method, url, **kwargs):
            seen.append(url)
            return 200, {}, ""

        with mock.patch.object(checks, "_checked_host",
                               return_value="127.0.0.1:8081"), \
                mock.patch.object(checks, "_http", side_effect=fake_http):
            result = checks.check_http_methods_xst(
                {"hostname": "127.0.0.1"},
                {"url": "http://127.0.0.1:8081/sm_xst.php"}, None)

        self.assertIn(result.verdict, {"not_found", "confirmed", "inconclusive"})
        self.assertTrue(seen)
        self.assertTrue(all(url.startswith("http://127.0.0.1:8081/")
                            for url in seen), seen)

    def test_the_input_spec_declares_the_optional_url(self):
        names = {field.name for field in checks.needs_input("http-methods-xst")}
        self.assertIn("url", names)


class TraversalDepthTest(unittest.TestCase):
    def test_payloads_climb_deep_enough_for_a_nested_lab_path(self):
        deepest = max(payload.count("../") for payload in checks._TRAVERSAL_PAYLOADS)
        self.assertGreaterEqual(deepest, 6)

    def test_the_encoded_and_obfuscated_forms_are_kept(self):
        joined = " ".join(checks._TRAVERSAL_PAYLOADS)
        self.assertIn("%2f", joined)
        self.assertIn("....//", joined)


if __name__ == "__main__":
    unittest.main()
