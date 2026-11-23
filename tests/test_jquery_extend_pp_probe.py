"""jQuery extend pollution: the verdict comes from the running library."""
from __future__ import annotations

import unittest
import unittest.mock

from app.capabilities import jquery_extend_pp_probe as module
from app.capabilities.base import Context


def _ctx(**settings):
    return Context("http://lab.test/", profile={"settings": settings},
                   routes=[{"method": "GET", "path": "/"}], opener=lambda *a, **k: None)


class JQueryExtendTests(unittest.TestCase):
    def test_polluted_merge_is_confirmed(self):
        with unittest.mock.patch.object(module, "_enabled", return_value=True), \
                unittest.mock.patch.object(module, "_playwright_error",
                                           return_value=""), \
                unittest.mock.patch.object(module, "_inspect", return_value={
                    "ok": True, "version": "3.3.1", "marker": "udjat_pp_x",
                    "before": "undefined", "after": "1", "error": ""}):
            result = module.run(_ctx(browser_verify=True))[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("Object.prototype", result.title)

    def test_old_version_that_does_not_pollute_is_a_candidate(self):
        with unittest.mock.patch.object(module, "_enabled", return_value=True), \
                unittest.mock.patch.object(module, "_playwright_error",
                                           return_value=""), \
                unittest.mock.patch.object(module, "_inspect", return_value={
                    "ok": True, "version": "3.2.1", "marker": "m",
                    "before": "undefined", "after": "undefined", "error": ""}):
            result = module.run(_ctx(browser_verify=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_patched_version_is_negative(self):
        with unittest.mock.patch.object(module, "_enabled", return_value=True), \
                unittest.mock.patch.object(module, "_playwright_error",
                                           return_value=""), \
                unittest.mock.patch.object(module, "_inspect", return_value={
                    "ok": True, "version": "3.7.1", "marker": "m",
                    "before": "undefined", "after": "undefined", "error": ""}):
            result = module.run(_ctx(browser_verify=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_jquery_is_negative(self):
        with unittest.mock.patch.object(module, "_enabled", return_value=True), \
                unittest.mock.patch.object(module, "_playwright_error",
                                           return_value=""), \
                unittest.mock.patch.object(module, "_inspect", return_value={
                    "ok": False, "reason": "no jQuery global"}):
            result = module.run(_ctx(browser_verify=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("no jQuery", result.evidence)

    def test_opt_in_is_required(self):
        result = module.run(_ctx())[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("not enabled", result.title)

    def test_missing_playwright_is_blocked_with_the_real_error(self):
        with unittest.mock.patch.object(module, "_enabled", return_value=True), \
                unittest.mock.patch.object(module, "_playwright_error",
                                           return_value="ModuleNotFoundError: "
                                                        "No module named 'playwright'"):
            result = module.run(_ctx(browser_verify=True))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("ModuleNotFoundError", result.evidence)

    def test_a_navigation_failure_is_blocked(self):
        with unittest.mock.patch.object(module, "_enabled", return_value=True), \
                unittest.mock.patch.object(module, "_playwright_error",
                                           return_value=""), \
                unittest.mock.patch.object(module, "_inspect",
                                           side_effect=RuntimeError("net::ERR")):
            result = module.run(_ctx(browser_verify=True))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("RuntimeError", result.evidence)

    def test_version_comparison(self):
        self.assertTrue(module._older_than_340("3.3.1"))
        self.assertFalse(module._older_than_340("3.4.0"))
        self.assertFalse(module._older_than_340("3.10.0"))
        self.assertFalse(module._older_than_340("unknown"))


if __name__ == "__main__":
    unittest.main()
