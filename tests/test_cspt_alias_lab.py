"""Run both detectors against the loopback CSPT/alias lab on three levels each."""
from __future__ import annotations

import importlib.util
import unittest
import urllib.request
from pathlib import Path

from app.capabilities import (client_side_path_traversal_probe as cspt,
                              static_alias_traversal_probe as alias)
from app.capabilities.base import Context

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "labs" / "cspt-alias-lab" / "lab_app.py"


def _load_lab():
    spec = importlib.util.spec_from_file_location("udjat_cspt_alias_lab", LAB)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _opener(req, timeout=10):
    return urllib.request.urlopen(req, timeout=timeout)


class CsptAliasLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = _load_lab()
        cls.server, cls.base = cls.lab.start_in_thread()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _context(self, *, cspt_route=None, routes=None):
        profile = {"routes": {"cspt": cspt_route}} if cspt_route else {}
        return Context(self.base, profile=profile, routes=routes or [],
                       opener=_opener, max_requests=24)

    def test_cspt_levels_one_two_three(self):
        for route, suffix in (("/l1", "l1.js"), ("/l2", "l2.js"),
                              ("/l3", "l3.js")):
            results = cspt.run(self._context(cspt_route=route))
            self.assertEqual([r.verdict for r in results], ["candidate"],
                             route)
            self.assertTrue(results[0].raw["script"].endswith(suffix), route)

    def test_cspt_inline_script(self):
        results = cspt.run(self._context(cspt_route="/inline"))
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertTrue(results[0].raw["script"].startswith("inline"))

    def test_cspt_guarded_control_is_negative(self):
        results = cspt.run(self._context(cspt_route="/negative"))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_alias_levels_one_two_three(self):
        for prefix in ("/static", "/assets", "/media"):
            routes = [{"method": "GET", "path": f"{prefix}/a.css"}]
            results = alias.run(self._context(routes=routes))
            self.assertEqual([r.verdict for r in results], ["confirmed"],
                             prefix)
            self.assertEqual(results[0].raw["prefix"], prefix)

    def test_alias_safe_prefix_is_negative(self):
        routes = [{"method": "GET", "path": "/safe/a.css"}]
        results = alias.run(self._context(routes=routes))
        self.assertEqual([r.verdict for r in results], ["negative"])


if __name__ == "__main__":
    unittest.main()
