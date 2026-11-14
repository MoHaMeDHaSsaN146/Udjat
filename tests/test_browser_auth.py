"""Auth-header plumbing for the browser verifier.

The browser layer must receive the session's headers verbatim (Cookie and/or
Authorization) and must never fall back to cookie-only material.  These tests
use a fake manager: no Chromium is launched.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import yaml

from app import sessions
from app.browser.config import DEFAULT_DETECTORS, DEFAULT_SINKS, load_config
from app.browser.detectors.base import Candidate, Detector, Probe
from app.browser.guard import NetworkGuard
from app.browser.manager import Observation
from app.browser.runner import Runner
from app.browser.session import headers_for_url

CONFIG = {
    "version": 1,
    "allowlist": ["shop.test"],
    "methods": ["GET", "HEAD"],
    "pacing": {"delay_ms": 0, "max_rps": 20, "max_pages": 10},
    "timeouts": {"navigation_ms": 5000, "settle_ms": 0},
    "runs": {"confirmations": 1, "parallel_pages": 1},
    "detectors": dict(DEFAULT_DETECTORS),
    "instrumentation": {"sinks": dict.fromkeys(DEFAULT_SINKS, True)},
    "browser": {"headless": True, "downloads": False},
    "logging": {"level": "ERROR", "dir": "data/test-browser"},
    "report": {"dir": "data/test-browser"},
    "cve_db": "app/browser/cve-db.yaml",
}


class _Detector(Detector):
    name = "test_detector"

    def probes(self, candidate: Candidate) -> list[Probe]:
        return [Probe(self.name, candidate.url, candidate.url, "token", "q")]

    def evaluate(self, probe: Probe, obs: Observation):
        return None


class _Manager:
    last_headers: dict[str, str] | None = None

    def __init__(self, config, guard, cookies=None, headers=None):
        type(self).last_headers = dict(headers or {})
        self.cookies = cookies or []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def observe(self, url, token, action=""):
        return Observation(probe_url=url, ok=True)


class BrowserAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.project = SimpleNamespace(project_dir=Path(self._tmp.name), name="p")
        sessions.save_session(
            self.project, "bearer", "tester", "app.test:3000", "",
            bearer="abc.def",
        )
        self.config_path = Path(self._tmp.name) / "browser.yaml"
        self.config_path.write_text(yaml.safe_dump(CONFIG), encoding="utf-8")

    def test_bearer_becomes_authorization_header(self):
        headers = headers_for_url(
            self.project, "bearer", "http://app.test:3000/rest/products/search?q="
        )
        self.assertEqual(headers, {"Authorization": "Bearer abc.def"})

    def test_foreign_host_is_refused(self):
        with self.assertRaises(sessions.SessionError):
            headers_for_url(self.project, "bearer", "http://other.test:3000/")

    def test_runner_passes_headers_to_manager(self):
        config = load_config(
            str(self.config_path), allow_hosts=["app.test"],
            overrides=["runs.confirmations=1"],
        )
        guard = NetworkGuard(config)
        self.addCleanup(guard.close)
        runner = Runner(
            config=config, guard=guard, detectors=[_Detector()],
            manager_factory=_Manager, headers={"Authorization": "Bearer abc.def"},
        )
        result = runner.run([Candidate(url="http://app.test:3000/x", params=("q",))])
        self.assertEqual(result["stats"]["findings"], 0)
        self.assertEqual(_Manager.last_headers, {"Authorization": "Bearer abc.def"})


if __name__ == "__main__":
    unittest.main()
