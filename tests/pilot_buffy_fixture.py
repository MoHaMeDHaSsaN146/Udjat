"""Shared mocked-HTTP fixture for the Buffy CVE pilot tests (no network).

Every test patches ``app.checks._http``; the pilot modules look the transport up
lazily through ``from app import checks``, so the patch is what they call. The
scope file is written into a temp project dir so ``checks._checked_host`` sees
example.test as authorised.

Route values are ``(status, headers, body)``. Headers must be lowercase, like
the real ``_http`` return value. A route value may also be a list of responses
(consumed in order, last one repeated) for probes that differ only by header,
and the longest matching needle wins.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app import checks, scope

WORKSPACE = Path(__file__).resolve().parents[1] / ".test-work"
PILOT_DIR = Path(__file__).resolve().parents[1] / "app" / "checks_pilot"


def load_pilot(name: str):
    """Load one pilot module by file path (no package __init__ dependency)."""
    key = f"buffy_pilot.{name}"
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, PILOT_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    spec.loader.exec_module(module)
    return module


class FakeHTTP:
    """URL-substring router that records calls and fills capture lists."""

    def __init__(self, routes: dict, default=(404, {}, "")):
        self.routes = dict(routes)
        self.default = default
        self.calls: list[dict] = []

    def _pick(self, url: str):
        for needle in sorted(self.routes, key=len, reverse=True):
            if needle in url:
                value = self.routes[needle]
                if isinstance(value, list):
                    return value.pop(0) if len(value) > 1 else value[0]
                return value
        return self.default

    def __call__(self, method, url, headers=None, body=None, timeout=None,
                 follow_redirects=True, capture=None):
        self.calls.append({"method": method, "url": url,
                           "headers": dict(headers or {}), "body": body,
                           "follow_redirects": follow_redirects})
        status, hdrs, text = self._pick(url)
        if capture is not None:
            capture.append(checks.HTTPExchange(
                request_line=f"{method} {url}",
                response_excerpt=checks._response_excerpt(status, hdrs, text)))
        return status, hdrs, text


class PilotCase(unittest.TestCase):
    def setUp(self):
        WORKSPACE.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=WORKSPACE)
        self.root = Path(self.temp.name)
        self.project = SimpleNamespace(project_dir=self.root)
        scope.write_scope(self.root, ["https://example.test", "http://example.test"])

    def tearDown(self):
        root = self.root.resolve()
        assert root.parent == WORKSPACE.resolve(), "pilot temp dir must stay under .test-work"
        os.unlink(self.root / ".scope")
        self.temp.cleanup()

    def run_check(self, module, func, routes, inputs=None, default=(404, {}, ""),
                  host="example.test"):
        fake = FakeHTTP(routes, default)
        with mock.patch.object(checks, "_http", fake):
            result = getattr(module, func)({"hostname": host}, inputs or {},
                                           self.project)
        return result, fake
