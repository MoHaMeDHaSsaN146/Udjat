"""The browser must not assume one localStorage key for the bearer token.

The init script wrote `localStorage.setItem('token', …)`. That is Juice Shop's
key. An app using `access_token`, `jwt` or `auth_token` stayed logged out inside
the browser while the Authorization header was correct, so every authenticated
probe silently measured the anonymous page — and the report said nothing.

All conventional keys are written now. A page ignores the ones it does not read.
"""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.browser import manager as manager_module
from app.browser.manager import BrowserManager, TOKEN_STORAGE_KEYS


class _Context:
    def __init__(self):
        self.scripts: list[str] = []

    def add_cookies(self, cookies):
        pass

    def add_init_script(self, script=None, **_kwargs):
        self.scripts.append(script or "")

    def new_page(self):
        raise RuntimeError("stop after the init scripts are installed")

    def close(self):
        pass


def _config():
    return SimpleNamespace(
        pacing=SimpleNamespace(max_pages=5),
        browser=SimpleNamespace(headers={}, user_agent="udjat-test"),
        timeouts=SimpleNamespace(navigation_ms=1000, settle_ms=0),
        instrumentation=SimpleNamespace(enabled=lambda: []),
    )


class TokenStorageTests(unittest.TestCase):
    def test_every_conventional_key_receives_the_bearer(self):
        context = _Context()
        mgr = BrowserManager(_config(), SimpleNamespace(blocked=[]), cookies=[],
                             headers={"Authorization": "Bearer tok-abc"})
        mgr._browser = SimpleNamespace(new_context=lambda **kw: context)
        with patch.object(manager_module, "install_guard", lambda *a, **k: None):
            mgr.observe("http://example.test/", "canary")
        joined = "\n".join(context.scripts)
        for key in TOKEN_STORAGE_KEYS:
            with self.subTest(key=key):
                self.assertIn(f'localStorage.setItem("{key}", "tok-abc")', joined)

    def test_no_authorization_header_writes_no_storage(self):
        context = _Context()
        mgr = BrowserManager(_config(), SimpleNamespace(blocked=[]), cookies=[],
                             headers={})
        mgr._browser = SimpleNamespace(new_context=lambda **kw: context)
        with patch.object(manager_module, "install_guard", lambda *a, **k: None):
            mgr.observe("http://example.test/", "canary")
        self.assertFalse(any("localStorage" in s for s in context.scripts))


if __name__ == "__main__":
    unittest.main()
