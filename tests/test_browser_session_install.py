"""A rejected cookie jar must stop the observation, not silently anonymise it.

`BrowserManager.observe` wrapped `context.add_cookies` in try/except and logged a
warning. The run then navigated without the session and produced findings that
were read as authenticated — the one failure mode a session is supplied to
prevent. It now refuses the observation: `ok=False` with a reason the operator
can act on, and no navigation at all.
"""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.browser import manager as manager_module
from app.browser.manager import BrowserManager


class _FakeContext:
    def __init__(self, cookie_error: Exception | None = None):
        self.cookie_error = cookie_error
        self.scripts: list[str] = []
        self.navigated = False

    def add_cookies(self, cookies):
        if self.cookie_error is not None:
            raise self.cookie_error

    def add_init_script(self, script=None, **_kwargs):
        self.scripts.append(script or "")

    def new_page(self):
        self.navigated = True
        raise AssertionError("must not navigate when the session was rejected")

    def close(self):
        pass


def _config():
    return SimpleNamespace(
        pacing=SimpleNamespace(max_pages=5),
        browser=SimpleNamespace(headers={}, user_agent="udjat-test"),
        timeouts=SimpleNamespace(navigation_ms=1000, settle_ms=0),
        instrumentation=SimpleNamespace(enabled=lambda: []),
    )


class CookieRejectionTests(unittest.TestCase):
    def _manager(self, context):
        mgr = BrowserManager(_config(), SimpleNamespace(blocked=[]),
                             cookies=[{"name": "sid", "value": "1",
                                       "url": "http://example.test/"}])
        mgr._browser = SimpleNamespace(new_context=lambda **kw: context)
        return mgr

    def test_a_rejected_jar_refuses_the_observation(self):
        context = _FakeContext(cookie_error=ValueError("cookie has no domain"))
        mgr = self._manager(context)
        with patch.object(manager_module, "install_guard", lambda *a, **k: None):
            obs = mgr.observe("http://example.test/", "tok")
        self.assertFalse(obs.ok)
        self.assertIn("cookies rejected", obs.error)
        self.assertIn("anonymously", obs.error)
        self.assertFalse(context.navigated)

    def test_an_accepted_jar_proceeds_to_navigate(self):
        context = _FakeContext()
        mgr = self._manager(context)
        with patch.object(manager_module, "install_guard", lambda *a, **k: None), \
                patch.object(context, "new_page", side_effect=RuntimeError("stop here")):
            obs = mgr.observe("http://example.test/", "tok")
        # The navigation attempt proves the cookie failure did not short-circuit.
        self.assertIn("stop here", obs.error)


if __name__ == "__main__":
    unittest.main()
