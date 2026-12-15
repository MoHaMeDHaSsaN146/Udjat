"""Operator-supplied localStorage seed for SPA sessions (client_storage live).

Some SPAs keep their whole session object in localStorage instead of a cookie
(BitOasis: ``localStorage['token'] = {accessToken, refreshToken, sessionId}``).
A cookie/bearer-only session store could not log such an app in inside the
headless browser, so the client_storage inventory never saw a real session.

Pinned here: store validation + redaction + host binding, the browser init
script ordering, guard deny entries, and the scope-derived allowlist that lets
the SPA reach its API host without opening anything outside the scope.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app import sessions
from app.browser import manager as manager_module
from app.browser import session as browser_session
from app.browser.config import Config
from app.browser.guard import NetworkGuard
from app.browser.manager import BrowserManager
from app.collectors import browser_discovery
from app.models import Project

SEED = json.dumps({
    "token": json.dumps({"accessToken": "at-1", "refreshToken": "rt-1",
                         "sessionId": "sid-1", "userId": 951065}),
    "sessionId": "sid-1",
})


def _project(root: Path, scope_lines: list[str] | None = None) -> Project:
    db_path = root / "project.db"
    project = Project(
        name="storage-test", root_target="app.test",
        project_dir=root, db_path=db_path, scope_path=root / ".scope",
    )
    if scope_lines is not None:
        (root / ".scope").write_text("\n".join(scope_lines) + "\n",
                                     encoding="utf-8")
    return project


class SessionStorageTests(unittest.TestCase):
    def test_seed_is_saved_and_only_keys_are_shown(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            saved = sessions.save_session(
                project, "op", "authenticated", "app.test", "",
                storage=SEED)
            self.assertEqual(saved["auth_kind"], "localStorage")
            self.assertTrue(saved["has_storage"])
            self.assertEqual(saved["storage_keys"], ["sessionId", "token"])
            self.assertNotIn("at-1", json.dumps(saved))
            listed = sessions.list_sessions(project)
            self.assertEqual(listed[0]["storage_keys"], ["sessionId", "token"])
            self.assertNotIn("at-1", json.dumps(listed))
            raw = (Path(tmp) / "sessions.json").read_text(encoding="utf-8")
            self.assertIn("at-1", raw)

    def test_storage_for_is_host_locked_and_https_only_aware(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            sessions.save_session(project, "secure", "authenticated",
                                  "app.test", "", https_only=True,
                                  storage=SEED)
            self.assertEqual(
                sessions.storage_for(project, "secure", "app.test", "https"),
                json.loads(SEED))
            self.assertEqual(
                sessions.storage_for(project, "secure", "app.test", "http"), {})
            self.assertEqual(
                sessions.storage_for(project, "secure", "other.test", "https"),
                {})
            self.assertEqual(
                sessions.storage_for(project, "secure", "app.test:8443", "https"),
                {})

    def test_storage_only_session_is_usable_by_the_browser_layer(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            sessions.save_session(project, "op", "authenticated", "app.test",
                                  "", https_only=True, storage=SEED)
            self.assertEqual(
                browser_session.material_for_url(
                    project, "op", "https://app.test/home"), ([], {}))
            with self.assertRaises(sessions.SessionError):
                browser_session.headers_for_url(
                    project, "op", "http://app.test/home")
            with self.assertRaises(sessions.SessionError):
                browser_session.headers_for_url(
                    project, "op", "https://other.test/")

    def test_storage_for_url_uses_the_bound_host_and_scheme(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            sessions.save_session(project, "op", "authenticated", "app.test",
                                  "", storage=SEED)
            self.assertEqual(
                browser_session.storage_for_url(
                    project, "op", "https://app.test:443/home"),
                json.loads(SEED))
            self.assertEqual(
                browser_session.storage_for_url(project, "op",
                                                "https://other.test/"),
                {})

    def test_bad_storage_is_rejected(self):
        cases = [
            "not json", "[]", '{"k": 3}', '{"k": "a\\n b"}',
            json.dumps({"k" * 101: "v"}),
            json.dumps({f"k{i}": "v" for i in range(51)}),
            json.dumps({"k": "v" * 8001}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            for bad in cases:
                with self.subTest(bad=bad[:20]):
                    with self.assertRaises(sessions.SessionError):
                        sessions.save_session(
                            project, "op", "authenticated", "app.test", "",
                            storage=bad)

    def test_empty_session_without_any_material_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            with self.assertRaises(sessions.SessionError):
                sessions.save_session(project, "op", "role", "app.test", "")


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


class ManagerSeedTests(unittest.TestCase):
    def _observe(self, storage):
        context = _Context()
        mgr = BrowserManager(_config(), SimpleNamespace(blocked=[]),
                             headers={"Authorization": "Bearer tok-abc"},
                             storage=storage)
        mgr._browser = SimpleNamespace(new_context=lambda **kw: context)
        with patch.object(manager_module, "install_guard", lambda *a, **k: None):
            mgr.observe("http://example.test/", "canary")
        return context

    def test_seed_script_writes_exact_values_after_the_bearer_keys(self):
        seed = {"token": '{"accessToken":"at-1"}', "sessionId": "sid-1"}
        context = self._observe(seed)
        joined = "\n".join(context.scripts)
        self.assertIn(
            'localStorage.setItem("token", "{\\"accessToken\\":\\"at-1\\"}")',
            joined)
        self.assertIn('localStorage.setItem("sessionId", "sid-1")', joined)
        self.assertLess(joined.index('localStorage.setItem("access_token"'),
                        joined.index('localStorage.setItem("sessionId"'))

    def test_no_storage_keeps_the_old_scripts_unchanged(self):
        context = self._observe({})
        self.assertFalse(any("sessionId" in s for s in context.scripts))


class GuardDenyTests(unittest.TestCase):
    def _guard(self, allowlist):
        return NetworkGuard(Config(path=Path("test.yaml"),
                                   allowlist=tuple(allowlist), methods=("GET",)))

    def test_deny_entry_wins_over_a_wildcard(self):
        guard = self._guard(("app.test", "*.app.test", "!*.blog.app.test"))
        self.assertTrue(guard.host_allowed("app.test"))
        self.assertTrue(guard.host_allowed("api.app.test"))
        self.assertFalse(guard.host_allowed("blog.app.test"))
        self.assertFalse(guard.host_allowed("www.blog.app.test"))
        self.assertFalse(guard.host_allowed("evil.test"))


class ScopeAllowlistTests(unittest.TestCase):
    def test_scope_lines_become_guard_entries_and_deny_stays_deny(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp), [
                "app.test", "*.app.test", "!blog.app.test",
                "https://app.test/only-this-path", "10.0.0.0/8",
            ])
            entries = browser_discovery._scope_allowlist(project, "app.test")
            self.assertIn("*.app.test", entries)
            self.assertIn("!*.blog.app.test", entries)
            self.assertTrue(any(e.startswith("!") for e in entries))
            self.assertFalse(any("only-this-path" in e for e in entries))
            self.assertFalse(any("10.0.0.0" in e for e in entries))
            config = browser_discovery._config("https://app.test", entries)
            self.assertIn("app.test", config.allowlist)
            self.assertIn("*.app.test", config.allowlist)
            guard = NetworkGuard(config)
            self.assertTrue(guard.host_allowed("api.app.test"))
            self.assertFalse(guard.host_allowed("blog.app.test"))

    def test_pacing_follows_the_project_budget_rate(self):
        self.assertEqual(
            browser_discovery._config("https://app.test", (), 1.0).pacing.max_rps,
            1.0)
        self.assertEqual(
            browser_discovery._config("https://app.test", (), 50.0).pacing.max_rps,
            8.0)

    def test_missing_scope_file_keeps_only_the_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            self.assertEqual(
                browser_discovery._scope_allowlist(project, "app.test"), ())
            config = browser_discovery._config("https://app.test")
            self.assertEqual(config.allowlist, ("app.test",))


if __name__ == "__main__":
    unittest.main()
