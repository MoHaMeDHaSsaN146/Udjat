"""Fixtures for the upload-canary and logout-invalidation detectors (2026-11-11).

Synthetic values only: example.test endpoints, an invented marker and a fake
session cookie. Transport, scope and the session store are patched.
"""
import unittest
from unittest.mock import patch

from app import checks

HTML = {"content-type": "text/html; charset=utf-8"}


class _Stub:
    def __init__(self, responder, host="example.test"):
        self.responder = responder
        self.host = host
        self.calls = []

    def __enter__(self):
        def fake_http(method, url, **kw):
            self.calls.append((method, url, kw))
            answer = self.responder(method, url, kw)
            if isinstance(answer, Exception):
                raise answer
            return answer
        self._p1 = patch.object(checks, "_http", side_effect=fake_http)
        self._p2 = patch.object(checks, "_checked_host", return_value=self.host)
        self._p1.start()
        self._p2.start()
        return self

    def __exit__(self, *exc):
        self._p2.stop()
        self._p1.stop()
        return False


class UploadCanaryTest(unittest.TestCase):
    URL = "https://example.test/upload.php"

    def _run(self, responder, **inputs):
        base = {"url": self.URL, "field": "file"}
        base.update(inputs)
        with _Stub(responder):
            return checks.check_upload_canary({}, base, None)

    def test_confirmed_only_when_the_marker_is_served_back(self):
        marker_holder = {}

        def responder2(method, url, kw):
            if method == "POST":
                body = kw["body"]
                idx = body.index(b"UDJAT-UPLOAD-")
                marker_holder["m"] = body[idx:idx + 23].decode()
                return 200, HTML, "ok"
            return 200, HTML, f"<p>{marker_holder['m']}</p>"

        result = self._run(responder2, read_url="https://example.test/files/canary.txt")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("marker=True", result.evidence)

    def test_redirect_is_inconclusive_not_a_verdict(self):
        result = self._run(lambda m, u, k: (302, {"location": "/login.php"}, ""))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("login gate", result.summary)

    def test_marker_absent_is_not_found(self):
        result = self._run(lambda m, u, k: (200, HTML, "uploaded"),
                           read_url="https://example.test/files/canary.txt")
        self.assertEqual(result.verdict, "not_found")

    def test_refused_gate_is_inconclusive(self):
        def responder(method, url, kw):
            raise PermissionError("mutation policy is ask")
        result = self._run(responder)
        self.assertEqual(result.verdict, "inconclusive")

    def test_upload_only_sends_a_text_canary(self):
        seen = {}

        def responder(method, url, kw):
            seen["body"] = kw["body"]
            return 200, HTML, "ok"
        self._run(responder)
        body = seen["body"]
        self.assertIn(b'filename="udjat-canary.txt"', body)
        self.assertIn(b"Content-Type: text/plain", body)
        self.assertNotIn(b".php", body.lower().replace(b".php.txt", b""))

    def test_extra_form_fields_are_sent_but_the_file_stays_txt(self):
        seen = {}

        def responder(method, url, kw):
            seen["body"] = kw["body"]
            return 200, HTML, "ok"
        self._run(responder, fields='{"MAX_FILE_SIZE": "100000", "form": "Upload"}')
        body = seen["body"]
        self.assertIn(b'name="MAX_FILE_SIZE"', body)
        self.assertIn(b'name="form"', body)
        self.assertIn(b'filename="udjat-canary.txt"', body)
        self.assertNotIn(b".php", body.lower().replace(b".php.txt", b""))

    def test_unsafe_extra_field_name_is_refused(self):
        result = self._run(lambda m, u, k: (200, HTML, "ok"),
                           fields='{"line\\nbreak": "x"}')
        self.assertEqual(result.verdict, "error")

    def test_missing_url_is_error(self):
        result = checks.check_upload_canary({}, {}, None)
        self.assertEqual(result.verdict, "error")


class LogoutInvalidationTest(unittest.TestCase):
    PROTECTED = "https://example.test/portal.php"

    def _run(self, responder, **inputs):
        base = {
            "logout_url": "https://example.test/logout.php",
            "protected_url": self.PROTECTED,
            "marker": "SECRET-PORTAL",
        }
        base.update(inputs)
        with _Stub(responder), \
             patch.object(checks, "_bound_session_cookie", return_value="PHPSESSID=abc"):
            return checks.check_logout_invalidation({}, base, None)

    def test_confirmed_when_old_cookie_survives_logout(self):
        def responder(method, url, kw):
            if "logout" in url:
                return 302, {"location": "/login.php"}, ""
            return 200, HTML, "<h1>SECRET-PORTAL</h1>"
        result = self._run(responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("marker_after_logout=True", result.evidence)

    def test_gated_replay_is_not_found(self):
        seen = {"n": 0}

        def responder(method, url, kw):
            if "logout" in url:
                return 302, {"location": "/login.php"}, ""
            seen["n"] += 1
            if seen["n"] == 1:
                return 200, HTML, "SECRET-PORTAL"
            return 302, {"location": "/login.php"}, ""
        result = self._run(responder)
        self.assertEqual(result.verdict, "not_found")

    def test_empty_baseline_is_inconclusive(self):
        def responder(method, url, kw):
            return 200, HTML, "<h1>nothing here</h1>"
        result = self._run(responder)
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_cookie_is_inconclusive(self):
        def responder(method, url, kw):
            return 200, HTML, "SECRET-PORTAL"
        with _Stub(responder), \
             patch.object(checks, "_bound_session_cookie", return_value=""):
            result = checks.check_logout_invalidation({}, {
                "logout_url": "https://example.test/logout.php",
                "protected_url": self.PROTECTED,
                "marker": "SECRET-PORTAL",
            }, None)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("bind a session", result.summary)

    def test_unverified_relogin_never_overwrites_the_session(self):
        saved = []
        seen = {"get": 0}

        def responder(method, url, kw):
            if "logout" in url:
                return 302, {"location": "/login.php"}, ""
            if method == "POST":
                return 302, {"set-cookie": "security_level=0; path=/"}, ""
            seen["get"] += 1
            if seen["get"] == 1:            # baseline
                return 200, HTML, "SECRET-PORTAL"
            if seen["get"] == 2:            # replay after logout is gated
                return 302, {"location": "/login.php"}, ""
            return 200, HTML, "Wrong password"   # candidate cookie rejected

        with _Stub(responder), \
             patch.object(checks, "_bound_session_cookie", return_value="PHPSESSID=old"), \
             patch.object(checks.sessions, "save_session",
                          side_effect=lambda *a, **k: saved.append(a)), \
             patch("app.runtime.current", return_value={"session": "login"}):
            result = checks.check_logout_invalidation({}, {
                "logout_url": "https://example.test/logout.php",
                "protected_url": self.PROTECTED,
                "marker": "SECRET-PORTAL",
                "login_url": "https://example.test/login.php",
                "username": "u", "password": "p",
            }, None)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("unverified", result.evidence)
        self.assertEqual([], saved, "an unverified relogin must not replace the session")

    def test_relogin_restores_the_session_after_logout(self):
        cookies = []

        def responder(method, url, kw):
            if "logout" in url:
                return 302, {"location": "/login.php"}, ""
            if method == "POST":
                return 302, {"set-cookie": "PHPSESSID=fresh; HttpOnly"}, ""
            return 200, HTML, "SECRET-PORTAL"

        with _Stub(responder), \
             patch.object(checks, "_bound_session_cookie", return_value="PHPSESSID=old"), \
             patch.object(checks.sessions, "save_session",
                          side_effect=lambda *a, **k: cookies.append(a)), \
             patch("app.runtime.current", return_value={"session": "login"}):
            result = checks.check_logout_invalidation({}, {
                "logout_url": "https://example.test/logout.php",
                "protected_url": self.PROTECTED,
                "marker": "SECRET-PORTAL",
                "login_url": "https://example.test/login.php",
                "username": "u", "password": "p",
            }, None)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("relogin=302/saved", result.evidence)
        self.assertTrue(cookies)


if __name__ == "__main__":
    unittest.main()
