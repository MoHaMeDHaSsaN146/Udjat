"""Fixtures for the captcha-reuse check (2026-11-12).

Synthetic only: example.test, an invented value and marker, patched transport.
The rule under test is the stop condition — one rejected value must never be
reported as anything but inconclusive.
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


class CaptchaReuseTest(unittest.TestCase):
    URL = "https://example.test/feedback.php"

    def _run(self, responder, **inputs):
        base = {"url": self.URL, "captcha_value": "4821",
                "success_marker": "Thank you"}
        base.update(inputs)
        with _Stub(responder):
            return checks.check_captcha_reuse({}, base, None)

    def test_two_acceptances_confirm_reuse(self):
        result = self._run(lambda m, u, k: (200, HTML, "Thank you"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("first=200/marker=True", result.evidence)
        self.assertIn("second=200/marker=True", result.evidence)

    def test_second_refusal_is_not_found(self):
        seen = {"n": 0}

        def responder(method, url, kw):
            seen["n"] += 1
            if seen["n"] == 1:
                return 200, HTML, "Thank you"
            return 200, HTML, "Wrong CAPTCHA"
        result = self._run(responder)
        self.assertEqual(result.verdict, "not_found")

    def test_rejected_first_value_stops_as_inconclusive(self):
        seen = {"n": 0}

        def responder(method, url, kw):
            seen["n"] += 1
            return 200, HTML, "Wrong CAPTCHA"
        result = self._run(responder)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(seen["n"], 1, "a rejected value must not be retried")
        self.assertIn("not accepted once", result.summary)

    def test_exactly_two_posts_at_most(self):
        seen = {"n": 0}

        def responder(method, url, kw):
            seen["n"] += 1
            return 200, HTML, "Thank you"
        self._run(responder)
        self.assertEqual(seen["n"], 2)

    def test_gate_refusal_is_inconclusive(self):
        def responder(method, url, kw):
            raise PermissionError("ask")
        result = self._run(responder)
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_value_is_error(self):
        result = checks.check_captcha_reuse({}, {
            "url": self.URL, "success_marker": "Thank you"}, None)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
