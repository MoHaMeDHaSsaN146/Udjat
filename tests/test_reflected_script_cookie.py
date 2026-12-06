"""The operator's session cookie must actually reach the request.

`reflected-script-xss` has advertised a `cookie` input since the check existed,
but the function read only `_bound_session_cookie`. On any login-gated target
the probe therefore went out anonymously: baseline 302, verdict `inconclusive`,
with a valid session cookie sitting unused in the form. Measured on PracticeD
2026-11-15 (`baseline=302` while a working JSESSIONID was supplied).

These tests pin the precedence: operator cookie, then the scan's bound session,
then no cookie — and the evidence says which one was used.
"""

import unittest
import urllib.parse
from unittest.mock import patch

from app import checks

HTML = {"content-type": "text/html; charset=utf-8"}
URL = "https://shop.test/search?q=hello"


class _Stub:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def __enter__(self):
        def fake_http(method, url, **kw):
            self.calls.append((method, url, dict(kw.get("headers") or {})))
            code, headers, body = self.responder(method, url, kw)
            return code, dict(headers), body

        self._p1 = patch.object(checks, "_http", side_effect=fake_http)
        self._p2 = patch.object(checks, "_checked_host", return_value="shop.test")
        self._p1.start()
        self._p2.start()
        return self

    def __exit__(self, *exc):
        self._p2.stop()
        self._p1.stop()
        return False


def _echo(method, url, kw):
    """Reflect the q value into an HTML body, like a search page."""
    query = urllib.parse.urlsplit(url).query
    value = urllib.parse.parse_qs(query).get("q", [""])[0]
    return 200, HTML, f"<html><body>result: {value}</body></html>"


def _run(inputs):
    with _Stub(_echo) as stub:
        result = checks.check_reflected_script_xss(
            {"hostname": "shop.test"}, inputs, None)
    return result, stub


class OperatorCookieTests(unittest.TestCase):
    def test_the_operator_cookie_is_sent_on_every_request(self):
        with patch.object(checks, "_bound_session_cookie", return_value=""):
            result, stub = _run({"url": URL, "param": "q",
                                 "cookie": "sess=abc123"})
        self.assertEqual("confirmed", result.verdict)
        self.assertEqual(2, len(stub.calls), "baseline + probe expected")
        for method, url, headers in stub.calls:
            self.assertEqual("sess=abc123", headers.get("Cookie"), url)
        self.assertIn("cookie=operator", result.evidence)

    def test_the_bound_session_is_still_used_without_an_operator_cookie(self):
        with patch.object(checks, "_bound_session_cookie", return_value="bound=xyz"):
            result, stub = _run({"url": URL, "param": "q"})
        self.assertEqual("confirmed", result.verdict)
        for method, url, headers in stub.calls:
            self.assertEqual("bound=xyz", headers.get("Cookie"), url)
        self.assertIn("cookie=session", result.evidence)

    def test_no_session_is_reported_as_none(self):
        with patch.object(checks, "_bound_session_cookie", return_value=""):
            result, stub = _run({"url": URL, "param": "q"})
        for method, url, headers in stub.calls:
            self.assertNotIn("Cookie", headers, url)
        self.assertIn("cookie=none", result.evidence)


if __name__ == "__main__":
    unittest.main()
