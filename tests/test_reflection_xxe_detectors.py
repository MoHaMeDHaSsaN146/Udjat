"""Fixtures for the reflection and XXE detectors (2026-11-11).

All endpoints are example.test, every marker is synthetic, and the "password
file" line is a literal string in the fake response. No socket is opened.
"""
import html as html_lib
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks

HTML = {"content-type": "text/html; charset=utf-8"}
XML = {"content-type": "application/xml"}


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
            code, headers, body = answer
            return code, dict(headers), body

        self._p1 = patch.object(checks, "_http", side_effect=fake_http)
        self._p2 = patch.object(checks, "_checked_host", return_value=self.host)
        self._p1.start()
        self._p2.start()
        return self

    def __exit__(self, *exc):
        self._p2.stop()
        self._p1.stop()
        return False


class ReflectedMarkerTest(unittest.TestCase):
    URL = "https://example.test/search?q=hello"

    def _run(self, responder, **inputs):
        payload = {"url": self.URL, "source": "query", "name": "q", **inputs}
        with _Stub(responder):
            return checks.check_reflected_marker(
                {"hostname": "example.test"}, payload, None)

    def test_raw_marker_confirms(self):
        def responder(method, url, kw):
            parts = urllib.parse.urlsplit(url)
            if "udjat-refl" in urllib.parse.unquote_plus(parts.query):
                value = urllib.parse.parse_qs(parts.query)["q"][0]
                return 200, HTML, f"<p>you searched {value}</p>"
            return 200, HTML, "<p>you searched hello</p>"

        result = self._run(responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("raw_markup=True", result.evidence)

    def test_encoded_marker_is_not_found(self):
        def responder(method, url, kw):
            parts = urllib.parse.urlsplit(url)
            if "udjat-refl" in urllib.parse.unquote_plus(parts.query):
                value = urllib.parse.parse_qs(parts.query)["q"][0]
                return 200, HTML, f"<p>{html_lib.escape(value)}</p>"
            return 200, HTML, "<p>search</p>"

        result = self._run(responder)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("escaped_only=True", result.evidence)

    def test_absent_marker_is_not_found(self):
        result = self._run(lambda m, u, kw: (200, HTML, "<p>nothing</p>"))
        self.assertEqual(result.verdict, "not_found")

    def test_gate_is_inconclusive(self):
        result = self._run(lambda m, u, kw: (302, {"location": "/login", **HTML}, ""))
        self.assertEqual(result.verdict, "inconclusive")

    def test_header_source_confirms(self):
        def responder(method, url, kw):
            value = (kw.get("headers") or {}).get("Referer", "")
            return 200, HTML, f"<a>{value}</a>" if "udjat-refl" in value else "<a></a>"

        payload = {"url": "https://example.test/page", "source": "header",
                   "name": "Referer"}
        with _Stub(responder):
            result = checks.check_reflected_marker(
                {"hostname": "example.test"}, payload, None)
        self.assertEqual(result.verdict, "confirmed")


class XxeFileReadTest(unittest.TestCase):
    URL = "https://example.test/api/stock"

    def _run(self, responder):
        with _Stub(responder):
            return checks.check_xxe_file_read(
                {"hostname": "example.test"}, {"url": self.URL}, None)

    def test_entity_resolving_to_the_file_confirms(self):
        def responder(method, url, kw):
            body = (kw.get("body") or b"").decode("utf-8", "replace")
            if "&xxe;" in body:
                return 200, XML, "<stock>root:x:0:0:root:/root:/bin/bash</stock>"
            return 200, XML, "<stock>12</stock>"

        result = self._run(responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("probe=200/marker=True", result.evidence)

    def test_dirty_control_invalidates(self):
        result = self._run(lambda m, u, kw: (200, XML, "root:x:0:0"))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("control response already contains the marker", result.summary)

    def test_no_resolution_is_not_found(self):
        result = self._run(lambda m, u, kw: (200, XML, "<stock>12</stock>"))
        self.assertEqual(result.verdict, "not_found")

    def test_parser_error_is_inconclusive(self):
        result = self._run(lambda m, u, kw: (500, XML, "parser error"))
        self.assertEqual(result.verdict, "inconclusive")

    def test_gate_refusal_is_inconclusive(self):
        result = self._run(lambda m, u, kw: PermissionError("mutation refused"))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("mutation gate refused", result.summary)


class RegistrationTest(unittest.TestCase):
    def test_registered(self):
        for playbook in ("reflected-marker", "xxe-file-read"):
            self.assertIn(playbook, checks.CHECK_FUNCS)
            self.assertIn(playbook, checks.INPUT_SPECS)


if __name__ == "__main__":
    unittest.main()
