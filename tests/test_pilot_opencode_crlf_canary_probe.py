"""Pilot acceptance: CRLF response-header injection canary probe.

One no-follow GET with the parameter set to a raw CRLF + unique canary
header; confirmed only when the response header map contains the
injected canary header name. Location-only reflection is not_found;
5xx/429 inconclusive. The probe value must arrive single-encoded
(%0D%0A on the wire), never double-encoded.
"""
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_crlf_canary_probe as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, responder):
        self.responder = responder
        self.urls = []
        self.follow_flags = []

    def __call__(self, method, url, **kwargs):
        self.urls.append(url)
        self.follow_flags.append(kwargs.get("follow_redirects", True))
        code, hdrs, body = self.responder(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {code}\n\n"))
        return code, hdrs, body


def _param_of(url):
    return urllib.parse.parse_qs(
        urllib.parse.urlsplit(url).query).get("next", [""])[0]


class CrlfCanaryProbeTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "injection", "value": "example.test/redir?next",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _inputs(self):
        return {"url": "http://example.test/redir?next=/home",
                "param": "next"}

    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_crlf_header_injection(self._finding(),
                                                   self._inputs(),
                                                   self.project)

    def test_confirmed_when_canary_header_appears(self):
        def responder(url):
            value = _param_of(url)
            # server splits headers: canary name reaches the header map
            name = value.split("\r\n", 1)[1].split(":", 1)[0].strip().lower()
            return 200, {name: value.split(":", 1)[1].strip()}, ""
        fake = _Fake(responder)
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.urls), 1)
        self.assertTrue(all(not f for f in fake.follow_flags))
        self.assertIn("canary_header=present", result.evidence)
        self.assertNotIn("Set-Cookie", result.summary)

    def test_probe_value_is_single_encoded_on_the_wire(self):
        fake = _Fake(lambda url: (200, {}, ""))
        self._run(fake)
        raw_query = urllib.parse.urlsplit(fake.urls[0]).query
        self.assertIn("%0d%0a", raw_query.lower())
        self.assertNotIn("%250d", raw_query.lower())  # no double encoding
        value = _param_of(fake.urls[0])
        self.assertTrue(value.startswith("\r\nX-Udjat-CRLF-Canary: "))

    def test_location_reflection_only_is_not_found(self):
        def responder(url):
            return 302, {"location": _param_of(url)}, ""
        result = self._run(_Fake(responder))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("reflection only", result.summary)

    def test_plain_200_is_not_found(self):
        result = self._run(_Fake(lambda url: (200, {}, "ok")))
        self.assertEqual(result.verdict, "not_found")

    def test_500_is_inconclusive_and_429_too(self):
        self.assertEqual(
            self._run(_Fake(lambda url: (500, {}, ""))).verdict,
            "inconclusive")
        self.assertEqual(
            self._run(_Fake(lambda url: (429, {}, ""))).verdict,
            "inconclusive")

    def test_missing_param_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(
                lambda url: (200, {}, ""))):
            result = mod.check_crlf_header_injection(self._finding(), {},
                                                     self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
