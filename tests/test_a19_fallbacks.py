"""A-19: in-house SQLi/XSS fallback probes when the binaries are blocked.

Acceptance under test: when sqlmap/dalfox are missing (or blocked by the
budget gate), the checks fall back to bounded pure-Python probes — SQLi:
baseline + quote + boolean pair (4 requests when clean, up to 6 with the
repeat pair; error-signature or boolean-differential only, GET or POST body);
XSS: baseline + 2 inert-markup reflection
probes (<=3 requests) that never send script payloads. Both carry the
session cookie on the wire only, stop at confirmation, and never escalate.
"""

import os
import types
import unittest
import urllib.error
import urllib.parse
from unittest.mock import patch

from app import checks
from test_regressions import ProjectCase

URL = "http://example.test/s?id=1"
BASE_INPUTS = {"url": URL, "param": "id"}


def _missing(tool="sqlmap"):
    return types.SimpleNamespace(missing_binary=tool, stdout="", stderr="",
                                 returncode=127, timed_out=False)


def _value(url):
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get("id", [""])[0]


def _ok(body, code=200):
    return (code, {}, body)


class _SqliHTTP:
    def __init__(self, fail=False):
        self.calls = []
        self.headers = []
        self.fail = fail

    def __call__(self, method, url, **kwargs):
        value = _value(url)
        self.calls.append(value)
        self.headers.append((kwargs.get("headers") or {}).get("Cookie"))
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
        if self.fail:
            raise urllib.error.URLError("boom")
        if value.endswith("'"):
            return _ok("You have an error in your SQL syntax near ''")
        if value.endswith("' AND '1'='2"):
            return _ok("x" * 400)
        return _ok("x" * 200)


class SqliInHouseTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/s",
                "category": "INPVAL", "kind": "discovered_param",
                "value": "example.test/s ? id", "raw_json": "{}"}

    def _run(self, fake, inputs=None):
        inputs = inputs or dict(BASE_INPUTS)
        with patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch("app.collectors._shell.run", return_value=_missing("sqlmap")), \
                patch.object(checks, "_http", side_effect=fake):
            return checks.check_sqlmap_injection(self._finding(), inputs,
                                                 self.project)

    def test_quote_error_signature_confirms_and_stops(self):
        fake = _SqliHTTP()
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 2)  # stop at confirmation
        self.assertIn("in-house probe", result.summary)
        self.assertIn("sqlmap unavailable", result.summary)
        self.assertIn("error-based injectable", result.summary)
        self.assertIn("sent=2/26", result.evidence)

    def test_boolean_pair_confirms(self):
        fake = _SqliHTTP()

        def fake_call(method, url, **kwargs):
            value = _value(url)
            fake.calls.append(value)
            capture = kwargs.get("capture")
            if capture is not None:
                capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
            if value.endswith("' AND '1'='2"):
                return _ok("x" * 400)
            return _ok("x" * 200)

        result = self._run(fake_call)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 23)  # 3 contexts + 14 corpus shapes + repeated controls
        self.assertIn("boolean-based injectable", result.summary)

    def test_clean_target_is_not_found(self):
        def fake(method, url, **kwargs):
            capture = kwargs.get("capture")
            if capture is not None:
                capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
            return _ok("x" * 200)

        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("4 bounded probes", result.summary)

    def test_transport_failure_is_inconclusive(self):
        fake = _SqliHTTP(fail=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(len(fake.calls), 1)

    def test_cookie_rides_the_wire_only(self):
        fake = _SqliHTTP()
        result = self._run(fake, inputs=dict(BASE_INPUTS,
                                             cookie="sid=SECRETVALUE"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertTrue(all(h == "sid=SECRETVALUE" for h in fake.headers))
        self.assertNotIn("SECRETVALUE", result.evidence)
        self.assertNotIn("SECRETVALUE", result.summary)

    def test_sqlmap_request_file_uses_tty(self):
        """sqlmap 1.10 treats a pipe as targets and drops -r; the check must
        give it a TTY so the request file (and its cookie) is tested."""
        from app.collectors import _shell
        result = types.SimpleNamespace(
            missing_binary=None, stdout="Parameter 'id' is 'AND boolean-based "
            "blind' injectable", stderr="", returncode=0, timed_out=False)
        with patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run", return_value=result) as run:
            out = checks.check_sqlmap_injection(self._finding(),
                                                dict(BASE_INPUTS), self.project)
        self.assertEqual(out.verdict, "confirmed")
        self.assertTrue(run.call_args.kwargs.get("tty"))

    def test_tool_negative_path_untouched(self):
        from app.collectors import _shell
        with patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch.object(_shell, "run",
                             return_value=types.SimpleNamespace(
                                 missing_binary=None, stdout="all tested "
                                 "parameters do not appear to be injectable",
                                 stderr="", returncode=0, timed_out=False)), \
                patch.object(checks, "_http",
                             side_effect=AssertionError("no HTTP in tool path")):
            result = checks.check_sqlmap_injection(self._finding(),
                                                   dict(BASE_INPUTS),
                                                   self.project)
        self.assertEqual(result.verdict, "not_found")
        self.assertNotIn("in-house", result.summary)

    def test_rotated_page_values_are_masked_before_comparison(self):
        state = {"n": 0}

        def fake(method, url, **kwargs):
            state["n"] += 1
            n = state["n"]
            capture = kwargs.get("capture")
            if capture is not None:
                capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
            return _ok("<html><body><p>session 2026-10-26T10:0"
                       f"{n}:00Z token {n:032x}</p>"
                       "<p>results 12 of 40</p></body></html>")

        result = self._run(fake)
        # A churning page must never be CONFIRMED. With the corpus sweep the
        # run reaches the stability re-check and reports inconclusive, which
        # is the honest label; pinning "not_found" would pin an accident of
        # how many probes ran.
        self.assertNotEqual(result.verdict, "confirmed")
        self.assertIn("masked-values=", result.evidence)
        self.assertEqual(state["n"], 22)  # 3 contexts + 14 corpus + stability re-check

    def test_stable_payload_rejection_is_not_found(self):
        calls = []

        def fake(method, url, **kwargs):
            value = _value(url)
            calls.append(value)
            capture = kwargs.get("capture")
            if capture is not None:
                capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
            if value != "1":
                return _ok('"Invalid product ID"', 400)
            return _ok("<html><body><p>Product 1: Pineapple Edition</p></body></html>")

        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 21)  # +3 contexts +14 corpus shapes
        self.assertIn("HTTP 400", result.summary)
        self.assertIn("not reachable", result.summary)

    def test_churning_baseline_is_inconclusive_with_measured_churn(self):
        state = {"n": 0}

        def fake(method, url, **kwargs):
            state["n"] += 1
            capture = kwargs.get("capture")
            if capture is not None:
                capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
            return _ok(f"<html><body><p>live counter {state['n']} "
                       f"{state['n']:032x}</p></body></html>")

        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("not stable", result.summary)
        self.assertIn("differing words", result.summary)
        self.assertEqual(state["n"], 22)  # +3 contexts +14 corpus, 4 probes + one re-check

    def test_post_body_carries_the_payload(self):
        seen = []

        def fake(method, url, **kwargs):
            body = (kwargs.get("body") or b"").decode()
            seen.append((method, url, body))
            capture = kwargs.get("capture")
            if capture is not None:
                capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
            if body == "id=1&Submit=Submit":
                return _ok("<html><body><p>Post 1 body</p></body></html>")
            return _ok('"Invalid post ID"', 400)

        result = self._run(fake, inputs={"url": "http://example.test/post",
                                         "param": "id",
                                         "data": "id=1&Submit=Submit"})
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(seen), 21)  # +3 contexts +14 corpus shapes
        self.assertTrue(all(m == "POST" and "?" not in u for m, u, _ in seen))
        self.assertTrue(any("%27" in body for _, _, body in seen))
        self.assertIn("POST", result.evidence)


class SqlmapRequestFileTests(unittest.TestCase):
    """A-11 request-file carriage, now including a POST body."""

    def test_post_body_rides_the_request_file(self):
        path = checks._sqlmap_request_file("http://example.test/s?id=1", "sid=1",
                                           "id=1&Submit=Submit")
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        finally:
            os.unlink(path)
        self.assertTrue(text.startswith("POST /s?id=1 HTTP/1.1"))
        self.assertIn("Content-Type: application/x-www-form-urlencoded", text)
        self.assertIn("Cookie: sid=1", text)
        self.assertTrue(text.rstrip().endswith("id=1&Submit=Submit"))

    def test_get_without_body_stays_get(self):
        path = checks._sqlmap_request_file("http://example.test/s?id=1")
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        finally:
            os.unlink(path)
        self.assertTrue(text.startswith("GET /s?id=1 HTTP/1.1"))
        self.assertNotIn("Content-Type", text)


class _XssHTTP:
    def __init__(self, encode=False, fail=False, drop_reflection=False):
        self.calls = []
        self.encode = encode
        self.fail = fail
        self.drop_reflection = drop_reflection

    def __call__(self, method, url, **kwargs):
        value = _value(url)
        self.calls.append(value)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
        if self.fail:
            raise urllib.error.URLError("boom")
        if self.drop_reflection or value.startswith("udjat1"):
            return _ok("nothing here")
        if self.encode:
            body = value.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            return _ok(body)
        return _ok(f'<div data-x="{value}">' if "<b>" in value else value)


class XssInHouseTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/s",
                "category": "INPVAL", "kind": "discovered_param",
                "value": "example.test/s ? q", "raw_json": "{}"}

    def _run(self, fake, inputs=None):
        inputs = inputs or dict(BASE_INPUTS)
        with patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch("app.collectors._shell.run", return_value=_missing("dalfox")), \
                patch.object(checks, "_http", side_effect=fake):
            return checks.check_dalfox_xss(self._finding(), inputs,
                                           self.project)

    def test_verbatim_markup_reflection_confirms_and_stops(self):
        fake = _XssHTTP()
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 2)  # stop at first reflection
        self.assertIn("in-house probe", result.summary)
        self.assertIn("dalfox unavailable", result.summary)
        self.assertIn("attribute-break", result.summary)
        self.assertIn("no script sent", result.summary)
        self.assertNotIn("alert", " ".join(fake.calls).lower())

    def test_encoded_reflection_is_not_found(self):
        fake = _XssHTTP(encode=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(fake.calls), 3)  # bounded at 3
        self.assertIn("encoded form", result.summary)

    def test_marker_not_reflected_is_not_found_after_one_request(self):
        fake = _XssHTTP(drop_reflection=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("not reflected", result.summary)

    def test_transport_failure_is_inconclusive(self):
        fake = _XssHTTP(fail=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
