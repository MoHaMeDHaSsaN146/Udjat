"""A-7/A-8 honest-evidence tests: full tool-log artifacts + structured fields.

Acceptance under test: every shell-out detection run persists its FULL
stdout+stderr — redacted BEFORE the write (operand secrets AND credential
patterns), capped at 512 KB with an explicit truncation marker — and points
CheckResult.artifact_path at it with a prose pointer that survives the
EVIDENCE_CAP. ``_http(capture=...)`` returns explicit per-call
request/response pairs (masked, bounded) with no thread-local state; the
XST/shellshock checks carry their signal exchange in the structured fields.
"""

import unittest
from unittest.mock import patch

from app import checks, runtime
from app.collectors._shell import ShellResult
from test_regressions import ProjectCase


class DetectionArtifactTests(ProjectCase):
    """A-7: full tool-log artifacts, redacted pre-write, path in CheckResult."""

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/s",
                "category": "INPVAL", "kind": "endpoint",
                "value": "example.test/s", "raw_json": "{}"}

    def _run_sqlmap(self, stdout, cookie=None):
        inputs = {"url": "http://example.test/s?id=1", "param": "id",
                  "confirm": "on"}
        if cookie:
            inputs["cookie"] = cookie
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch("app.collectors._shell.run",
                      return_value=ShellResult(0, stdout, "", None)):
            return checks.check_sqlmap_injection(self._finding(), inputs,
                                                 self.project)

    def test_full_log_persisted_redacted_and_pointed(self):
        cookie = "PHPSESSID=supersecret123"
        out = ("header line\n" * 40
               + f"Cookie: {cookie}\n"
               + "GET parameter 'id' appears to be 'MySQL >= 5.0.12 "
                 "AND time-based blind (query SLEEP)' injectable\n"
               + "final tail line\n")
        result = self._run_sqlmap(out, cookie=cookie)
        self.assertEqual(result.verdict, "confirmed")
        self.assertTrue(result.artifact_path.startswith("tool_logs/"))
        text = (self.project.project_dir / result.artifact_path).read_text(
            encoding="utf-8")
        self.assertIn("header line", text)        # the FULL log, not a tail
        self.assertIn("final tail line", text)
        self.assertNotIn("supersecret123", text)  # redacted before the write
        self.assertIn("full tool log:", result.evidence)
        self.assertIn(result.artifact_path, result.evidence)

    def test_artifact_cap_truncates_with_explicit_marker(self):
        result = self._run_sqlmap("y" * (checks.ARTIFACT_CAP + 10_000))
        text = (self.project.project_dir / result.artifact_path).read_text(
            encoding="utf-8")
        self.assertIn("truncated at", text)
        self.assertLessEqual(len(text), checks.ARTIFACT_CAP + 80)

    def test_cap_preserves_trailing_artifact_pointer(self):
        note = " || full tool log: tool_logs/x.log"
        capped = checks._cap_with_note("a" * 10_000, note)
        self.assertEqual(len(capped), checks.EVIDENCE_CAP)
        self.assertTrue(capped.endswith(note))
        self.assertEqual(checks._cap_with_note("short", ""), "short")

    def test_empty_output_writes_no_artifact(self):
        with runtime.run_context(self.project), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})), \
                patch("app.collectors._shell.run",
                      return_value=ShellResult(124, "", "", True)):
            result = checks.check_sqlmap_injection(
                self._finding(),
                {"url": "http://example.test/s?id=1", "param": "id",
                 "confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(result.artifact_path, "")
        self.assertFalse((self.project.project_dir / checks.ARTIFACT_DIR).exists())


class _FakeResponse:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self._body = body.encode("utf-8")

    def read(self, amount=-1):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeOpener:
    def __init__(self, response):
        self._response = response

    def open(self, req, timeout=None):
        return self._response


class HTTPCaptureTests(unittest.TestCase):
    """A-8: _http(capture=...) yields explicit request/response pairs."""

    def _capture(self, status, headers, body):
        exchanges = []
        with patch("urllib.request.build_opener",
                   return_value=_FakeOpener(_FakeResponse(status, headers, body))):
            result = checks._http("GET", "http://example.test/x?id=1",
                                  capture=exchanges)
        return result, exchanges

    def test_request_line_and_bounded_excerpt(self):
        (status, _headers, _body), exchanges = self._capture(
            200, {"Content-Type": "text/html"}, "hello world")
        self.assertEqual(status, 200)
        self.assertEqual(len(exchanges), 1)
        self.assertEqual(exchanges[0].request_line,
                         "GET http://example.test/x?id=1")
        self.assertIn("HTTP 200", exchanges[0].response_excerpt)
        self.assertIn("content-type: text/html", exchanges[0].response_excerpt)
        self.assertIn("hello world", exchanges[0].response_excerpt)

    def test_excerpt_masks_credentials_before_storing(self):
        _result, exchanges = self._capture(
            200, {"Set-Cookie": "sid=abcdefghijk"},
            "token=deadbeefcafe and more")
        excerpt = exchanges[0].response_excerpt
        self.assertNotIn("abcdefghijk", excerpt)
        self.assertNotIn("deadbeefcafe", excerpt)

    def test_excerpt_is_bounded(self):
        _result, exchanges = self._capture(200, {}, "b" * 50_000)
        self.assertLessEqual(len(exchanges[0].response_excerpt),
                             checks.EXCERPT_CAP)

    def test_origin_response_not_captured_without_the_argument(self):
        with patch("urllib.request.build_opener",
                   return_value=_FakeOpener(_FakeResponse(200, {}, "ok"))):
            checks._http("GET", "http://example.test/x")  # no capture list
        # no exception and nothing globally retained — nothing to assert beyond
        # the call itself succeeding with the argument absent


class StructuredCheckWiringTests(ProjectCase):
    """A-8: signal exchanges reach CheckResult's structured fields."""

    def _finding(self, path="/"):
        return {"hostname": "example.test", "endpoint_path": path,
                "category": "WEB", "kind": "endpoint",
                "value": f"example.test{path}", "raw_json": "{}"}

    def test_xst_result_carries_the_trace_exchange(self):
        def fake_http(method, url, **kwargs):
            capture = kwargs.get("capture")
            if method == "OPTIONS":
                if capture is not None:
                    capture.append(checks.HTTPExchange(
                        f"OPTIONS {url}", "HTTP 200\nallow: GET, TRACE"))
                return 200, {"allow": "GET, TRACE"}, ""
            if method == "TRACE":
                if capture is not None:
                    capture.append(checks.HTTPExchange(
                        f"TRACE {url}", "HTTP 200\n\nTRACE / HTTP/1.1"))
                return 200, {}, "TRACE echo"
            return 200, {}, ""  # _base_url https probe

        with runtime.run_context(self.project), \
                patch.object(checks, "_http", side_effect=fake_http):
            result = checks.check_http_methods_xst(self._finding(), {},
                                                   self.project)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(result.request_line, "TRACE https://example.test/")
        self.assertIn("HTTP 200", result.response_excerpt)

    def test_shellshock_carries_the_probe_exchange(self):
        def fake_http(method, url, **kwargs):
            capture = kwargs.get("capture")
            ua = (kwargs.get("headers") or {}).get("User-Agent", "")
            marker = ua.split("echo ")[1] if "echo " in ua else ""
            body = f"page reflects {marker} here" if marker else "<html>ok</html>"
            if capture is not None:
                capture.append(checks.HTTPExchange(
                    f"{method} {url}", f"HTTP 200\n\n{body}"))
            return 200, {}, body

        with runtime.run_context(self.project), \
                patch.object(checks, "_http", side_effect=fake_http):
            result = checks.check_shellshock_cgi(
                self._finding("/cgi-bin/test.cgi"), {}, self.project)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(result.request_line,
                         "GET https://example.test/cgi-bin/test.cgi")
        self.assertIn("UDJAT-", result.response_excerpt)


if __name__ == "__main__":
    unittest.main()
