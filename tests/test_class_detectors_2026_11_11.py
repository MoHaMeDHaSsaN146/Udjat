"""Fixtures for the three class detectors added on 2026-11-11.

Every value here is synthetic: example.test hosts, reserved .invalid canaries,
and a fake /etc/passwd line. The transport and the scope gate are patched, so
the module never opens a socket.

Each detector has to fail closed: a gate page, a failed control or a body that
merely echoes the canary must not become `confirmed`.
"""
import unittest
from unittest.mock import patch

from app import checks

HTML = {"content-type": "text/html; charset=utf-8"}


class _Stub:
    """Answer HTTP calls from a callable, and record what was asked."""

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


class HostHeaderInjectionTest(unittest.TestCase):
    URL = "https://example.test/reset"

    def _run(self, responder):
        with _Stub(responder):
            return checks.check_host_header_injection(
                {"hostname": "example.test"}, {"url": self.URL}, None)

    def test_host_in_a_reset_link_confirms(self):
        def responder(method, url, kw):
            host = (kw.get("headers") or {}).get("Host", "")
            if host:
                return 200, HTML, f'<a href="http://{host}/reset?t=1">go</a>'
            return 200, HTML, "<p>no link</p>"

        result = self._run(responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("HTML attribute", result.summary)
        self.assertIn("sinks=['HTML attribute']", result.evidence)

    def test_a_refused_host_is_not_a_finding(self):
        result = self._run(lambda m, u, kw: (400, HTML, "bad request"))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("refused", result.summary)

    def test_prose_reflection_is_inconclusive(self):
        def responder(method, url, kw):
            host = (kw.get("headers") or {}).get("Host", "")
            return 200, HTML, f"<p>your host is {host}</p>" if host else "<p>x</p>"

        result = self._run(responder)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("reflection alone", result.summary)

    def test_transport_failure_never_confirms(self):
        result = self._run(lambda m, u, kw: OSError("network down"))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("rerun", result.summary)


class TraversalFileReadTest(unittest.TestCase):
    URL = "https://example.test/view.php?page=home"
    PASSWD = "root:x:0:0:root:/root:/bin/bash\n"

    def _run(self, responder):
        with _Stub(responder):
            return checks.check_traversal_file_read(
                {"hostname": "example.test"},
                {"url": self.URL, "param": "page"}, None)

    def test_a_real_read_confirms_and_the_control_stays_clean(self):
        def responder(method, url, kw):
            if "etc%2Fpasswd" in url or "etc/passwd" in url.replace("%2F", "/"):
                return 200, HTML, self.PASSWD
            return 200, HTML, "<p>file not found</p>"

        result = self._run(responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("control=200", result.evidence)
        self.assertIn("marker=True", result.evidence)

    def test_a_dirty_control_invalidates_the_run(self):
        result = self._run(lambda m, u, kw: (200, HTML, self.PASSWD))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("control page already contains the marker", result.summary)

    def test_no_marker_is_not_found(self):
        result = self._run(lambda m, u, kw: (200, HTML, "<p>nothing</p>"))
        self.assertEqual(result.verdict, "not_found")

    def test_a_login_gate_is_inconclusive(self):
        def responder(method, url, kw):
            return 302, {"location": "/login", **HTML}, ""

        result = self._run(responder)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("gate", result.summary)

    def test_missing_inputs_are_an_error(self):
        with _Stub(lambda m, u, kw: (200, HTML, "")):
            result = checks.check_traversal_file_read(
                {"hostname": "example.test"}, {"url": self.URL}, None)
        self.assertEqual(result.verdict, "error")
        self.assertIn("parameter", result.summary)


class DisclosureEndpointTest(unittest.TestCase):
    def _run(self, kind, responder):
        with _Stub(responder):
            return checks.check_disclosure_endpoint(
                {"hostname": "example.test"}, {"kind": kind}, None)

    def test_robots_with_rules_confirms(self):
        body = "User-agent: *\nDisallow: /admin/\n"
        result = self._run("robots", lambda m, u, kw: (200, {"content-type": "text/plain"}, body))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("/robots.txt", result.evidence.replace("kind=robots", ""))

    def test_robots_empty_is_not_found(self):
        result = self._run("robots", lambda m, u, kw: (200, {"content-type": "text/plain"}, ""))
        self.assertEqual(result.verdict, "not_found")

    def test_crossdomain_wildcard_confirms(self):
        body = '<cross-domain-policy><allow-access-from domain="*" /></cross-domain-policy>'
        result = self._run("crossdomain", lambda m, u, kw: (200, {"content-type": "text/xml"}, body))
        self.assertEqual(result.verdict, "confirmed")

    def test_version_header_needs_a_number(self):
        result = self._run("version-headers",
                           lambda m, u, kw: (200, {"server": "nginx"}, "<html></html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_version_header_with_a_number_confirms(self):
        result = self._run("version-headers",
                           lambda m, u, kw: (200, {"x-powered-by": "PHP/7.4.3"}, "<html></html>"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("7.4.3", result.evidence)

    def test_unknown_kind_is_an_error(self):
        result = self._run("nonsense", lambda m, u, kw: (200, HTML, ""))
        self.assertEqual(result.verdict, "error")


class RegistrationTest(unittest.TestCase):
    def test_the_three_detectors_are_registered(self):
        for playbook in ("host-header-injection", "traversal-file-read",
                         "disclosure-endpoint"):
            self.assertIn(playbook, checks.CHECK_FUNCS)
            self.assertIn(playbook, checks.INPUT_SPECS)


if __name__ == "__main__":
    unittest.main()
