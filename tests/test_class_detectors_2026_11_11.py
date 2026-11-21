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

    def _run(self, responder, inputs=None):
        with _Stub(responder):
            return checks.check_traversal_file_read(
                {"hostname": "example.test"},
                inputs or {"url": self.URL, "param": "page"}, None)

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

    def test_the_operator_cookie_is_sent_on_every_request(self):
        def responder(method, url, kw):
            if "etc" in url:
                return 200, HTML, self.PASSWD
            return 200, HTML, "<p>file not found</p>"

        with _Stub(responder) as stub:
            result = checks.check_traversal_file_read(
                {"hostname": "example.test"},
                {"url": self.URL, "param": "page", "cookie": "sess=trav1"}, None)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("cookie=operator", result.evidence)
        for method, url, kw in stub.calls:
            self.assertEqual("sess=trav1",
                             (kw.get("headers") or {}).get("Cookie"), url)

    def test_the_bound_session_is_used_without_a_cookie(self):
        with patch.object(checks, "_bound_session_cookie", return_value="bound=2"):
            with _Stub(lambda m, u, kw: (200, HTML, "<p>file not found</p>")) as stub:
                checks.check_traversal_file_read(
                    {"hostname": "example.test"},
                    {"url": self.URL, "param": "page"}, None)
        for method, url, kw in stub.calls:
            self.assertEqual("bound=2",
                             (kw.get("headers") or {}).get("Cookie"), url)

    def test_a_custom_file_and_marker_confirm_through_an_encoded_bypass(self):
        secret = "You found it submit the SHA-512 hash of your username as answer"

        def responder(method, url, kw):
            if "path-traversal-secret" in url and "%2e%2e%2f" in url:
                return 200, {"content-type": "image/jpeg"}, secret
            return 200, HTML, "<p>file not found</p>"

        result = self._run(responder, {
            "url": "https://example.test/PathTraversal/random-picture?id=1",
            "param": "id", "file": "path-traversal-secret",
            "marker": "You found it submit the SHA-512 hash",
        })
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("requested file", result.summary)
        self.assertIn("path-traversal-secret", result.evidence)

    def test_encoded_payloads_are_not_double_encoded(self):
        seen = []

        def responder(method, url, kw):
            seen.append(url)
            return 200, HTML, "<p>file not found</p>"

        self._run(responder, {
            "url": "https://example.test/view?id=1", "param": "id",
            "file": "path-traversal-secret",
            "marker": "not-present",
        })
        joined = " ".join(seen)
        self.assertIn("%2e%2e%2f", joined)
        self.assertNotIn("%252e", joined)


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
        self.assertIn("wildcard=True", result.evidence)
        self.assertIn("allow_rules=1", result.evidence)

    def test_crossdomain_tolerates_spacing_and_single_quotes(self):
        body = ("<cross-domain-policy><allow-access-from "
                "domain = '*' to-ports='*'/></cross-domain-policy>")
        result = self._run("crossdomain", lambda m, u, kw: (200, HTML, body))
        self.assertEqual(result.verdict, "confirmed", result.summary)

    def test_silverlight_policy_is_the_fallback(self):
        silver = ('<access-policy><cross-domain-access><policy><allow-from>'
                  '<domain uri="*"/></allow-from></policy>'
                  '</cross-domain-access></access-policy>')

        def responder(method, url, kw):
            if url.endswith("/crossdomain.xml"):
                return 404, {}, "not found"
            return 200, {"content-type": "text/xml"}, silver

        result = self._run("crossdomain", responder)
        self.assertEqual(result.verdict, "confirmed", result.summary)
        self.assertIn("clientaccesspolicy.xml", result.evidence)
        self.assertIn("root=access-policy", result.evidence)

    def test_crossdomain_named_origins_are_not_a_finding(self):
        body = ('<cross-domain-policy><allow-access-from '
                'domain="trusted.example"/></cross-domain-policy>')
        result = self._run("crossdomain", lambda m, u, kw: (200, HTML, body))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("names its allowed origins", result.summary)

    def test_a_crossdomain_empty_200_is_not_found(self):
        result = self._run("crossdomain", lambda m, u, kw: (200, HTML, ""))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("empty", result.summary)

    def test_a_wildcard_without_a_known_root_is_inconclusive(self):
        body = '<policy><allow-access-from domain="*"/></policy>'
        result = self._run("crossdomain", lambda m, u, kw: (200, HTML, body))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("not a known policy element", result.summary)

    def test_a_crossdomain_login_redirect_is_inconclusive(self):
        result = self._run("crossdomain",
                           lambda m, u, kw: (302, {"location": "/login"}, ""))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("gate", result.summary)

    def test_a_crossdomain_wildcard_costs_one_request(self):
        calls = []

        def responder(method, url, kw):
            calls.append(url)
            return 200, HTML, ('<cross-domain-policy>'
                               '<allow-access-from domain="*"/>'
                               '</cross-domain-policy>')

        result = self._run("crossdomain", responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 1)

    def test_crossdomain_out_of_scope_is_an_error_without_a_request(self):
        with patch.object(checks, "_checked_host",
                          side_effect=PermissionError("not in scope")), \
             patch.object(checks, "_http",
                          side_effect=AssertionError("no request may be sent")):
            result = checks.check_disclosure_endpoint(
                {"hostname": "example.test"}, {"kind": "crossdomain"}, None)
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)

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
                         "disclosure-endpoint", "java-deserialization-surface"):
            self.assertIn(playbook, checks.CHECK_FUNCS)
            self.assertIn(playbook, checks.INPUT_SPECS)


class JavaDeserializationSurfaceTest(unittest.TestCase):
    URL = "https://example.test/deserialization/task"
    STREAM = "rO0ABXVkamF0IQ=="

    def _run(self, responder, inputs=None):
        with _Stub(responder) as stub:
            result = checks.check_java_deserialization_surface(
                {"hostname": "example.test"},
                inputs or {"url": self.URL, "param": "token"}, None)
        return result, stub.calls

    def test_a_stream_and_named_field_is_surface_only_not_confirmed(self):
        body = (f'<form action="/task"><pre>{self.STREAM}</pre>'
                '<input name="token" /></form>')
        result, calls = self._run(lambda m, u, kw: (200, HTML, body))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("no object was submitted", result.summary)
        self.assertIn("valid_streams=1", result.evidence)
        self.assertIn("object_submitted=no", result.evidence)
        self.assertEqual([c[0] for c in calls], ["GET"])

    def test_source_mentions_are_not_a_confirmation(self):
        body = "<pre>ObjectInputStream ois = new ObjectInputStream(is);\nois.readObject();</pre>"
        result, _ = self._run(lambda m, u, kw: (200, HTML, body))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("did not prove", result.summary)

    def test_a_clean_page_is_not_found(self):
        result, _ = self._run(lambda m, u, kw: (200, HTML, "<p>nothing here</p>"))
        self.assertEqual(result.verdict, "not_found")

    def test_a_gate_is_inconclusive(self):
        result, _ = self._run(lambda m, u, kw: (302, {"location": "/login"}, ""))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("gate", result.summary)

    def test_missing_url_is_an_error(self):
        with _Stub(lambda m, u, kw: (200, HTML, "")):
            result = checks.check_java_deserialization_surface(
                {"hostname": "example.test"}, {}, None)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
