"""Fixtures for the LDAP-injection and IDOR detectors (2026-11-11).

Synthetic values only: example.test endpoints, a fake directory listing and an
invented peer marker. The transport and scope gate are patched.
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


class LdapInjectionTest(unittest.TestCase):
    URL = "https://example.test/ldap/login"

    def _run(self, responder):
        with _Stub(responder):
            return checks.check_ldap_injection(
                {"hostname": "example.test"}, {"url": self.URL, "field": "login"},
                None)

    def test_wildcard_widening_confirms(self):
        def responder(method, url, kw):
            body = (kw.get("body") or b"").decode()
            if "login=%2A" in body:
                return 200, HTML, "<table>" + "<tr><td>user</td></tr>" * 12 + "</table>"
            return 200, HTML, "<p>no results</p>"

        result = self._run(responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("wildcard=200", result.evidence)

    def test_identical_pages_are_not_found(self):
        result = self._run(lambda m, u, kw: (200, HTML, "<p>same</p>"))
        self.assertEqual(result.verdict, "not_found")

    def test_server_error_is_inconclusive(self):
        result = self._run(lambda m, u, kw: (500, HTML, "boom"))
        self.assertEqual(result.verdict, "inconclusive")

    def test_refused_mutation_is_inconclusive(self):
        result = self._run(lambda m, u, kw: PermissionError("refused"))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("mutation gate refused", result.summary)


class IdorSwapTest(unittest.TestCase):
    URL = "https://example.test/order?id=42"

    def _run(self, responder, **inputs):
        payload = {"url": self.URL, "peer_marker": "PEER-ORDER-77", **inputs}
        with _Stub(responder):
            return checks.check_idor_swap(
                {"hostname": "example.test"}, payload, None)

    def test_other_objects_marker_confirms(self):
        def responder(method, url, kw):
            if "id=42" in url:
                return 200, HTML, "<p>order PEER-ORDER-77 for another user</p>"
            return 200, HTML, "<p>your order</p>"

        result = self._run(responder, control_url="https://example.test/order?id=1")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("marker=True", result.evidence)

    def test_dirty_control_is_inconclusive(self):
        result = self._run(lambda m, u, kw: (200, HTML, "<p>PEER-ORDER-77</p>"),
                           control_url="https://example.test/order?id=1")
        self.assertEqual(result.verdict, "inconclusive")

    def test_gate_is_inconclusive(self):
        result = self._run(lambda m, u, kw: (302, {"location": "/login", **HTML}, ""))
        self.assertEqual(result.verdict, "inconclusive")

    def test_without_a_marker_it_refuses_to_judge(self):
        with _Stub(lambda m, u, kw: (200, HTML, "")):
            result = checks.check_idor_swap(
                {"hostname": "example.test"}, {"url": self.URL}, None)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("cannot be judged", result.summary)

    def test_the_operator_cookie_is_sent_on_both_reads(self):
        def responder(method, url, kw):
            if "id=42" in url:
                return 200, HTML, "<p>PEER-ORDER-77 for another user</p>"
            return 200, HTML, "<p>your order</p>"

        with _Stub(responder) as stub:
            result = checks.check_idor_swap(
                {"hostname": "example.test"},
                {"url": self.URL, "peer_marker": "PEER-ORDER-77",
                 "control_url": "https://example.test/order?id=1",
                 "cookie": "sess=idor1"}, None)
        self.assertEqual("confirmed", result.verdict)
        self.assertEqual(2, len(stub.calls))
        for method, url, kw in stub.calls:
            self.assertEqual("sess=idor1",
                             (kw.get("headers") or {}).get("Cookie"), url)
        self.assertIn("cookie=operator", result.evidence)

    def test_the_bound_session_is_used_without_a_cookie(self):
        with patch.object(checks, "_bound_session_cookie", return_value="bound=1"):
            with _Stub(lambda m, u, kw: (200, HTML, "PEER-ORDER-77")) as stub:
                checks.check_idor_swap(
                    {"hostname": "example.test"},
                    {"url": self.URL, "peer_marker": "PEER-ORDER-77"}, None)
        for method, url, kw in stub.calls:
            self.assertEqual("bound=1",
                             (kw.get("headers") or {}).get("Cookie"), url)


class RegistrationTest(unittest.TestCase):
    def test_registered(self):
        for playbook in ("ldap-injection", "idor-swap"):
            self.assertIn(playbook, checks.CHECK_FUNCS)
            self.assertIn(playbook, checks.INPUT_SPECS)


if __name__ == "__main__":
    unittest.main()
