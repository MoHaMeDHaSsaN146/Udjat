"""Clickjacking is judged from headers, and only from a response that can carry them.

The claim the check makes is an ABSENCE: no X-Frame-Options and no CSP
frame-ancestors. So every response that cannot speak about headers — a redirect,
a login gate, an empty body, a non-HTML document, an X-Frame-Options value no
browser agrees on — must come back `inconclusive`, never "frameable". The page is
never framed, rendered or clicked, and these tests use no network at all.
"""
import unittest
from unittest.mock import patch

from app import checks

HTML = {"content-type": "text/html; charset=utf-8"}
BODY = "<html><body><form>pay</form></body></html>"


class FrameProtectionCheckTest(unittest.TestCase):
    def _run(self, headers=None, code=200, body=BODY, inputs=None):
        def fake_http(method, url, **kw):
            self.assertEqual(method, "GET")
            self.assertFalse(kw.get("follow_redirects", True),
                             "a redirect hop would hide the judged response")
            return code, dict(HTML if headers is None else headers), body

        with patch.object(checks, "_http", side_effect=fake_http), \
                patch.object(checks, "_checked_host", return_value="example.test"):
            return checks.check_frame_protection(
                {"hostname": "example.test"},
                {"url": "https://example.test/account"} if inputs is None else inputs,
                None)

    def test_a_bare_html_page_is_confirmed(self):
        result = self._run()
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("no X-Frame-Options", result.summary)

    def test_the_confirmation_states_it_was_not_rendered(self):
        self.assertIn("never framed or clicked", self._run().summary)

    def test_x_frame_options_deny_is_not_found(self):
        result = self._run({"content-type": "text/html", "x-frame-options": "DENY"})
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("DENY", result.summary)

    def test_x_frame_options_sameorigin_is_not_found(self):
        result = self._run({"content-type": "text/html",
                            "x-frame-options": "SAMEORIGIN"})
        self.assertEqual(result.verdict, "not_found")

    def test_csp_frame_ancestors_none_is_not_found(self):
        result = self._run({"content-type": "text/html",
                            "content-security-policy": "default-src 'self'; frame-ancestors 'none'"})
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("frame-ancestors", result.summary)

    def test_a_named_ancestor_still_refuses_an_arbitrary_origin(self):
        result = self._run({"content-type": "text/html",
                            "content-security-policy": "frame-ancestors https://trusted.test"})
        self.assertEqual(result.verdict, "not_found")

    def test_csp_without_frame_ancestors_is_still_frameable(self):
        result = self._run({"content-type": "text/html",
                            "content-security-policy": "default-src 'self'"})
        self.assertEqual(result.verdict, "confirmed")

    def test_a_wildcard_ancestor_is_frameable(self):
        result = self._run({"content-type": "text/html",
                            "content-security-policy": "frame-ancestors *"})
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("allows any origin", result.summary)

    def test_an_unjudgeable_x_frame_options_value_is_inconclusive(self):
        result = self._run({"content-type": "text/html",
                            "x-frame-options": "CHOCOLATE"})
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("not a value this check can judge", result.summary)

    def test_a_redirect_is_not_a_verdict(self):
        result = self._run({"content-type": "text/html", "location": "/login"},
                           code=302)
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_200_login_page_is_the_page_under_test(self):
        # A login page is exactly a framing target; treating its title as a
        # "gate" made every clickjacking finding on it a false inconclusive.
        result = self._run(
            body='<html><title>Login Page</title><form>sign in</form></html>')
        self.assertEqual(result.verdict, "confirmed")

    def test_a_non_html_document_is_not_a_verdict(self):
        result = self._run({"content-type": "application/json"}, body='{"ok":true}')
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("not an HTML document", result.summary)

    def test_an_empty_html_body_is_not_a_verdict(self):
        result = self._run(body="   ")
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("empty", result.summary)

    def test_a_transport_failure_is_inconclusive_and_says_so(self):
        def boom(method, url, **kw):
            raise TimeoutError("no answer")

        with patch.object(checks, "_http", side_effect=boom), \
                patch.object(checks, "_checked_host", return_value="example.test"):
            result = checks.check_frame_protection(
                {"hostname": "example.test"},
                {"url": "https://example.test/account"}, None)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("request failed", result.summary)

    def test_a_missing_url_is_an_error(self):
        result = self._run(inputs={})
        self.assertEqual(result.verdict, "error")
        self.assertIn("URL is required", result.summary)

    def test_the_evidence_keeps_the_headers_it_judged(self):
        result = self._run({"content-type": "text/html", "x-frame-options": "DENY"})
        self.assertIn("x-frame-options", result.evidence)
        self.assertIn("GET https://example.test/account", result.request_line)


class FrameProtectionRegistrationTest(unittest.TestCase):
    def test_the_draft_playbook_now_has_an_automated_check(self):
        self.assertIn("clickjacking-frame-protection-missing", checks.CHECK_FUNCS)
        self.assertTrue(checks.is_automated("clickjacking-frame-protection-missing"))

    def test_it_asks_for_the_page_and_nothing_that_writes(self):
        names = [field.name for field in checks.needs_input(
            "clickjacking-frame-protection-missing")]
        self.assertEqual(names, ["url", "cookie"])

    def test_no_second_confirmation_is_required_for_a_header_read(self):
        self.assertFalse(checks.needs_second_confirmation(
            "clickjacking-frame-protection-missing"))


if __name__ == "__main__":
    unittest.main()
