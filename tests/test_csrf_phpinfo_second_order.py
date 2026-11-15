"""Three read-only verdicts, each judged from the response it actually read.

CSRF: the claim is an ABSENCE (no anti-CSRF field, no SameSite), so only a page
that really carries a POST form can be judged — a redirect, a login gate, a
non-HTML document or a page without a POST form stays `inconclusive`.
phpinfo: a page that merely says "PHP" is not phpinfo; confirmation needs the
function marker, the version heading and directive rows.
Second order: the operator performs the write, the check reads the consuming
page, and a marker echoed from our own URL is refused so a stored result can
never be faked by reflection.

No network: every HTTP call is patched.
"""
import unittest
from unittest.mock import patch

from app import checks

HTML = {"content-type": "text/html; charset=utf-8"}


def _post_form(action="/save", fields='<input name="email"><input type="submit">'):
    return f'<html><body><form method="post" action="{action}">{fields}</form></body></html>'


class _Patched:
    """Patch the transport and the scope gate for one call."""

    def __init__(self, code=200, headers=None, body="", scheme="https",
                 host="example.test"):
        self.code = code
        self.headers = dict(HTML if headers is None else headers)
        self.body = body
        self.scheme = scheme
        self.host = host
        self.calls = []

    def __enter__(self):
        def fake_http(method, url, **kw):
            self.calls.append((method, url, kw))
            if isinstance(self.body, Exception):
                raise self.body
            return self.code, dict(self.headers), self.body

        self._p1 = patch.object(checks, "_http", side_effect=fake_http)
        self._p2 = patch.object(checks, "_checked_host", return_value=self.host)
        self._p1.start()
        self._p2.start()
        return self

    def __exit__(self, *exc):
        self._p2.stop()
        self._p1.stop()
        return False


class CsrfSurfaceTest(unittest.TestCase):
    def _run(self, **kw):
        kw.setdefault("body", _post_form())
        with _Patched(**kw):
            return checks.check_csrf_surface(
                {"hostname": "example.test"},
                {"url": "https://example.test/profile"}, None)

    def test_a_token_less_post_form_on_a_cookie_without_samesite_confirms(self):
        result = self._run()
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("anti-CSRF", result.summary)

    def test_the_summary_says_nothing_was_submitted(self):
        self.assertIn("nothing was submitted", self._run().summary)

    def test_an_anti_csrf_field_is_not_found(self):
        result = self._run(body=_post_form(
            fields='<input name="csrf_token" value="x"><input name="email">'))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("anti-CSRF field", result.summary)

    def test_the_django_field_name_is_recognised(self):
        result = self._run(body=_post_form(
            fields='<input name="csrfmiddlewaretoken"><input name="email">'))
        self.assertEqual(result.verdict, "not_found")

    def test_a_request_verification_token_is_recognised(self):
        result = self._run(body=_post_form(
            fields='<input name="__RequestVerificationToken"><input name="email">'))
        self.assertEqual(result.verdict, "not_found")

    def test_one_tokenized_form_does_not_excuse_a_second_bare_form(self):
        body = (_post_form(fields='<input name="csrf"><input name="email">')
                + _post_form(action="/delete", fields='<input name="id">'))
        result = self._run(body=body)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("1 of 2", result.summary)

    def test_samesite_lax_is_a_defence_against_a_cross_site_post(self):
        result = self._run(headers={"content-type": "text/html",
                                    "set-cookie": "SESSION=abc; SameSite=Lax"})
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("SameSite", result.summary)

    def test_samesite_strict_is_a_defence(self):
        result = self._run(headers={"content-type": "text/html",
                                    "set-cookie": "SESSION=abc; SameSite=Strict"})
        self.assertEqual(result.verdict, "not_found")

    def test_a_get_only_page_cannot_be_judged(self):
        result = self._run(body='<html><form method="get" action="/q">'
                                '<input name="q"></form></html>')
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("no POST form", result.summary)

    def test_a_page_without_forms_cannot_be_judged(self):
        result = self._run(body="<html><body>nothing here</body></html>")
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_redirect_is_not_a_verdict(self):
        result = self._run(code=302, headers={"content-type": "text/html",
                                              "location": "/login"})
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_json_body_is_not_a_verdict(self):
        result = self._run(headers={"content-type": "application/json"},
                           body='{"ok": true}')
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_transport_failure_says_rerun(self):
        result = self._run(body=TimeoutError("no answer"))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("request failed", result.summary)

    def test_a_missing_url_is_an_error(self):
        with _Patched(body=_post_form()):
            result = checks.check_csrf_surface({"hostname": "example.test"}, {}, None)
        self.assertEqual(result.verdict, "error")

    def test_the_evidence_names_the_fields_but_never_their_values(self):
        result = self._run(body=_post_form(
            fields='<input name="csrf_token" value="SECRET-VALUE"><input name="email">'))
        self.assertIn("csrf_token", result.evidence)
        self.assertNotIn("SECRET-VALUE", result.evidence)

    def test_it_does_not_follow_redirects(self):
        with _Patched(body=_post_form()) as p:
            checks.check_csrf_surface({"hostname": "example.test"},
                                      {"url": "https://example.test/profile"}, None)
        self.assertFalse(p.calls[0][2].get("follow_redirects", True))


class PhpinfoPageTest(unittest.TestCase):
    FULL = ("<html><body><h1>PHP Version 7.4.3</h1><h2>PHP Credits</h2>"
            "<table><tr><td>allow_url_fopen</td><td>On</td></tr>"
            "<tr><td>Loaded Configuration File</td><td>/etc/php.ini</td></tr>"
            "</table></body></html>")

    def _run(self, **kw):
        kw.setdefault("body", self.FULL)
        with _Patched(**kw):
            return checks.check_phpinfo_page(
                {"hostname": "example.test"},
                {"url": "https://example.test/phpinfo.php"}, None)

    def test_a_real_phpinfo_report_confirms(self):
        result = self._run()
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("phpinfo()", result.summary)

    def test_the_evidence_quotes_no_configuration_value(self):
        result = self._run()
        self.assertNotIn("/etc/php.ini", result.evidence)
        self.assertIn("not quoted", result.evidence)

    def test_the_function_marker_alone_is_not_enough(self):
        result = self._run(body="<html><h1>PHP Version 7.4</h1>"
                                "<p>see phpinfo() docs</p></html>")
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_page_that_mentions_php_only_is_not_found(self):
        result = self._run(body="<html><body>Powered by PHP</body></html>")
        self.assertEqual(result.verdict, "not_found")

    def test_a_soft_404_is_not_found(self):
        result = self._run(body="<html><body>Not found, go <a href='/'>home</a></body></html>")
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("soft-404", result.summary)

    def test_403_is_access_controlled_not_a_finding(self):
        result = self._run(code=403, body="forbidden")
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("access-controlled", result.summary)

    def test_404_is_absent(self):
        result = self._run(code=404, body="")
        self.assertEqual(result.verdict, "not_found")

    def test_500_is_inconclusive(self):
        result = self._run(code=500, body="error")
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_transport_failure_is_inconclusive(self):
        result = self._run(body=OSError("down"))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("request failed", result.summary)


class SecondOrderSinkTest(unittest.TestCase):
    MARKUP = "<b>udjat-canary</b>"

    def _run(self, **kw):
        with _Patched(**kw):
            return checks.check_second_order_sink(
                {"hostname": "example.test"},
                {"url": "https://example.test/blog", "marker": "udjat-canary-1234"},
                None)

    def _run_markup(self, body):
        with _Patched(body=body):
            return checks.check_second_order_sink(
                {"hostname": "example.test"},
                {"url": "https://example.test/blog", "marker": self.MARKUP}, None)

    def test_an_unescaped_stored_value_confirms(self):
        result = self._run(body="<html><body>post: udjat-canary-1234<script></body></html>")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("stored value reappears", result.summary)

    def test_a_plain_marker_says_encoding_was_not_tested(self):
        result = self._run(body="<p>udjat-canary-1234</p>")
        self.assertIn("encoding at this sink is untested", result.summary)

    def test_an_escaped_stored_value_is_not_found(self):
        result = self._run_markup("<html><body>post: &lt;b&gt;udjat-canary&lt;/b&gt;</body></html>")
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("escapes", result.summary)

    def test_a_raw_markup_marker_confirms_unescaped_storage(self):
        result = self._run_markup("<html><body>post: <b>udjat-canary</b></body></html>")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("unescaped", result.summary)

    def test_an_absent_marker_is_inconclusive(self):
        result = self._run(body="<html><body>no posts yet</body></html>")
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("absent", result.summary)

    def test_both_forms_on_one_page_cannot_be_attributed(self):
        body = ("<p><b>udjat-canary</b></p>"
                "<p>&lt;b&gt;udjat-canary&lt;/b&gt;</p>")
        result = self._run_markup(body)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("cannot be attributed", result.summary)

    def test_a_marker_in_the_request_url_is_refused(self):
        with _Patched(body="udjat-canary-1234"):
            result = checks.check_second_order_sink(
                {"hostname": "example.test"},
                {"url": "https://example.test/search?q=udjat-canary-1234",
                 "marker": "udjat-canary-1234"}, None)
        self.assertEqual(result.verdict, "error")
        self.assertIn("echo would fake", result.summary)

    def test_a_short_marker_is_refused(self):
        with _Patched(body="x"):
            result = checks.check_second_order_sink(
                {"hostname": "example.test"},
                {"url": "https://example.test/blog", "marker": "short"}, None)
        self.assertEqual(result.verdict, "error")

    def test_a_login_gate_is_inconclusive(self):
        result = self._run(code=302, headers={"content-type": "text/html",
                                              "location": "/login"})
        self.assertEqual(result.verdict, "inconclusive")

    def test_the_evidence_never_quotes_the_marker(self):
        result = self._run(body="udjat-canary-1234")
        self.assertNotIn("udjat-canary-1234", result.evidence)


class SecondOrderSessionCookieTest(unittest.TestCase):
    """A bound session must be carried without pasting the cookie again.

    Measured regression (2026-11-11): the check sent no cookie unless the
    `cookie` input was filled, so a page the bound session could read fine came
    back as a login gate and the verdict was a false `inconclusive`.
    """

    MARKER = "udjat-canary-1234"
    URL = "https://example.test/blog"

    def _run(self, body="", code=200, headers=None, resolved="PHPSESSID=lab"):
        with patch.object(checks, "_bound_session_cookie", return_value=resolved):
            with _Patched(body=body, code=code, headers=headers) as patched:
                result = checks.check_second_order_sink(
                    {"hostname": "example.test"},
                    {"url": self.URL, "marker": self.MARKER}, None)
        return result, patched

    def test_the_bound_session_cookie_is_sent_and_confirms(self):
        result, patched = self._run(body=f"<p>{self.MARKER}</p>")
        self.assertEqual(result.verdict, "confirmed")
        sent = [kw.get("headers", {}).get("Cookie") for _m, _u, kw in patched.calls]
        self.assertIn("PHPSESSID=lab", sent)
        self.assertIn("cookie=session", result.evidence)

    def test_a_pasted_cookie_still_wins(self):
        with patch.object(checks, "_bound_session_cookie", return_value="BOUND=1"):
            with _Patched(body=f"<p>{self.MARKER}</p>") as patched:
                result = checks.check_second_order_sink(
                    {"hostname": "example.test"},
                    {"url": self.URL, "marker": self.MARKER,
                     "cookie": "PASTED=2"}, None)
        self.assertEqual(result.verdict, "confirmed")
        sent = [kw.get("headers", {}).get("Cookie") for _m, _u, kw in patched.calls]
        self.assertIn("PASTED=2", sent)
        self.assertNotIn("BOUND=1", sent)

    def test_without_a_session_or_a_cookie_the_answer_names_the_fix(self):
        result, _ = self._run(code=302, headers={"content-type": "text/html",
                                                 "location": "/login"},
                              resolved="")
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("bind a session", result.summary)
        self.assertIn("cookie", result.summary)

    def test_a_session_bound_to_another_host_changes_nothing(self):
        # jar_for refuses a foreign host, so the helper returns "": the run is
        # anonymous again and the gate stays inconclusive rather than guessing.
        result, patched = self._run(code=302, resolved="",
                                    headers={"content-type": "text/html",
                                             "location": "/login"})
        self.assertEqual(result.verdict, "inconclusive")
        sent = [kw.get("headers") for _m, _u, kw in patched.calls]
        self.assertFalse(any(sent))


class RegistrationTest(unittest.TestCase):
    IDS = ("csrf-detection-methodology-state-changing-endpoint-with-no-a",
           "phpinfo-page-exposed", "second-order-injection-candidate")

    def test_all_three_are_automated(self):
        for playbook_id in self.IDS:
            self.assertIn(playbook_id, checks.CHECK_FUNCS)
            self.assertTrue(checks.is_automated(playbook_id))

    def test_each_asks_for_a_page_and_no_write(self):
        expected = {
            self.IDS[0]: ["url", "cookie"],
            self.IDS[1]: ["url", "cookie"],
            self.IDS[2]: ["mode", "url", "marker", "field", "fields", "sinks",
                          "format", "cookie", "confirm"],
        }
        for playbook_id, names in expected.items():
            self.assertEqual([f.name for f in checks.needs_input(playbook_id)],
                             names, playbook_id)

    def test_second_order_exposes_an_optional_write_confirmation(self):
        # Read mode stays usable without a new checkbox; write mode requires
        # the same explicit confirmation the runner enforces for this playbook.
        fields = {f.name: f for f in checks.needs_input(self.IDS[2])}
        self.assertTrue(fields["mode"].required)
        self.assertFalse(fields["marker"].required)
        self.assertFalse(fields["field"].required)
        self.assertFalse(fields["confirm"].required)


class AutoRunGuardTest(unittest.TestCase):
    """The automatic path must not invent the marker second order depends on."""

    MATCH = {"finding_value": "https://example.test/blog",
             "hostname": "example.test", "endpoint_path": "/blog",
             "raw_json": '{"host": "example.test", "path": "/blog"}'}

    def test_second_order_is_skipped_without_an_operator_marker(self):
        from app import auto_checks
        inputs, why = auto_checks.inputs_for(
            "second-order-injection-candidate", self.MATCH, None)
        self.assertIsNone(inputs)
        self.assertIn("missing required input", why)

    def test_the_two_page_checks_can_be_prefilled_from_a_finding(self):
        from app import auto_checks
        for playbook_id in ("csrf-detection-methodology-state-changing-endpoint-with-no-a",
                            "phpinfo-page-exposed"):
            inputs, why = auto_checks.inputs_for(playbook_id, self.MATCH, None)
            self.assertEqual(why, "", playbook_id)
            self.assertTrue(inputs["url"].startswith("http"), playbook_id)


if __name__ == "__main__":
    unittest.main()
