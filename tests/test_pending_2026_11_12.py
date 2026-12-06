"""Unit regressions for the 2026-11-12 pending-row primitives.

Every HTTP call is faked; these tests pin the verdict rules and the exact
request shape (header-name case, submit button, baseline/probe paths), not a
live target.
"""
from __future__ import annotations

import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app import checks, mutation
from app.detection_probes import FormPage, unavailable


class _Resp:
    status = 200
    headers: dict = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, _n=None):
        return b"ok"

    def getcode(self):
        return 200


class _Patched:
    def __init__(self, handler, host="example.test", cookie=""):
        self.handler = handler
        self.host = host
        self.cookie = cookie
        self.calls = []

    def __enter__(self):
        def fake_http(method, url, **kw):
            self.calls.append((method, url, kw))
            result = self.handler(method, url, kw)
            if isinstance(result, Exception):
                raise result
            return result

        self._p1 = patch.object(checks, "_http", side_effect=fake_http)
        self._p2 = patch.object(checks, "_checked_host", return_value=self.host)
        self._p3 = patch.object(checks, "_bound_session_cookie",
                                return_value=self.cookie)
        self._p4 = patch.object(checks.scope, "check_or_raise", return_value=None)
        for p in (self._p1, self._p2, self._p3, self._p4):
            p.start()
        return self

    def __exit__(self, *exc):
        for p in (self._p4, self._p3, self._p2, self._p1):
            p.stop()
        return False


def _result(verdict, body, ctype="text/html; charset=utf-8"):
    return 200, {"content-type": ctype}, body


class HeaderCaseTest(unittest.TestCase):
    def test_http_preserves_the_operator_header_name(self):
        captured = {}

        class Opener:
            def open(self, req, timeout=None):
                captured.update(req.headers)
                return _Resp()

        with patch.object(checks.urllib.request, "build_opener",
                          return_value=Opener()), \
                patch.object(mutation, "permit", return_value=True):
            code, _hdrs, _body = checks._http(
                "GET", "http://example.test/x",
                headers={"PracticeB": "marker", "Cookie": "a=b"})

        self.assertEqual(code, 200)
        self.assertEqual(captured.get("PracticeB"), "marker")
        self.assertEqual(captured.get("Cookie"), "a=b")
        self.assertNotIn("Practiceb", captured)


class WireHeaderCaseTest(unittest.TestCase):
    def test_the_wire_keeps_the_operator_header_spelling(self):
        # urllib's HTTPHandler.do_open title-cases every header (PracticeB ->
        # Practiceb).  The budget transport now uses a case-preserving open; this
        # pins the actual mapping handed to http.client, not just req.headers.
        from app import budget_http

        captured = {}

        class FakeConnection:
            sock = None

            def __init__(self, host, timeout=None, **kwargs):
                self.host = host

            def request(self, method, url, body, headers, encode_chunked=False):
                captured.update(headers)

            def getresponse(self):
                return SimpleNamespace(status=200, headers={}, read=lambda n=None: b"",
                                       reason="OK", url="http://example.test/x")

            def close(self):
                pass

        req = urllib.request.Request("http://example.test/x")
        req.headers = {"PracticeB": "marker", "Cookie": "a=b"}
        req.add_unredirected_header("Host", "example.test")
        budget_http._open_preserving_case(FakeConnection, req)

        self.assertEqual(captured.get("PracticeB"), "marker")
        self.assertNotIn("Practiceb", captured)


class SubmitButtonTest(unittest.TestCase):
    def test_form_page_keeps_a_named_submit_button(self):
        forms = FormPage(
            '<form method="post"><input name="login"><button name="form" '
            'value="submit">Login</button></form>').forms
        fields = {f["name"]: f for f in forms[0]["fields"]}
        self.assertEqual(fields["form"]["tag"], "button")
        self.assertEqual(fields["form"]["value"], "submit")
        self.assertEqual(fields["form"]["type"], "submit")

    def test_a_json_body_is_not_turned_into_a_form(self):
        body = '{"login": "be%27e", "password": "x"}'
        data = checks._complete_submit_field(
            "https://example.test/api/login",
            SimpleNamespace(project_dir=Path(".")), body, "")
        self.assertEqual(data, body)

    def test_a_missing_submit_button_is_added_to_a_sqlmap_body(self):
        form = ('<html><body><form method="post" action="/sqli">'
                '<input name="login"><input name="password">'
                '<button name="form" value="submit">Login</button>'
                '</form></body></html>')

        with _Patched(lambda *a, **k: _result("confirmed", form)):
            data = checks._complete_submit_field(
                "https://example.test/sqli", SimpleNamespace(project_dir=Path(".")),
                "login=be%27e&password=x", "")

        self.assertIn("form=submit", data)
        self.assertIn("login=be%27e", data)


class FatalRuntimeTest(unittest.TestCase):
    def test_a_missing_php_function_is_not_a_negative(self):
        body = ("<b>Fatal error</b>: Uncaught Error: Call to undefined "
                "function simplexml_load_file() in /app/x.php:75")
        self.assertTrue(unavailable(200, {}, body))

    def test_a_normal_html_page_is_not_unavailable(self):
        self.assertFalse(unavailable(200, {}, "<html><body>ok</body></html>"))


class ScriptReflectionTest(unittest.TestCase):
    def test_a_raw_script_in_html_confirms(self):
        payload_seen = {}

        def handler(method, url, kw):
            body = (kw.get("body") or b"").decode()
            values = urllib.parse.parse_qs(body)
            if "udjat-baseline" in values.get("login", [""])[0]:
                return _result("baseline", "<html><body>search</body></html>")
            payload_seen["body"] = body
            return _result("probe", "<html><body>"
                           + values.get("login", [""])[0]
                           + "</body></html>")

        with _Patched(handler):
            result = checks.check_reflected_script_xss(
                {"hostname": "example.test"},
                {"url": "https://example.test/xss", "param": "login",
                 "source": "form", "field": "login",
                 "extra": '{"form": "submit"}'},
                SimpleNamespace(project_dir=Path(".")))

        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("form=submit", payload_seen["body"])

    def test_encoded_only_is_not_found(self):
        def handler(method, url, kw):
            body = (kw.get("body") or b"").decode()
            if "udjat-baseline" in body:
                return _result("baseline", "<html></html>")
            return _result("probe", "<html>&lt;script&gt;x&lt;/script&gt;</html>")

        with _Patched(handler):
            result = checks.check_reflected_script_xss(
                {"hostname": "example.test"},
                {"url": "https://example.test/xss", "param": "q",
                 "payload": "script"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "not_found")

    def test_raw_json_markup_is_inconclusive(self):
        def handler(method, url, kw):
            value = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query).get("q", [""])[0]
            if "udjat-baseline" in value:
                return _result("baseline", "{}", "application/json")
            return _result("probe", '{"x":"' + value + '"}',
                           "application/json")

        with _Patched(handler):
            result = checks.check_reflected_script_xss(
                {"hostname": "example.test"},
                {"url": "https://example.test/xss", "param": "q"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("client-side sink", result.summary)

    def test_a_path_source_confirms_a_php_self_reflection(self):
        seen = {}

        def handler(method, url, kw):
            path = urllib.parse.unquote(urllib.parse.urlsplit(url).path)
            value = path.split("/xss_php_self.php/", 1)[-1]
            seen["path"] = value
            if "udjat-baseline" in value:
                return _result("baseline", "<html></html>")
            return _result("probe", "<html>" + value + "</html>")

        with _Patched(handler):
            result = checks.check_reflected_script_xss(
                {"hostname": "example.test"},
                {"url": "https://example.test/xss_php_self.php",
                 "source": "path", "payload": "script"},
                SimpleNamespace(project_dir=Path(".")))

        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("<script", seen["path"])

    def test_a_header_source_keeps_the_header_name(self):
        seen = {}

        def handler(method, url, kw):
            headers = kw.get("headers") or {}
            seen.update(headers)
            value = headers.get("PracticeB", "")
            if "udjat-baseline" in value:
                return _result("baseline", "<html></html>")
            return _result("probe", "<html>" + value + "</html>")

        with _Patched(handler):
            result = checks.check_reflected_script_xss(
                {"hostname": "example.test"},
                {"url": "https://example.test/xss", "param": "x",
                 "source": "header", "field": "PracticeB"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("PracticeB", seen)


class BooleanAccessTest(unittest.TestCase):
    def test_locked_to_unlocked_confirms(self):
        def handler(method, url, kw):
            return _result("x", "This page is locked" if "admin=0" in url
                           else "You unlocked this page")

        with _Patched(handler):
            result = checks.check_boolean_param_access(
                {"hostname": "example.test"},
                {"url": "https://example.test/portal", "param": "admin"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed")

    def test_both_locked_is_not_found(self):
        with _Patched(lambda *a, **k: _result("x", "This page is locked")):
            result = checks.check_boolean_param_access(
                {"hostname": "example.test"},
                {"url": "https://example.test/portal", "param": "admin"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "not_found")

    def test_a_baseline_without_a_denial_marker_is_inconclusive(self):
        with _Patched(lambda *a, **k: _result("x", "welcome")):
            result = checks.check_boolean_param_access(
                {"hostname": "example.test"},
                {"url": "https://example.test/portal", "param": "admin"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "inconclusive")

    def test_the_operator_cookie_is_sent_on_both_values(self):
        def handler(method, url, kw):
            return _result("x", "This page is locked" if "admin=0" in url
                           else "You unlocked this page")

        with _Patched(handler) as stub:
            result = checks.check_boolean_param_access(
                {"hostname": "example.test"},
                {"url": "https://example.test/portal", "param": "admin",
                 "cookie": "sess=bool1"}, SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(2, len(stub.calls))
        for method, url, kw in stub.calls:
            self.assertEqual("sess=bool1",
                             (kw.get("headers") or {}).get("Cookie"), url)
        self.assertIn("cookie=operator", result.evidence)

    def test_the_bound_session_is_used_without_a_cookie(self):
        def handler(method, url, kw):
            return _result("x", "This page is locked" if "admin=0" in url
                           else "You unlocked this page")

        with _Patched(handler, cookie="bound=9") as stub:
            checks.check_boolean_param_access(
                {"hostname": "example.test"},
                {"url": "https://example.test/portal", "param": "admin"},
                SimpleNamespace(project_dir=Path(".")))
        for method, url, kw in stub.calls:
            self.assertEqual("bound=9",
                             (kw.get("headers") or {}).get("Cookie"), url)

    def test_detection_does_not_depend_on_the_endpoint_or_parameter_name(self):
        """The same defect at an unrelated route, with an unrelated name."""
        def handler(method, url, kw):
            return _result("x", "ACCESS DENIED" if "scope=public" in url
                           else "ledger opened")

        with _Patched(handler) as stub:
            result = checks.check_boolean_param_access(
                {"hostname": "example.test"},
                {"url": "https://example.test/api/v9/ledger/entries",
                 "param": "scope", "value_a": "public", "value_b": "internal",
                 "denied_marker": "access denied",
                 "success_marker": "ledger opened",
                 "cookie": "sess=bool1"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual("confirmed", result.verdict, result.summary)
        self.assertIn("scope=public", stub.calls[0][1])


class SessionUrlTest(unittest.TestCase):
    TOKEN = "abc123def4567890"

    def _handler(self, location):
        return lambda *a, **k: (302, {"location": location}, "")

    def test_a_matching_cookie_value_confirms(self):
        with _Patched(self._handler(
                "/page?PHPSESSID=" + self.TOKEN), cookie="PHPSESSID=" + self.TOKEN):
            result = checks.check_session_id_in_url(
                {"hostname": "example.test"},
                {"url": "https://example.test/page"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed")
        self.assertNotIn(self.TOKEN, result.evidence)

    def test_a_different_value_is_inconclusive(self):
        with _Patched(self._handler(
                "/page?PHPSESSID=other-value-123456"), cookie="PHPSESSID=" + self.TOKEN):
            result = checks.check_session_id_in_url(
                {"hostname": "example.test"},
                {"url": "https://example.test/page"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "inconclusive")

    def test_no_session_parameter_is_not_found(self):
        with _Patched(self._handler("/page?x=1"), cookie="PHPSESSID=" + self.TOKEN):
            result = checks.check_session_id_in_url(
                {"hostname": "example.test"},
                {"url": "https://example.test/page"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "not_found")

    def test_a_jsessionid_path_parameter_in_the_redirect_confirms(self):
        with _Patched(self._handler(
                "/page;jsessionid=" + self.TOKEN), cookie="JSESSIONID=" + self.TOKEN):
            result = checks.check_session_id_in_url(
                {"hostname": "example.test"},
                {"url": "https://example.test/page"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("location=path", result.evidence)
        self.assertNotIn(self.TOKEN, result.evidence)

    def test_a_session_id_in_the_requested_url_confirms_without_a_redirect(self):
        with _Patched(lambda *a, **k: _result("page", "welcome"),
                      cookie="JSESSIONID=" + self.TOKEN):
            result = checks.check_session_id_in_url(
                {"hostname": "example.test"},
                {"url": "https://example.test/page;jsessionid=" + self.TOKEN},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed")
        self.assertNotIn(self.TOKEN, result.evidence)

    def test_the_operator_cookie_is_used_when_no_session_is_bound(self):
        with _Patched(self._handler("/page?PHPSESSID=" + self.TOKEN), cookie=""):
            result = checks.check_session_id_in_url(
                {"hostname": "example.test"},
                {"url": "https://example.test/page",
                 "cookie": "PHPSESSID=" + self.TOKEN},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed", result.summary)
        self.assertIn("cookie=operator", result.evidence)
        self.assertNotIn(self.TOKEN, result.evidence)

    def test_without_any_session_it_refuses_to_guess(self):
        with _Patched(self._handler("/page?PHPSESSID=x"), cookie=""):
            result = checks.check_session_id_in_url(
                {"hostname": "example.test"},
                {"url": "https://example.test/page"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("a session is required", result.summary)

    def test_detection_does_not_depend_on_the_cookie_or_parameter_name(self):
        token = "9f8e7d6c5b4a3210"
        with _Patched(self._handler("/portal/v2/home?sid=" + token), cookie=""):
            result = checks.check_session_id_in_url(
                {"hostname": "example.test"},
                {"url": "https://example.test/portal/v2/home",
                 "cookie": "SID=" + token},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed", result.summary)


class DirectoryTraversalTest(unittest.TestCase):
    def test_two_known_entries_at_depth_six_confirm(self):
        def handler(method, url, kw):
            value = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query).get("directory", [""])[0]
            if "udjat-nope" in value:
                return _result("control", "<html>This directory doesn't exist!</html>")
            if value.count("../") >= 6:
                return _result("list", '<a href="/etc/passwd">passwd</a>'
                               '<a href="/etc/shadow">shadow</a>')
            return _result("missing", "<html>This directory doesn't exist!</html>")

        with _Patched(handler):
            result = checks.check_directory_listing_traversal(
                {"hostname": "example.test"},
                {"url": "https://example.test/list", "param": "directory"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("passwd", result.evidence)

    def test_the_operator_cookie_is_sent_on_every_depth(self):
        def handler(method, url, kw):
            value = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query).get("directory", [""])[0]
            if "udjat-nope" in value:
                return _result("control", "not found")
            if value.count("../") >= 5:
                return _result("list", '<a href="/etc/passwd">passwd</a>'
                               '<a href="/etc/group">group</a>')
            return _result("missing", "not found")

        with _Patched(handler) as stub:
            result = checks.check_directory_listing_traversal(
                {"hostname": "example.test"},
                {"url": "https://example.test/list", "param": "directory",
                 "cookie": "sess=dir1"}, SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed")
        self.assertGreaterEqual(len(stub.calls), 2)
        for method, url, kw in stub.calls:
            self.assertEqual("sess=dir1",
                             (kw.get("headers") or {}).get("Cookie"), url)
        self.assertIn("cookie=operator", result.evidence)

    def test_detection_does_not_depend_on_the_route_or_parameter_name(self):
        def handler(method, url, kw):
            value = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query).get("folder", [""])[0]
            if "udjat-nope" in value:
                return _result("control", "no such folder")
            if value.count("../") >= 7:
                return _result("list", '<a href="/etc/hostname">hostname</a>'
                               '<a href="/etc/hosts">hosts</a>')
            return _result("missing", "no such folder")

        with _Patched(handler):
            result = checks.check_directory_listing_traversal(
                {"hostname": "example.test"},
                {"url": "https://example.test/api/v4/files",
                 "param": "folder", "target": "etc",
                 "cookie": "sess=dir1"}, SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed", result.summary)


if __name__ == "__main__":
    unittest.main()
