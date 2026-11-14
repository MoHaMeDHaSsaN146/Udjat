"""Business-logic and stored-header checks, and the mapping-table override.

Every HTTP call is patched: these tests prove the verdict rules and the number
of writes, not compatibility with a live target.
"""
from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app import checks

HTML = {"content-type": "text/html; charset=utf-8"}

ORDER_FORM = (
    '<html><body><form action="/order" method="POST">'
    '<input type="text" name="ticket_price" value="15">'
    '<input type="text" name="ticket_quantity" value="1">'
    '<button type="submit" name="action" value="order">Confirm</button>'
    "</form></body></html>"
)


def _total(value: str) -> str:
    return ("<html><body><p>You ordered <b>1</b> movie tickets.</p>"
            "<p>Total amount charged from your account automatically: "
            f"<b>{value} EUR</b>.</p></body></html>")


class _Patched:
    def __init__(self, handler, host="example.test"):
        self.handler = handler
        self.host = host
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
        self._p3 = patch.object(checks, "_bound_session_cookie", return_value="")
        self._p4 = patch.object(checks.scope, "check_or_raise", return_value=None)
        for p in (self._p1, self._p2, self._p3, self._p4):
            p.start()
        return self

    def __exit__(self, *exc):
        for p in (self._p4, self._p3, self._p2, self._p1):
            p.stop()
        return False


class PriceTamperAcceptedTest(unittest.TestCase):
    def _run(self, handler=None):
        def default(method, url, kw):
            if method == "GET":
                return 200, dict(HTML), ORDER_FORM
            body = kw.get("body") or b""
            if b"ticket_price=0.01" in body:
                return 200, dict(HTML), _total("0.01")
            return 200, dict(HTML), _total("15")

        with _Patched(handler or default) as p:
            result = checks.check_price_tamper_accepted(
                {"hostname": "example.test"},
                {"url": "https://example.test/order",
                 "price_param": "ticket_price",
                 "quantity_param": "ticket_quantity",
                 "canary_price": "0.01",
                 "total_label": "Total amount charged",
                 "fields": '{"action": "order"}',
                 "confirm": "on"},
                SimpleNamespace(project_dir=Path(".")))
        return result, p.calls

    def test_a_server_total_that_follows_the_client_price_confirms(self):
        result, calls = self._run()
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("client-controlled pricing", result.summary)
        self.assertEqual([c[0] for c in calls], ["GET", "POST", "POST"])

    def test_the_original_price_is_kept_for_the_baseline_post(self):
        _result, calls = self._run()
        self.assertIn(b"ticket_price=15", calls[1][2]["body"])
        self.assertIn(b"ticket_price=0.01", calls[2][2]["body"])

    def test_an_ignored_price_field_is_not_found(self):
        def handler(method, url, kw):
            if method == "GET":
                return 200, dict(HTML), ORDER_FORM
            return 200, dict(HTML), _total("15")

        result, _calls = self._run(handler)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("not trusted", result.summary)

    def test_a_page_without_the_two_fields_is_inconclusive(self):
        def handler(method, url, kw):
            return 200, dict(HTML), "<html><body>no form</body></html>"

        result, calls = self._run(handler)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual([c[0] for c in calls], ["GET"])

    def test_a_cross_service_action_is_refused_before_any_post(self):
        form = ORDER_FORM.replace('action="/order"',
                                  'action="https://other.test/order"')
        def handler(method, url, kw):
            return 200, dict(HTML), form

        result, calls = self._run(handler)
        self.assertEqual(result.verdict, "error")
        self.assertIn("crosses service", result.summary)
        self.assertEqual([c[0] for c in calls], ["GET"])

    def test_a_login_gate_is_inconclusive(self):
        def handler(method, url, kw):
            return 302, {"location": "/login"}, ""

        result, _calls = self._run(handler)
        self.assertEqual(result.verdict, "inconclusive")


class StoredHeaderMarkupTest(unittest.TestCase):
    TOKEN_PREFIX = "<b id=\"udjh-"

    def _run(self, stored: bool):
        state = {"posted": False}

        def handler(method, url, kw):
            ua = (kw.get("headers") or {}).get("User-Agent", "")
            if ua.startswith("Mozilla/5.0"):
                body = ("<html><body>visitors</body></html>" if not state["posted"]
                        else "<html><body>" + self.marker + "</body></html>")
                return 200, dict(HTML), body
            self.marker = ua
            state["posted"] = stored
            return 200, dict(HTML), "<html><body>" + ua + "</body></html>"

        with _Patched(handler) as p:
            result = checks.check_stored_header_markup(
                {"hostname": "example.test"},
                {"url": "https://example.test/visitors", "header": "User-Agent",
                 "confirm": "on"}, SimpleNamespace(project_dir=Path(".")))
        return result, p.calls

    def test_the_marker_reappearing_on_a_normal_fresh_get_confirms(self):
        result, calls = self._run(stored=True)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 3)
        self.assertIn("browser script execution untested", result.summary)

    def test_a_fresh_get_without_the_marker_is_not_proof_of_storage(self):
        result, _calls = self._run(stored=False)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("not proven", result.summary)

    def test_a_credential_header_is_refused_before_any_request(self):
        with _Patched(lambda *a: (200, dict(HTML), "")) as p:
            result = checks.check_stored_header_markup(
                {"hostname": "example.test"},
                {"url": "https://example.test/x", "header": "Cookie"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "error")
        self.assertEqual(p.calls, [])


class StoredMarkupReadUrlTest(unittest.TestCase):
    def test_the_consuming_page_is_read_after_the_post(self):
        from app import detection_probes

        import urllib.parse

        state = {"posted": False, "payload": ""}
        form = ('<html><body><form method="post" action="/secret">'
                '<input name="secret"><button name="action" value="change">'
                "Change</button></form></body></html>")

        def handler(method, url, kw):
            if method == "POST":
                values = urllib.parse.parse_qs((kw.get("body") or b"").decode())
                state["payload"] = (values.get("secret") or [""])[0]
                state["posted"] = True
                return 200, dict(HTML), "changed"
            if url.endswith("/secret"):
                return (200, dict(HTML),
                        f"<p>Your secret: {state['payload']}</p>" if state["posted"]
                        else "<p>Your secret: old</p>")
            return 200, dict(HTML), form

        with _Patched(handler) as p:
            result = detection_probes.check_stored_markup(
                {"hostname": "example.test"},
                {"url": "https://example.test/secret-form", "param": "secret",
                 "fields": '{"action": "change"}',
                 "read_url": "https://example.test/secret"},
                SimpleNamespace(project_dir=Path(".")))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("sent=4/4", result.evidence)
        self.assertEqual([c[0] for c in p.calls], ["GET", "GET", "POST", "GET"])


class AutoChecksMappingOverrideTest(unittest.TestCase):
    def test_an_explicit_mapping_input_reaches_run_check(self):
        from app import auto_checks

        captured = {}

        def fake_run_check(project, match_id, playbook_id, finding, inputs, approved_by,
                           session=""):
            captured.update(inputs=inputs, playbook=playbook_id, match=match_id,
                            session=session)
            return checks.CheckResult("confirmed", "mapped", "", "example.test", "")

        project = SimpleNamespace(db_path=Path("unused.db"), project_dir=Path("."))
        row = {"match_id": 7, "playbook_id": "price-tamper-accepted",
               "scan_id": 1, "finding_id": 3, "hostname": "example.test",
               "finding_value": "https://example.test/order",
               "endpoint_path": "/order", "category": "INFO", "kind": "endpoint",
               "raw_json": "{}"}
        match = dict(row, finding_id=3, status="suggested")
        with patch.object(auto_checks, "configured", return_value=["price-tamper-accepted"]), \
                patch.object(auto_checks.db, "list_matches", return_value=[row]), \
                patch.object(auto_checks.db, "get_match", return_value=match), \
                patch.object(auto_checks.checks, "is_automated", return_value=True), \
                patch.object(auto_checks.checks, "run_check", side_effect=fake_run_check):
            results = auto_checks.run(
                project, 1, only_match_id=7,
                inputs_by_match={7: {"url": "https://example.test/order",
                                     "price_param": "ticket_price",
                                     "confirm": "on"}})
        self.assertEqual(results[0]["verdict"], "confirmed")
        self.assertEqual(captured["inputs"]["price_param"], "ticket_price")
        self.assertEqual(captured["match"], 7)


if __name__ == "__main__":
    unittest.main()
