"""A value the application refuses is not an injection candidate.

Measured on ginandjuice.shop 2026-10-28: the form/param bridge assigns probes by
input TYPE (`_input_playbook`), so every text/integer parameter became a sqlmap
suggestion — including two that answer a quote with 400 ("Invalid product ID").
The negative control here is one read-only GET; a 400/422 is the application
saying it parsed the value and refused it, so the bridge must not queue the
probe. Anything else (200, 5xx, transport failure) is inconclusive and keeps the
old behaviour: this gate may only ever remove a suggestion it can disprove.
"""
import io
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app import checks, runtime, scan


def _http_error(code):
    # The gate now reads the (status, body) measurement directly; the HTTPError
    # path still exists in _quote_probe, which has its own tests.
    return (code, "")


class QuoteGateTests(unittest.TestCase):
    def setUp(self):
        # run_context() reads the project's .scope file; a real temp project
        # keeps the test on the code path the scan actually uses.
        self._tmp = tempfile.TemporaryDirectory()
        directory = Path(self._tmp.name)
        (directory / ".scope").write_text("shop.test\n", encoding="utf-8")
        self.project = SimpleNamespace(project_dir=directory, name="quote-gate")
        self.row = {"origin": "https://shop.test", "path": "/catalog/product"}
        self.candidate = {"name": "productId", "type": "query", "action": "",
                          "method": "get", "action_path": "/catalog/product",
                          "post_fields": []}

    def tearDown(self):
        self._tmp.cleanup()

    def _probe(self, result):
        if isinstance(result, Exception):
            patch = mock.patch.object(scan, "_quote_probe", side_effect=result)
        else:
            patch = mock.patch.object(scan, "_quote_probe", return_value=result)
        with patch as fetch:
            status = scan._quote_rejects_param(self.project, self.candidate,
                                               self.row)
        return status, fetch

    def test_400_is_a_rejection(self):
        status, _ = self._probe(_http_error(400))
        self.assertEqual(status, 400)

    def test_422_is_a_rejection(self):
        status, _ = self._probe(_http_error(422))
        self.assertEqual(status, 422)

    def test_500_is_not_a_rejection(self):
        status, _ = self._probe(_http_error(500))
        self.assertIsNone(status)

    def test_403_is_not_a_rejection(self):
        # A WAF or a login wall answers 403 about the session, not the value.
        status, _ = self._probe(_http_error(403))
        self.assertIsNone(status)

    def test_quote_probe_carries_the_bound_session(self):
        # The same endpoint can answer 200 anonymously and 500 with the
        # operator session. The quote probe must carry the scan's host-bound
        # session or the authenticated SQL error is invisible.
        with mock.patch.object(scan.sessions, "headers_for",
                               return_value={"Cookie": "sid=test"}) as headers_for:
            with mock.patch.object(checks, "_http",
                                   return_value=(500, {}, "SQL error")) as http:
                with runtime.run_context(self.project, session="clean"):
                    status, body = scan._quote_probe(
                        self.project, self.row, "productId", seed="1")
        self.assertEqual((status, body), (500, "SQL error"))
        headers_for.assert_called_once()
        self.assertEqual(http.call_args.kwargs["headers"],
                         {"Cookie": "sid=test"})

    def test_a_normal_answer_is_not_a_rejection(self):
        status, _ = self._probe((200, "<!doctype html>ok"))
        self.assertIsNone(status)

    def test_transport_failure_is_inconclusive(self):
        status, _ = self._probe(OSError("connection reset"))
        self.assertIsNone(status)

    def test_post_candidates_are_never_probed(self):
        self.candidate["method"] = "post"
        status, fetch = self._probe(_http_error(400))
        self.assertIsNone(status)
        fetch.assert_not_called()

    def test_a_body_carrying_candidate_is_never_probed(self):
        self.candidate["post_fields"] = ["productId"]
        status, fetch = self._probe(_http_error(400))
        self.assertIsNone(status)
        fetch.assert_not_called()

    def test_the_measurement_keeps_the_existing_query(self):
        # _quote_probe is responsible for the URL; it must be handed the form
        # action (with storeId) rather than the bare route, or the probe tests
        # a different page than the one the parameter lives on.
        self.candidate["action"] = "https://shop.test/catalog/product?storeId=3"
        with mock.patch.object(scan, "_quote_probe",
                               return_value=(200, "")) as fetch:
            scan._quote_rejects_param(self.project, self.candidate, self.row)
        kwargs = fetch.call_args
        self.assertEqual(kwargs[0][2], "productId")
        self.assertIn("storeId=3", kwargs[1]["action"])
        self.assertEqual(kwargs[1]["seed"], "1")

    def test_kill_switch_stops_the_request(self):
        with mock.patch.dict(os.environ, {"UDJAT_BRIDGE_QUOTE_PROBE": "0"}):
            status, fetch = self._probe(_http_error(400))
        self.assertIsNone(status)
        fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
