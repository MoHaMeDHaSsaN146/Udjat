"""x8 (metered param discovery) and jsluice (local JS parser) wiring."""

from __future__ import annotations

import unittest

from app import adapters
from app.collectors import _shell, js_analysis, param_discovery


class X8ParserTests(unittest.TestCase):
    def test_json_array_found_params(self) -> None:
        report = ('[{"method":"GET","url":"https://example.test/",'
                  '"found_params":["admin","debug"]}]')
        self.assertEqual(param_discovery.parse_x8_report(report),
                         ["admin", "debug"])

    def test_single_object_and_dict_entries_are_tolerated(self) -> None:
        report = ('{"url":"https://example.test/",'
                  '"found_params":[{"name":"token"},"id","id"]}')
        self.assertEqual(param_discovery.parse_x8_report(report), ["id", "token"])

    def test_garbage_and_empty_report_yield_nothing(self) -> None:
        self.assertEqual(param_discovery.parse_x8_report("not json"), [])
        self.assertEqual(param_discovery.parse_x8_report("[]"), [])


class X8ProfileTests(unittest.TestCase):
    def _cmd(self, proxy: str | None) -> list[str]:
        cmd = ["x8", "-u", "https://example.test/", "-w", "/tmp/words.txt",
               "-X", "GET", "-O", "json", "-o", "/tmp/out.json"]
        if proxy:
            cmd += ["-x", proxy]
        return cmd

    def test_metered_shape_is_admitted(self) -> None:
        self.assertTrue(_shell._bounded_profile(
            self._cmd("http://127.0.0.1:4321")))

    def test_unmetered_and_raw_request_shapes_are_refused(self) -> None:
        self.assertFalse(_shell._bounded_profile(self._cmd(None)))
        self.assertFalse(_shell._bounded_profile(
            self._cmd("http://127.0.0.1:4321") + ["-r", "/tmp/req.txt"]))

    def test_contract_is_registered(self) -> None:
        self.assertIn("x8", adapters.CONTRACTS)
        self.assertIn("x8", adapters.COLLECTOR_ADAPTERS["param_discovery"])


class JsluiceParserTests(unittest.TestCase):
    def test_urls_are_deduped_in_first_seen_order(self) -> None:
        ndjson = "\n".join([
            '{"url":"/api/v1/users?admin=1","queryParams":["admin"]}',
            '{"url":"/api/v1/users?admin=1"}',
            '{"url":"https://api.example.test/x"}',
            "not json",
        ])
        self.assertEqual(js_analysis.parse_jsluice_urls(ndjson),
                         ["/api/v1/users?admin=1",
                          "https://api.example.test/x"])

    def test_secret_preview_is_redacted_and_deduped(self) -> None:
        ndjson = "\n".join([
            '{"kind":"AWSAccessKey","data":{"key":"AKIAIOSFODNN7EXAMPLE"},'
            '"severity":"low"}',
            '{"kind":"AWSAccessKey","data":{"key":"AKIAIOSFODNN7EXAMPLE"},'
            '"severity":"low"}',
        ])
        rows = js_analysis.parse_jsluice_secrets(ndjson)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["label"], "AWSAccessKey")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", rows[0]["preview"])

    def test_local_parser_needs_no_gateway(self) -> None:
        self.assertFalse(_shell.budget_blocked(["jsluice", "urls", "-j"]))
        self.assertIn("jsluice", adapters.CONTRACTS)
        self.assertIn("jsluice", adapters.COLLECTOR_ADAPTERS["js_analysis"])


if __name__ == "__main__":
    unittest.main()
