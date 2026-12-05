"""Structural policy oracles: published URLs, origins and JSON host suffixes.

These are the three questions a body regex cannot answer.  The helpers are
pure, and the runner tests use an injected fetcher: no socket, no target.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from app.differential import Response
from app.technique_runner import ControlSpec, TargetContext, TechniqueRunner
from app.techniques import parse_pack
from app.techniques.policies import (
    foreign_origins,
    host_suffix_mismatch,
    json_value,
    missing_parameter,
    urls_in,
)

PRECONDITION = "target_reachable"


def _now() -> datetime:
    return datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def _context(endpoint: str) -> TargetContext:
    return TargetContext(
        target="lab", endpoint=endpoint, facts={PRECONDITION: True},
        controls=(ControlSpec("default", endpoint, "allow"),),
        lab=True, run_id="test-policy", now=_now)


class UrlExtractionTests(unittest.TestCase):
    def test_attributes_are_extracted_once(self):
        body = '<a href="/a">a</a><a href="/a">b</a><form action="/f">'
        self.assertEqual(urls_in(body), ["/a", "/f"])

    def test_missing_parameter_catches_absent_and_empty(self):
        body = ('<a href="/authorize?client_id=1">x</a>'
                '<a href="/authorize?client_id=2&state=">y</a>'
                '<a href="/authorize?client_id=3&state=ok">z</a>')
        self.assertEqual(len(missing_parameter(body, "state",
                                               marker="authorize")), 2)

    def test_marker_narrows_the_flow(self):
        body = '<a href="/authorize?client_id=1">x</a><a href="/help?a=1">h</a>'
        self.assertEqual(missing_parameter(body, "a"),
                         ["/authorize?client_id=1"])

    def test_foreign_origins_include_protocol_relative(self):
        body = ("importScripts('/a.js');"
                "importScripts('https://cdn.example.com/b.js');"
                "importScripts('//edge.example.com/c.js');")
        self.assertEqual(
            foreign_origins(body, "http://127.0.0.1:9000/sw.js",
                            source="importScripts"),
            ["https://cdn.example.com", "http://edge.example.com"])

    def test_relative_imports_are_same_origin(self):
        body = "importScripts('/a.js', '/b.js');"
        self.assertEqual(
            foreign_origins(body, "http://127.0.0.1:9000/sw.js",
                            source="importScripts"), [])


class HostSuffixTests(unittest.TestCase):
    def test_a_parent_domain_is_allowed(self):
        self.assertFalse(
            host_suffix_mismatch("example.com", "login.example.com"))

    def test_another_host_is_a_mismatch(self):
        self.assertTrue(host_suffix_mismatch("other.example", "127.0.0.1"))

    def test_an_empty_value_is_a_mismatch(self):
        self.assertTrue(host_suffix_mismatch("", "127.0.0.1"))

    def test_json_value_resolves(self):
        self.assertEqual(json_value('{"rp": {"id": "x"}}', "rp.id"),
                         (True, "x"))
        self.assertEqual(json_value("not json", "rp.id"), (False, None))


def _pack(oracle: dict, *, mutate: dict) -> object:
    return parse_pack({
        "id": "policy-lab",
        "title": "Structural policy lab",
        "category": "CONFIG",
        "severity": "medium",
        "safety_class": "read_only",
        "preconditions": [PRECONDITION],
        "endpoint_archetype": "json_api",
        "probe": {"type": "http", "method": "GET", "mutate": mutate},
        "oracle": oracle,
        "controls": ["one GET, nothing is followed"],
        "references": ["https://cwe.mitre.org/data/definitions/601.html"],
        "false_positive_notes": "",
        "tier": "draft",
    })


def _marker_of(pack) -> str:
    return TechniqueRunner(pack, _context("http://lab.test/x"),
                           lambda request: None).marker


class ReflectionContextRunnerTests(unittest.TestCase):
    def _pack(self):
        return _pack({"type": "reflection_context", "context": "executable",
                      "expect": "the marker lands in script",
                      "control": "the marker lands in text"},
                     mutate={"query.q": "{marker}"})

    def test_script_context_is_a_candidate(self):
        pack = self._pack()
        marker = _marker_of(pack)

        def fetch(request):
            return Response(
                200, {},
                f"<p>results</p><script>var q = '{marker}';</script>",
                request.endpoint)

        result = TechniqueRunner(pack, _context("http://lab.test/x"),
                                 fetch).run()
        self.assertEqual(result.verdict, "candidate")

    def test_text_context_is_negative(self):
        pack = self._pack()
        marker = _marker_of(pack)

        def fetch(request):
            return Response(200, {}, f"<p>{marker}</p>", request.endpoint)

        result = TechniqueRunner(pack, _context("http://lab.test/x"),
                                 fetch).run()
        self.assertEqual(result.verdict, "negative")

    def test_no_marker_mutation_is_skipped(self):
        pack = _pack({"type": "reflection_context", "context": "link",
                      "expect": "the marker lands in a link",
                      "control": "the marker lands in text"}, mutate={})
        calls: list = []
        result = TechniqueRunner(pack, _context("http://lab.test/x"),
                                 lambda request: calls.append(request)).run()
        self.assertEqual(result.verdict, "skipped")
        self.assertEqual(calls, [])


class PolicyRunnerTests(unittest.TestCase):
    def test_missing_state_is_a_candidate(self):
        pack = _pack({"type": "policy", "check": "url_param_absent",
                      "param": "state", "url_marker": "authorize",
                      "expect": "the authorize URL omits state",
                      "control": "the authorize URL carries state"},
                     mutate={})
        body = '<a href="/authorize?client_id=1&response_type=code">x</a>'
        result = TechniqueRunner(
            pack, _context("http://lab.test/publish"),
            lambda request: Response(200, {}, body, request.endpoint)).run()
        self.assertEqual(result.verdict, "candidate")

    def test_a_carried_state_is_negative(self):
        pack = _pack({"type": "policy", "check": "url_param_absent",
                      "param": "state", "url_marker": "authorize",
                      "expect": "the authorize URL omits state",
                      "control": "the authorize URL carries state"},
                     mutate={})
        body = '<a href="/authorize?client_id=1&state=lab">x</a>'
        result = TechniqueRunner(
            pack, _context("http://lab.test/publish"),
            lambda request: Response(200, {}, body, request.endpoint)).run()
        self.assertEqual(result.verdict, "negative")

    def test_host_suffix_mismatch_is_a_candidate(self):
        pack = _pack({"type": "policy", "check": "json_host_suffix",
                      "value_path": "rp.id",
                      "expect": "rp.id is not a suffix of the host",
                      "control": "rp.id equals the host"}, mutate={})
        result = TechniqueRunner(
            pack, _context("http://lab.test/webauthn"),
            lambda request: Response(
                200, {}, '{"rp": {"id": "other.example"}}',
                request.endpoint)).run()
        self.assertEqual(result.verdict, "candidate")

    def test_a_parent_domain_is_negative(self):
        pack = _pack({"type": "policy", "check": "json_host_suffix",
                      "value_path": "rp.id",
                      "expect": "rp.id is not a suffix of the host",
                      "control": "rp.id equals the host"}, mutate={})
        result = TechniqueRunner(
            pack, _context("http://login.example.com/webauthn"),
            lambda request: Response(
                200, {}, '{"rp": {"id": "example.com"}}',
                request.endpoint)).run()
        self.assertEqual(result.verdict, "negative")


if __name__ == "__main__":
    unittest.main()
