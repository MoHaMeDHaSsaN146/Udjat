"""The content-policy oracle (``content_match``).

A content card without a probe mutation is one observation: the runner may
report a medium ``candidate``, never a confirmation.  A card with a mutation
needs a clean control, otherwise the probe induced nothing.  The pattern and
JSON details are pinned here because a finding in this family can be a page
disclosure: the oracle never quotes the matched text into evidence.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from app.differential import Response
from app.technique_runner import ControlSpec, TargetContext, TechniqueRunner
from app.techniques import parse_pack
from app.techniques.schema import PackError


def _now() -> datetime:
    return datetime(2026, 12, 4, 20, 0, tzinfo=timezone.utc)


def _data(**overrides):
    data = {
        "id": "content-match-test",
        "title": "Content policy",
        "category": "INFO",
        "severity": "low",
        "safety_class": "read_only",
        "preconditions": ["http_target"],
        "endpoint_archetype": "static_file",
        "probe": {"type": "http", "method": "GET", "mutate": {}},
        "oracle": {
            "type": "content_match",
            "pattern": r"Disallow:\s*/admin",
            "expect": "a sensitive Disallow entry",
            "control": "public entries only",
        },
        "controls": ["a plain GET is the baseline"],
        "references": ["https://owasp.org/"],
        "tier": "draft",
    }
    data.update(overrides)
    return data


def _context(pack, **overrides) -> TargetContext:
    values = {
        "target": "content-lab",
        "endpoint": "http://lab.test/robots.txt",
        "facts": {name: True for name in pack.preconditions},
        "controls": (ControlSpec("default", "http://lab.test/robots.txt",
                                 "allow", "plain GET baseline"),),
        "lab": True,
        "run_id": "content-test",
        "now": _now,
    }
    values.update(overrides)
    return TargetContext(**values)


def _fetch(body: str, *, status: int = 200):
    def fetch(request):
        return Response(status, body=body, url=request.endpoint)

    return fetch


class ContentMatchOracleTests(unittest.TestCase):

    def test_a_present_pattern_is_a_candidate(self):
        pack = parse_pack(_data())
        result = TechniqueRunner(
            pack, _context(pack),
            _fetch("User-agent: *\nDisallow: /admin\n")).run()

        self.assertEqual(result.verdict, "candidate")
        row = next(item for item in result.decision["oracles"]
                   if item["name"] == "content_match")
        self.assertEqual(row["confidence"], "medium")
        self.assertIn("single observation", row["detail"])

    def test_an_absent_pattern_is_negative(self):
        pack = parse_pack(_data())
        result = TechniqueRunner(
            pack, _context(pack),
            _fetch("User-agent: *\nDisallow: /cart\n")).run()

        self.assertEqual(result.verdict, "negative")

    def test_json_path_must_be_non_empty(self):
        pack = parse_pack(_data(oracle={
            "type": "content_match",
            "json_path": "paths",
            "expect": "a non-empty paths object",
            "control": "no paths",
        }))
        empty = TechniqueRunner(
            pack, _context(pack),
            _fetch('{"openapi": "3.0.0", "paths": {}}')).run()
        self.assertEqual(empty.verdict, "negative")

        present = TechniqueRunner(
            pack, _context(pack),
            _fetch('{"openapi": "3.0.0", "paths": {"/users": {}}}')).run()
        self.assertEqual(present.verdict, "candidate")

    def test_json_contains_accepts_any_declared_member(self):
        oracle = {
            "type": "content_match",
            "json_path": "grant_types_supported",
            "json_contains": ["implicit", "password"],
            "expect": "a deprecated grant",
            "control": "authorization_code only",
        }
        pack = parse_pack(_data(oracle=oracle))
        clean = TechniqueRunner(
            pack, _context(pack),
            _fetch('{"grant_types_supported": ["authorization_code"]}')).run()
        self.assertEqual(clean.verdict, "negative")

        weak = TechniqueRunner(
            pack, _context(pack),
            _fetch('{"grant_types_supported": ["authorization_code", '
                   '"implicit"]}')).run()
        self.assertEqual(weak.verdict, "candidate")

    def test_a_dotted_json_path_is_resolved(self):
        pack = parse_pack(_data(oracle={
            "type": "content_match",
            "json_path": "components.securitySchemes",
            "expect": "a security scheme",
            "control": "no scheme",
        }))
        result = TechniqueRunner(
            pack, _context(pack),
            _fetch('{"components": {"securitySchemes": {"api": {}}}}')).run()
        self.assertEqual(result.verdict, "candidate")

    def test_not_pattern_blocks_a_forbidden_match(self):
        pack = parse_pack(_data(oracle={
            "type": "content_match",
            "pattern": "token",
            "not_pattern": "placeholder",
            "expect": "a real token",
            "control": "a placeholder",
        }))
        result = TechniqueRunner(
            pack, _context(pack), _fetch("token=placeholder")).run()
        self.assertEqual(result.verdict, "negative")

    def test_a_500_is_inconclusive(self):
        pack = parse_pack(_data())
        result = TechniqueRunner(
            pack, _context(pack),
            _fetch("Disallow: /admin", status=500)).run()

        self.assertEqual(result.verdict, "inconclusive")

    def test_a_refusal_is_negative_not_a_content_hit(self):
        pack = parse_pack(_data())

        def fetch(request):
            if request.phase == "control":
                return Response(200, body="ok", url=request.endpoint)
            return Response(403, body="Disallow: /admin",
                            url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "negative")

    def test_a_mutated_probe_needs_a_clean_control(self):
        pack = parse_pack(_data(
            probe={"type": "http", "method": "GET",
                   "mutate": {"header.X-Lab": "1"}}))

        def dirty_control(request):
            return Response(200, body="Disallow: /admin",
                            url=request.endpoint)

        result = TechniqueRunner(
            pack, _context(pack), dirty_control).run()
        self.assertEqual(result.verdict, "inconclusive")

        def clean_control(request):
            body = ("Disallow: /admin" if request.phase == "probe"
                    else "Disallow: /cart")
            return Response(200, body=body, url=request.endpoint)

        result = TechniqueRunner(
            pack, _context(pack), clean_control).run()
        self.assertEqual(result.verdict, "candidate")
        self.assertTrue(result.controls[0]["passed"])

    def test_a_matrix_probe_rejects_a_non_matrix_oracle(self):
        pack = parse_pack(_data(probe={
            "type": "matrix", "identities": ["a", "b"],
            "objects": ["{id}"],
        }))
        calls: list = []
        context = _context(
            pack, controls=(ControlSpec("a", "id", "allow"),),
            owner_identity="a")
        result = TechniqueRunner(
            pack, context, lambda request: calls.append(request)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("matrix", result.reason)
        self.assertEqual(calls, [])

    def test_schema_requires_a_machine_expectation(self):
        with self.assertRaises(PackError) as caught:
            parse_pack(_data(oracle={
                "type": "content_match",
                "expect": "prose only",
                "control": "prose only",
            }))
        self.assertIn("content_match", str(caught.exception))

    def test_content_keys_are_rejected_on_another_oracle(self):
        with self.assertRaises(PackError) as caught:
            parse_pack(_data(oracle={
                "type": "status_delta",
                "pattern": "x",
                "expect": "200",
                "control": "401",
            }))
        self.assertIn("content_match", str(caught.exception))

    def test_json_contains_requires_a_json_path(self):
        with self.assertRaises(PackError) as caught:
            parse_pack(_data(oracle={
                "type": "content_match",
                "json_contains": ["implicit"],
                "expect": "a grant",
                "control": "none",
            }))
        self.assertIn("json_path", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
