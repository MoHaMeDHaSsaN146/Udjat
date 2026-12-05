"""Tests for the reflection and error-signature oracles in the runner.

The marker is deterministic: ``udjat`` plus the first eight hex digits of
``sha256("<run_id>:<pack_id>")``.  The tests pin that rule because the evidence
must reproduce on another host; they never read a random value.
"""

from __future__ import annotations

import hashlib
import unittest
from datetime import datetime, timezone

from app.differential import Response
from app.technique_runner import (
    MARKER_PLACEHOLDER,
    ControlSpec,
    TargetContext,
    TechniqueRunner,
)
from app.techniques import parse_pack

RUN_ID = "test-oracle"


def _now() -> datetime:
    return datetime(2026, 12, 4, 9, 0, tzinfo=timezone.utc)


def _marker(pack_id: str) -> str:
    digest = hashlib.sha256(f"{RUN_ID}:{pack_id}".encode("utf-8")).hexdigest()
    return "udjat" + digest[:8]


def _pack(*, oracle: str = "reflection",
          mutate: dict[str, str] | None = None, **overrides) -> object:
    data = {
        "id": "reflection-test",
        "title": "Reflection test",
        "category": "INPVAL",
        "severity": "medium",
        "safety_class": "read_only",
        "preconditions": ["parameter_is_reflected"],
        "endpoint_archetype": "reflected_parameter",
        "probe": {
            "type": "http", "method": "GET",
            "mutate": ({"query.q": "<b>{marker}</b>"}
                       if mutate is None else mutate),
        },
        "oracle": {"type": oracle, "expect": "marker",
                   "control": "a benign value first"},
        "controls": ["a benign value is sent first"],
        "references": ["https://owasp.org/"],
        "lab_fixture": None,
        "tier": "draft",
    }
    data.update(overrides)
    return parse_pack(data)


def _context(pack, **overrides) -> TargetContext:
    values = {
        "target": "oracle-lab",
        "endpoint": "http://lab.test/search",
        "facts": {name: True for name in pack.preconditions},
        "controls": (ControlSpec("default", "http://lab.test/search", "allow",
                                 "plain GET baseline"),),
        "owner_identity": "default",
        "lab": True,
        "run_id": RUN_ID,
        "now": _now,
    }
    values.update(overrides)
    return TargetContext(**values)


class ReflectionOracleTests(unittest.TestCase):

    def test_a_raw_marker_is_a_candidate_not_a_finding(self):
        pack = _pack()
        marker = _marker(pack.id)
        seen: list = []

        def fetch(request):
            seen.append(request)
            if request.phase == "control":
                return Response(200, body="<html><p>Results</p></html>",
                                url=request.endpoint)
            return Response(
                200,
                body=f"<html><p><b>{marker}</b></p></html>",
                url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "candidate")
        self.assertEqual(result.decision["verdict"], "candidate")
        self.assertEqual(result.last_run, "2026-12-04T09:00:00+00:00")
        probe = next(call for call in seen if call.phase == "probe")
        self.assertIn(marker, probe.endpoint)
        self.assertTrue(result.controls[0]["passed"])

    def test_an_escaped_marker_is_negative(self):
        pack = _pack()
        marker = _marker(pack.id)

        def fetch(request):
            if request.phase == "control":
                return Response(200, body="<html><p>Results</p></html>",
                                url=request.endpoint)
            escaped = (f"<html><p>&lt;b&gt;{marker}&lt;/b&gt;</p></html>")
            return Response(200, body=escaped, url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "negative")

    def test_a_marker_already_in_the_baseline_is_inconclusive(self):
        pack = _pack()
        marker = _marker(pack.id)

        def fetch(request):
            body = f"<html><p><b>{marker}</b></p></html>"
            return Response(200, body=body, url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "inconclusive")
        details = " ".join(row["detail"]
                           for row in result.decision["oracles"])
        self.assertIn("already present in the baseline", details)

    def test_a_reflection_card_without_a_marker_is_skipped(self):
        pack = _pack(mutate={})
        calls: list = []
        result = TechniqueRunner(
            pack, _context(pack), lambda request: calls.append(request)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("marker", result.reason)
        self.assertEqual(calls, [])

    def test_the_control_nonce_differs_from_the_probe_nonce(self):
        pack = _pack()
        nonce = _marker(pack.id)
        seen: list[str] = []

        def fetch(request):
            seen.append(request.endpoint)
            return Response(200, body="<html><p>ok</p></html>",
                            url=request.endpoint)

        TechniqueRunner(pack, _context(pack), fetch).run()

        control, probe = seen[0], seen[1]
        self.assertNotIn(nonce, control)
        self.assertIn(nonce, probe)
        self.assertNotIn(MARKER_PLACEHOLDER, probe)


class ErrorSignatureOracleTests(unittest.TestCase):

    def _pack(self, **overrides):
        return _pack(oracle="error_signature",
                     mutate={"query.q": "'{marker}"}, **overrides)

    def test_a_new_engine_error_on_a_500_is_a_candidate(self):
        pack = self._pack()

        def fetch(request):
            if request.phase == "control":
                return Response(200, body="<html><p>Search</p></html>",
                                url=request.endpoint)
            return Response(
                500,
                body=("You have an error in your SQL syntax; check the "
                      "manual that corresponds to your MySQL server "
                      "version near '...' at line 1"),
                url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "candidate")
        self.assertEqual(result.requests[-1]["status"], 500)
        self.assertEqual(result.requests[-1]["error"], "sql")

    def test_the_same_error_family_in_the_baseline_is_negative(self):
        pack = self._pack()
        error = "You have an error in your SQL syntax near '...' at line 1"

        def fetch(request):
            # A passing 200 baseline that already prints the engine phrase:
            # the probe proves nothing new, so the oracle is negative.
            status = 200 if request.phase == "control" else 500
            return Response(status, body=error, url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "negative")
        self.assertEqual(result.requests[0]["status"], 200)

    def test_a_500_without_an_error_family_is_inconclusive(self):
        pack = self._pack()

        def fetch(request):
            if request.phase == "control":
                return Response(200, body="<html><p>Search</p></html>",
                                url=request.endpoint)
            return Response(500, body="internal error", url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "inconclusive")


class ContentSimilarityGateTests(unittest.TestCase):

    def test_no_mutation_is_skipped_before_any_request(self):
        pack = _pack(oracle="content_similarity", mutate={})
        calls: list = []
        result = TechniqueRunner(
            pack, _context(pack), lambda request: calls.append(request)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("content_similarity", result.reason)
        self.assertEqual(calls, [])


class MatrixIdentityTests(unittest.TestCase):

    def _matrix_pack(self):
        return _pack(
            oracle="content_similarity",
            mutate=None,
            probe={"type": "matrix", "identities": ["a", "b", "anonymous"],
                   "objects": ["{id}"]},
            endpoint_archetype="object_read",
            preconditions=["identity_a_owns_object", "identity_b_exists",
                           "object_id_is_sequential"],
            category="AUTHZ",
        )

    def test_session_headers_and_the_object_template_are_applied(self):
        pack = self._matrix_pack()
        seen: list = []

        def fetch(request):
            seen.append(request)
            if request.identity == "a":
                return Response(200, body="<html><h1>account 1001</h1></html>",
                                url=request.endpoint)
            if request.identity == "b":
                return Response(200, body="<html><h1>account 1001</h1></html>",
                                url=request.endpoint)
            return Response(401, body="sign in", url=request.endpoint)

        context = _context(
            pack,
            endpoint="http://lab.test/objects/{object}",
            object_ids={"id": "1001"},
            identity_headers={"a": {"Cookie": "session=a"},
                              "b": {"Cookie": "session=b"}},
            controls=(ControlSpec("a", "id", "allow", "owner reads object"),),
            owner_identity="a",
        )
        result = TechniqueRunner(pack, context, fetch).run()

        self.assertEqual(result.verdict, "candidate")
        self.assertTrue(all(call.endpoint == "http://lab.test/objects/1001"
                            for call in seen))
        self.assertEqual(seen[0].headers["Cookie"], "session=a")
        self.assertEqual(
            next(call for call in seen if call.identity == "b").headers,
            {"Cookie": "session=b"})
        self.assertEqual(
            next(call for call in seen
                 if call.identity == "anonymous").headers, {})

    def test_a_header_value_cannot_carry_a_new_line(self):
        with self.assertRaises(ValueError):
            TargetContext(
                target="lab", endpoint="http://lab.test/",
                identity_headers={"a": {"Cookie": "a=1\r\nHost: evil"}})

    def test_a_header_name_must_be_a_header_name(self):
        with self.assertRaises(ValueError):
            TargetContext(
                target="lab", endpoint="http://lab.test/",
                identity_headers={"a": {"Bad Name": "x"}})


if __name__ == "__main__":
    unittest.main()
