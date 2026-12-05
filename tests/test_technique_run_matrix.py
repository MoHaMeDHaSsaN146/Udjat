"""Matrix identity binding for the technique run path.

``app/techniques/run.py`` is the only place that turns a stored session into
the headers a matrix probe returns.  These tests pin the mapping rules: an
anonymous identity never gets a session, a named identity wins over positional
assignment, and an object template is written, never guessed.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app import sessions
from app.techniques import parse_pack
from app.techniques.run import (
    identity_headers,
    matrix_facts,
    object_ids,
    object_template,
)
from app.techniques.target_model import EndpointFacts


class _Project:
    def __init__(self, directory: Path) -> None:
        self.project_dir = directory
        self.db_path = directory / "project.sqlite"
        self.name = "matrix-lab"
        self.root_target = "matrix-lab"


def _http_pack() -> object:
    return parse_pack({
        "id": "http-map-test",
        "title": "HTTP identity mapping",
        "category": "CONFIG",
        "severity": "low",
        "safety_class": "read_only",
        "preconditions": ["endpoint_reachable"],
        "endpoint_archetype": "html_document",
        "probe": {"type": "http", "method": "GET", "mutate": {}},
        "oracle": {"type": "status_delta", "expect": "200",
                   "control": "401"},
        "controls": ["a plain request is the baseline"],
        "references": ["https://owasp.org/"],
        "lab_fixture": None,
        "tier": "draft",
    })


def _pack(identities: list[str]) -> object:
    return parse_pack({
        "id": "matrix-map-test",
        "title": "Matrix identity mapping",
        "category": "AUTHZ",
        "severity": "high",
        "safety_class": "read_only",
        "preconditions": ["identity_a_owns_object", "identity_b_exists",
                          "object_id_is_sequential"],
        "endpoint_archetype": "object_read",
        "probe": {"type": "matrix", "identities": identities,
                  "objects": ["{id}"]},
        "oracle": {"type": "content_similarity", "expect": "a leak",
                   "control": "owner reads its own object"},
        "controls": ["owner reads its own object"],
        "references": ["https://owasp.org/"],
        "lab_fixture": None,
        "tier": "draft",
    })


class ObjectCoordinateTests(unittest.TestCase):

    def _endpoint(self, url: str = "https://app.test/invoices/1001") -> EndpointFacts:
        return EndpointFacts(url=url, path="/invoices/1001", method="GET",
                             archetype="object_read")

    def test_numeric_segment_yields_the_neighbourhood(self):
        ids = object_ids(self._endpoint())
        self.assertEqual(ids["id"], "1001")
        self.assertEqual(ids["id-1"], "1000")
        self.assertEqual(ids["id+1"], "1002")
        self.assertIn("missing", ids)

    def test_a_route_without_a_numeric_id_has_no_coordinates(self):
        endpoint = EndpointFacts(url="https://app.test/invoices",
                                 path="/invoices", method="GET",
                                 archetype="object_read")
        self.assertEqual(object_ids(endpoint), {})
        self.assertIsNone(object_template(endpoint))

    def test_the_template_keeps_scheme_host_and_query(self):
        template = object_template(self._endpoint(
            "https://app.test/invoices/1001?view=full"))
        self.assertEqual(template,
                         "https://app.test/invoices/{object}?view=full")


class MatrixFactTests(unittest.TestCase):

    def test_two_identities_and_an_id_establish_the_matrix_facts(self):
        facts = matrix_facts(
            _pack(["a", "b", "anonymous"]),
            {"a": {"Cookie": "session=a"}, "b": {"Cookie": "session=b"}},
            {"id": "1001"})
        self.assertTrue(facts["two_identities_available"])
        self.assertTrue(facts["identity_b_exists"])
        self.assertTrue(facts["identity_a_owns_object"])

    def test_one_identity_does_not_claim_two(self):
        facts = matrix_facts(_pack(["a", "b"]), {"a": {"Cookie": "s=a"}},
                             {"id": "1001"})
        self.assertNotIn("two_identities_available", facts)
        self.assertTrue(facts["identity_a_owns_object"])

    def test_an_anonymous_only_map_claims_nothing(self):
        self.assertEqual(
            matrix_facts(_pack(["a", "b"]), {}, {"id": "1001"}), {})

    def test_a_non_matrix_pack_has_no_matrix_facts(self):
        self.assertEqual(matrix_facts(_http_pack(), {"a": {"Cookie": "x"}},
                                      {"id": "1"}), {})


class IdentityHeaderTests(unittest.TestCase):

    def test_stored_sessions_are_mapped_and_anonymous_is_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _Project(Path(tmp))
            sessions.save_session(project, "a", "user", "app.test",
                                  "sid=a1")
            sessions.save_session(project, "b", "user", "app.test",
                                  "sid=b1")
            mapped = identity_headers(
                project, _pack(["a", "b", "anonymous"]),
                "http://app.test/invoices/1001")

        self.assertEqual(mapped["a"], {"Cookie": "sid=a1"})
        self.assertEqual(mapped["b"], {"Cookie": "sid=b1"})
        self.assertNotIn("anonymous", mapped)

    def test_a_pack_role_is_assigned_a_session_in_stored_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _Project(Path(tmp))
            sessions.save_session(project, "alice", "user", "app.test",
                                  "sid=alice1")
            sessions.save_session(project, "bob", "user", "app.test", "",
                                  bearer="bob-token-123")
            mapped = identity_headers(
                project, _pack(["owner", "other", "anonymous"]),
                "http://app.test/objects/7")

        self.assertEqual(mapped["owner"], {"Cookie": "sid=alice1"})
        self.assertEqual(mapped["other"],
                         {"Authorization": "Bearer bob-token-123"})

    def test_a_session_bound_to_another_host_is_not_forwarded(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _Project(Path(tmp))
            sessions.save_session(project, "a", "user", "app.test",
                                  "sid=a1")
            mapped = identity_headers(
                project, _pack(["a", "b"]), "http://other.test/x/1")

        self.assertEqual(mapped, {})

    def test_a_non_matrix_pack_gets_no_session_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _Project(Path(tmp))
            sessions.save_session(project, "a", "user", "app.test",
                                  "sid=a1")
            self.assertEqual(
                identity_headers(project, _http_pack(),
                                 "http://app.test/x"),
                {})


if __name__ == "__main__":
    unittest.main()
