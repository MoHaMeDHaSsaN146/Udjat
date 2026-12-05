"""Multi-arm oracles and GraphQL matrix resolution (Track D2).

These cases use an injected fetcher only: no socket and no external host.
They pin the new machine checks that replaced the five control gaps, the
GraphQL node-id resolver and the OOB counter delta.
"""

from __future__ import annotations

import unittest

from app.differential import Response
from app.technique_runner import ControlSpec, TargetContext, TechniqueRunner
from app.techniques import parse_pack
from app.techniques.schema import PackError


def _pack(**overrides) -> object:
    data = {
        "id": "multi-oracle-test",
        "title": "Multi-arm oracle test",
        "category": "AUTHZ",
        "severity": "medium",
        "safety_class": "read_only",
        "preconditions": ["endpoint_reachable"],
        "endpoint_archetype": "object_read",
        "probe": {"type": "http", "method": "GET", "mutate": {}},
        "oracle": {"type": "status_delta", "expect": "200",
                   "control": "403"},
        "controls": ["a plain request is the baseline"],
        "references": ["https://owasp.org/"],
        "lab_fixture": None,
        "tier": "draft",
    }
    data.update(overrides)
    return parse_pack(data)


def _context(pack, **overrides) -> TargetContext:
    values = {
        "target": "multi-lab",
        "endpoint": "http://multi.test/object/{object}",
        "facts": {name: True for name in pack.preconditions},
        "controls": (),
        "lab": True,
        "run_id": "multi-test",
    }
    values.update(overrides)
    return TargetContext(**values)


class ObjectExistenceTests(unittest.TestCase):

    def _pack(self) -> object:
        return _pack(oracle={"type": "object_existence",
                             "expect": "known and absent differ",
                             "control": "absent ids agree"})

    def _context(self, pack) -> TargetContext:
        return _context(
            pack,
            object_ids={"id": "1001", "missing": "999999",
                        "missing2": "999998"},
            controls=(
                ControlSpec("default", "id", "observe"),
                ControlSpec("default", "missing", "observe"),
                ControlSpec("default", "missing2", "observe"),
            ))

    def test_known_and_two_absent_ids_differ(self):
        statuses = {"1001": 200, "999999": 404, "999998": 404}
        result = TechniqueRunner(
            self._pack(), self._context(self._pack()),
            lambda request: Response(
                statuses[request.endpoint.rsplit("/", 1)[-1]],
                body="body", url=request.endpoint)).run()
        self.assertEqual(result.verdict, "candidate")

    def test_same_status_is_negative(self):
        result = TechniqueRunner(
            self._pack(), self._context(self._pack()),
            lambda request: Response(200, body="body",
                                     url=request.endpoint)).run()
        self.assertEqual(result.verdict, "negative")

    def test_absent_ids_disagreeing_is_inconclusive(self):
        statuses = {"1001": 200, "999999": 404, "999998": 500}
        result = TechniqueRunner(
            self._pack(), self._context(self._pack()),
            lambda request: Response(
                statuses[request.endpoint.rsplit("/", 1)[-1]],
                body="body", url=request.endpoint)).run()
        self.assertEqual(result.verdict, "inconclusive")


class PathBypassTests(unittest.TestCase):

    def _pack(self) -> object:
        return _pack(
            category="AUTHZ",
            oracle={"type": "path_bypass", "expect": "a variant reaches 2xx",
                    "control": "the untouched path is denied"},
            probe={"type": "http", "method": "GET", "mutate": {},
                   "variants": ["{path}/..;{path}"]})

    def _context(self, pack) -> TargetContext:
        return _context(
            pack, endpoint="http://multi.test/admin",
            controls=(ControlSpec("default", "http://multi.test/admin",
                                  "deny"),))

    def test_a_variant_with_a_different_page_is_a_candidate(self):
        def fetch(request):
            if request.endpoint.endswith("/admin") and "..;" not in request.endpoint:
                return Response(403, body="denied", url=request.endpoint)
            return Response(200, body="admin panel", url=request.endpoint)

        result = TechniqueRunner(self._pack(), self._context(self._pack()),
                                 fetch).run()
        self.assertEqual(result.verdict, "candidate")

    def test_a_variant_with_the_denial_page_is_inconclusive(self):
        def fetch(request):
            baseline = (request.endpoint.endswith("/admin")
                        and "..;" not in request.endpoint)
            return Response(403 if baseline else 200, body="denied",
                            url=request.endpoint)

        result = TechniqueRunner(self._pack(), self._context(self._pack()),
                                 fetch).run()
        self.assertEqual(result.verdict, "inconclusive")

    def test_all_variants_denied_is_negative(self):
        result = TechniqueRunner(
            self._pack(), self._context(self._pack()),
            lambda request: Response(403, body="denied",
                                     url=request.endpoint)).run()
        self.assertEqual(result.verdict, "negative")


class HeaderChangedTests(unittest.TestCase):

    def _pack(self) -> object:
        return _pack(
            oracle={"type": "header_delta", "header": "Content-Type",
                    "header_expected": "changed",
                    "expect": "the type changes", "control": "plain asset"},
            probe={"type": "http", "method": "GET",
                   "mutate": {"query.as": "text/html"}})

    def _context(self, pack) -> TargetContext:
        return _context(
            pack, endpoint="http://multi.test/asset",
            controls=(ControlSpec("default", "http://multi.test/asset",
                                  "allow"),))

    def test_the_header_value_changing_is_a_candidate(self):
        def fetch(request):
            kind = "text/html" if "as=" in request.endpoint else "text/plain"
            return Response(200, headers={"Content-Type": kind}, body="x",
                            url=request.endpoint)

        result = TechniqueRunner(self._pack(), self._context(self._pack()),
                                 fetch).run()
        self.assertEqual(result.verdict, "candidate")

    def test_the_header_value_unchanged_is_negative(self):
        result = TechniqueRunner(
            self._pack(), self._context(self._pack()),
            lambda request: Response(
                200, headers={"Content-Type": "text/plain"}, body="x",
                url=request.endpoint)).run()
        self.assertEqual(result.verdict, "negative")


class GraphqlResolutionTests(unittest.TestCase):

    def _pack(self) -> object:
        return _pack(
            category="AUTHZ",
            endpoint_archetype="graphql_endpoint",
            probe={
                "type": "matrix", "method": "POST",
                "identities": ["a", "b"],
                "objects": ["{node_id}"],
                "body": '{"query": "node(id: \\"{object}\\") { id owner }"}',
                "resolve": {
                    "body": '{"query": "viewer { id }"}',
                    "json_path": "data.viewer.id",
                    "into": "node_id",
                },
            },
            oracle={"type": "content_similarity", "expect": "b reads a",
                    "control": "a reads its own"})

    def _context(self, pack) -> TargetContext:
        return _context(
            pack, endpoint="http://multi.test/graphql",
            identity_headers={"a": {"Cookie": "session=a"},
                              "b": {"Cookie": "session=b"}},
            owner_identity="a",
            object_ids={"missing_node": "missing"},
            controls=(
                ControlSpec("a", "{node_id}", "allow"),
                ControlSpec("a", "missing_node", "deny"),
            ))

    def test_resolver_fills_node_id_and_matrix_posts_the_body(self):
        seen: list = []

        def fetch(request):
            seen.append(request)
            if request.phase == "resolve":
                return Response(
                    200, headers={"Content-Type": "application/json"},
                    body='{"data": {"viewer": {"id": "node-1"}}}',
                    url=request.endpoint)
            if "missing" in (request.body or ""):
                return Response(404, body='{"errors": []}',
                                url=request.endpoint)
            return Response(
                200, headers={"Content-Type": "application/json"},
                body='{"data": {"node": {"id": "node-1", "owner": "a"}}}',
                url=request.endpoint)

        result = TechniqueRunner(self._pack(), self._context(self._pack()),
                                 fetch).run()
        self.assertEqual(result.verdict, "candidate")
        self.assertTrue(seen[0].body and "viewer" in seen[0].body)
        self.assertTrue(any("node-1" in (request.body or "")
                            for request in seen if request.phase == "probe"))


class ContentDiffTests(unittest.TestCase):

    def _pack(self, **oracle) -> object:
        values = {"type": "content_diff", "change": "different",
                  "expect": "the probe changes something",
                  "control": "the untouched baseline"}
        values.update(oracle)
        return _pack(oracle=values)

    def _context(self, pack, **overrides) -> TargetContext:
        return _context(
            pack, endpoint="http://multi.test/page",
            controls=(ControlSpec("default", "http://multi.test/page",
                                  "observe", method="GET"),),
            **overrides)

    def test_a_status_change_is_a_candidate(self):
        pack = _pack(
            probe={"type": "http", "method": "HEAD", "mutate": {}},
            oracle={"type": "content_diff", "change": "status_differs",
                    "expect": "HEAD differs from GET",
                    "control": "GET is the baseline"})
        result = TechniqueRunner(
            pack, self._context(pack),
            lambda request: Response(
                200 if request.method == "HEAD" else 302,
                body="page", url=request.endpoint)).run()
        self.assertEqual(result.verdict, "candidate")

    def test_a_body_change_from_a_flag_is_a_candidate(self):
        pack = _pack(
            probe={"type": "http", "method": "GET",
                   "mutate": {"header.X-Feature-Flag": "udjat-canary"}})
        result = TechniqueRunner(
            pack, self._context(pack),
            lambda request: Response(
                200,
                body=("feature enabled" if "X-Feature-Flag" in request.headers
                      else "feature disabled"),
                url=request.endpoint)).run()
        self.assertEqual(result.verdict, "candidate")

    def test_the_same_nonce_in_two_responses_is_a_candidate(self):
        pack = self._pack(change="token_same", token='nonce="([^"]+)"')
        result = TechniqueRunner(
            pack, self._context(pack),
            lambda request: Response(
                200, body='<p>page</p><script nonce="abc">x</script>',
                url=request.endpoint)).run()
        self.assertEqual(result.verdict, "candidate")

    def test_a_rotating_nonce_is_negative(self):
        pack = self._pack(change="token_same", token='nonce="([^"]+)"')
        values = iter(("abc", "def"))
        result = TechniqueRunner(
            pack, self._context(pack),
            lambda request: Response(
                200, body=f'<script nonce="{next(values)}">x</script>',
                url=request.endpoint)).run()
        self.assertEqual(result.verdict, "negative")

    def test_a_variant_body_matching_the_baseline_is_a_candidate(self):
        pack = _pack(
            probe={"type": "http", "method": "GET", "mutate": {},
                   "variants": ["/static/..{path}"]},
            oracle={"type": "content_diff", "change": "body_same",
                    "expect": "the alias reproduces the file",
                    "control": "the direct file"})
        result = TechniqueRunner(
            pack, self._context(pack),
            lambda request: Response(
                200, body="public file", url=request.endpoint)).run()
        self.assertEqual(result.verdict, "candidate")


class SchemaV5Tests(unittest.TestCase):

    def test_content_diff_requires_a_known_change(self):
        with self.assertRaises(PackError):
            _pack(oracle={"type": "content_diff", "change": "maybe",
                          "expect": "x", "control": "y"})

    def test_token_comparison_requires_a_token(self):
        with self.assertRaises(PackError):
            _pack(oracle={"type": "content_diff", "change": "token_same",
                          "expect": "x", "control": "y"})

    def test_manual_requires_a_reason(self):
        with self.assertRaises(PackError):
            _pack(manual=True)

    def test_manual_card_is_not_runnable(self):
        pack = _pack(manual=True, manual_reason="needs the product flow")
        self.assertTrue(pack.manual)
        self.assertFalse(pack.runnable)

    def test_variants_accept_the_path_placeholder(self):
        pack = _pack(probe={"type": "http", "method": "GET", "mutate": {},
                            "variants": ["{path}/..;{path}"]})
        self.assertEqual(pack.probe["variants"], ["{path}/..;{path}"])

    def test_a_body_template_is_matrix_only(self):
        with self.assertRaises(PackError):
            _pack(probe={"type": "http", "method": "GET", "mutate": {},
                         "body": "{}"})


if __name__ == "__main__":
    unittest.main()
