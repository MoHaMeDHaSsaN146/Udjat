"""Unit tests for the path-tree model and chain engine (unrun on Windows)."""
from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.pathways.trees_a1 import (BATCH_A1, TREES,          # noqa: E402
                                   all_trees)
from app.pathways.trees_a2 import SPECS as A2_SPECS          # noqa: E402
from app.pathways.trees_a2 import TREES as A2_TREES          # noqa: E402
from app.pathways.engine import ChainRun, discover, execute, plan  # noqa: E402
from app.pathways.model import (PathTree, Pathway, Step, TreeError,  # noqa: E402
                                Oracle, tree_from_mapping)
from app.pathways.registry import EXTERNAL_NODES, OUTSIDE    # noqa: E402
from pathways.importer import import_articles, load_fixtures  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]


def _step(mechanism: str = "non-numeric", transport: str = "query",
          role: str = "query-syntax", produces: tuple = (),
          consumes: tuple = ()) -> Step:
    return Step(role=role, transport=transport, mechanism=mechanism,
                oracle=Oracle("error-signature", "baseline-clean"),
                produces=produces, consumes=consumes)


class ModelTests(unittest.TestCase):
    def test_layered_merge_keeps_shared_prefix_once(self):
        tree = PathTree(family="f", id="t")
        shared = [_step() for _ in range(4)]
        a = shared + [_step("quote-break")]
        b = shared + [_step("non-numeric", "json-body")]
        tree.insert(Pathway("f", "a", a))
        tree.insert(Pathway("f", "b", b))
        tree.lint()
        depths = [n.depth for n in tree.nodes.values() if not n.terminal]
        self.assertEqual(sorted(depths), [0, 1, 2, 3, 4, 4])
        branch = [n for n in tree.nodes.values() if n.depth == 4]
        self.assertEqual(len(branch), 2)
        self.assertEqual(len(tree.nodes), 7)   # 4 shared + 2 branch + 1 terminal

    def test_batch_a2_covers_remaining_class_a(self):
        self.assertEqual(len(A2_SPECS), 78)
        self.assertEqual(len(A2_TREES), 78)
        self.assertEqual(len(TREES) + len(A2_TREES), 90)
        ids = [t.id for t in TREES + A2_TREES]
        self.assertEqual(len(ids), len(set(ids)))
        for tree in A2_TREES:
            tree.lint()
            self.assertTrue(tree.produces or tree.consumes)
            for node in tree.nodes.values():
                for source in node.sources:
                    self.assertTrue(str(source.get("source", "")).startswith("corpus:"))

    def test_boundary_rulings_are_encoded(self):
        jwt = next(t for t in A2_TREES if t.id == "jwt_alg_none")
        self.assertEqual(jwt.safety_class, "auth_attempt")
        self.assertTrue(jwt.requires_approval)
        self.assertFalse(jwt.executable)
        admin = next(t for t in A2_TREES if t.id == "admin_bfla")
        self.assertEqual(admin.safety_class, "read_only")
        self.assertFalse(admin.requires_approval)

    def test_unknown_port_is_rejected(self):
        with self.assertRaises(TreeError):
            _step(produces=("made-up-capability",))

    def test_name_bound_mapping_is_rejected(self):
        with self.assertRaises(TreeError):
            tree_from_mapping({
                "family": "f", "id": "t", "entry": ["n1"],
                "nodes": {"n1": {"role": "query-syntax",
                                 "transport": "query",
                                 "mechanism": "non-numeric",
                                 "param": "id",
                                 "oracle": {"kind": "error-signature",
                                            "control": "clean"},
                                 "on_success": "done"},
                          "done": {"terminal": True}}})

    def test_batch_tree_shape(self):
        self.assertEqual(len(BATCH_A1), 12)
        self.assertIs(all_trees(), TREES)
        self.assertEqual(len(TREES), 12)
        self.assertNotIn("graphql_depth", {t.id for t in TREES})
        for tree in TREES:
            for node in tree.nodes.values():
                for source in node.sources:
                    self.assertTrue(str(source.get("source", "")).startswith("corpus:"))
        verbose = next(t for t in BATCH_A1 if t.id == "verbose_error_disclosure")
        self.assertEqual(len(verbose.nodes), 5)
        self.assertEqual(len(verbose.entries), 3)
        self.assertIn("parser-error-vocabulary", verbose.produces)
        for tree in BATCH_A1:
            tree.lint()
            self.assertTrue(tree.entries)
            self.assertTrue(tree.produces or tree.consumes)


class ChainTests(unittest.TestCase):
    def test_no_unfixtured_consumer_is_discovered(self):
        # Q5: graphql_depth_probe has no fixture, so it must not appear in a
        # chain even though it is the only consumer of api-schema in the model.
        chains = discover(BATCH_A1)
        self.assertEqual([c for c in chains
                          if "graphql_schema" in c.ids], [])
        self.assertEqual([c for c in chains if "graphql_depth" in c.ids], [])

    def test_ssrf_internal_reach_is_discovered_but_withheld(self):
        chains = discover(BATCH_A1, EXTERNAL_NODES)
        wanted = [c for c in chains
                  if c.ids == ("ssrf_url_fetch", "management_surface")]
        self.assertEqual(len(wanted), 1)
        chain = wanted[0]
        self.assertFalse(chain.required[0])       # optional consume
        self.assertFalse(chain.executable)
        self.assertEqual(chain.safety_class, "state_change")
        self.assertTrue(chain.requires_approval)
        self.assertTrue(any(b.startswith("external-node:")
                            for b in chain.blockers))

    def test_execute_refuses_a_withheld_chain(self):
        calls: list[str] = []

        def runner(tree, facts):
            calls.append(tree.id)
            return ChainRun("confirmed")

        chain = next(c for c in discover(BATCH_A1, EXTERNAL_NODES)
                     if c.ids == ("ssrf_url_fetch", "management_surface"))
        result = execute(chain, runner)
        self.assertEqual(result.verdict, "blocked")
        self.assertEqual(calls, [])

    def test_execute_read_only_chain_passes_facts(self):
        # Synthetic engine unit test, not a detector chain: Q5 forbids using an
        # unfixtured detector as a chain participant, and these are not detectors.
        producer = PathTree(family="unit", id="unit_producer")
        producer.insert(Pathway("unit", "unit-test:producer", [Step(
            role="graphql-operation", transport="json-body",
            mechanism="schema-query",
            oracle=Oracle("schema-present", "baseline"),
            produces=("api-schema",))]))
        consumer = PathTree(family="unit", id="unit_consumer")
        consumer.insert(Pathway("unit", "unit-test:consumer", [Step(
            role="graphql-operation", transport="json-body",
            mechanism="graphql-depth",
            oracle=Oracle("count-increase", "baseline"),
            consumes=("api-schema",),
            produces=("graphql-cost-amplification",))]))
        producer.lint(); consumer.lint()

        def runner(tree, facts):
            if tree.id == "unit_producer":
                return ChainRun("confirmed", facts={"schema_hash": "abc"})
            self.assertEqual(facts.get("schema_hash"), "abc")
            return ChainRun("candidate", facts={"depth_limit": 8})

        chain = next(c for c in discover([producer, consumer])
                     if c.ids == ("unit_producer", "unit_consumer"))
        self.assertEqual(plan(chain), [("unit_producer", 1), ("unit_consumer", 1)])
        result = execute(chain, runner)
        self.assertEqual(result.verdict, "candidate")
        self.assertEqual(len(result.trail), 2)
        self.assertEqual(result.facts.get("depth_limit"), 8)

    def test_article_level_import_covers_all_a_fixtures(self):
        fixtures = load_fixtures(ROOT / "tests" / "fixtures" / "articles")
        self.assertEqual(len(fixtures), 378)
        trees = copy.deepcopy(list(TREES) + list(A2_TREES))
        stats = import_articles(trees, fixtures)
        self.assertEqual(stats.trees, 90)
        self.assertEqual(stats.fixtures, 378)
        self.assertEqual(stats.attached, 326)
        self.assertEqual(stats.skipped, 52)
        ids = {f["id"] for f in fixtures}
        attached = [s["source"] for t in trees for n in t.nodes.values()
                    for s in n.sources if s.get("source") in ids]
        self.assertEqual(len(attached), 326)
        self.assertEqual(len(set(attached)), 326)
        verbose = next(t for t in trees if t.id == "verbose_error_disclosure")
        entry = verbose.nodes[verbose.entries[0]]
        self.assertEqual(len([s for s in entry.sources
                              if s.get("source") in ids]), 19)

    def test_all_chains_bounded(self):
        for chain in discover(BATCH_A1, EXTERNAL_NODES):
            self.assertLessEqual(len(chain.segments), 3)
            self.assertLessEqual(chain.requests, 40)

    def test_outside_and_external_registries_are_disjoint(self):
        names = {n.name for n in EXTERNAL_NODES}
        ids = {t.id for t in BATCH_A1}
        self.assertFalse(names & set(OUTSIDE))
        self.assertFalse(ids & set(OUTSIDE))
        self.assertEqual(len(OUTSIDE), 7)
        self.assertEqual(len(EXTERNAL_NODES), 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
