"""The post-recon technique stage: policy, caps, host context and findings."""

from __future__ import annotations

import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app import db
from app.techniques import auto, context, loader, planner, run, target_model
from test_regressions import ProjectCase


URL = "http://example.test/search"


def _facts(url: str = URL, host: str = "example.test") -> target_model.EndpointFacts:
    return target_model.EndpointFacts(
        url=url, path="/search", method="GET",
        archetype="search_endpoint", params=("q",), host=host)


def _hypothesis(pack_id: str, url: str = URL) -> planner.Hypothesis:
    return planner.Hypothesis(
        pack_id=pack_id, title=pack_id, category="CONFIG", severity="low",
        endpoint=url, path="/search", archetype="search_endpoint",
        output_kind="executable", reason="test", missing=(), unmet=())


class AutoStageTests(ProjectCase):

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True, status="alive")
        self.endpoint_id = db.add_endpoint(
            self.project.db_path, self.host_id, "/search", self.scan_id,
            source="crawler", method="GET")
        self.packs = loader.load_packs().by_id()
        self.calls: list[tuple[str, str]] = []

    def _install(self, rows, profile=None, verdict="confirmed"):
        facts = _facts()
        plan = planner.Plan(project=self.project.name, endpoints=1,
                            hypotheses=tuple(rows))
        row = {"id": self.endpoint_id, "host_id": self.host_id,
               "service_id": None, "origin": "http://example.test",
               "path": "/search", "full_path": "/search"}

        def fake_executor(project, pack, endpoint, **kwargs):
            self.calls.append((pack.id, endpoint.url))
            return {"pack_id": pack.id, "endpoint": endpoint.url,
                    "verdict": verdict, "reason": "stub observation",
                    "requests": [], "file": f"{pack.id}.json"}

        patches = [
            patch.object(auto.planner, "plan", return_value=plan),
            patch.object(auto.target_model, "endpoints", return_value=[facts]),
            patch.object(auto, "_inventory_index", return_value={facts.url: row}),
            patch.object(auto.context, "profiles",
                         return_value={"example.test": profile}
                         if profile else {}),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        return fake_executor

    def test_scan_stage_is_disabled_under_unittest(self):
        self.assertFalse(auto.enabled())

    def test_off_policy_sends_nothing(self):
        run.set_policy(self.project, "off")
        executor = self._install([_hypothesis("security-headers")])

        summary = auto.run_stage(self.project, self.scan_id,
                                 packs=list(self.packs.values()),
                                 executor=executor)

        self.assertEqual(summary["executed"], 0)
        self.assertEqual(self.calls, [])

    def test_non_runnable_hypothesis_is_not_sent(self):
        run.set_policy(self.project, "gated")
        hypothesis = planner.Hypothesis(
            pack_id="security-headers", title="t", category="CONFIG",
            severity="low", endpoint=URL, path="/search",
            archetype="search_endpoint", output_kind="suggestion",
            reason="missing", missing=("tier",), unmet=("parameter",))
        executor = self._install([hypothesis])

        summary = auto.run_stage(self.project, self.scan_id,
                                 packs=list(self.packs.values()),
                                 executor=executor)

        self.assertEqual(summary["executed"], 0)
        self.assertEqual(self.calls, [])

    def test_known_db_mismatch_skips_the_executor(self):
        run.set_policy(self.project, "gated")
        executor = self._install(
            [_hypothesis("cypher-injection")],
            profile=context.HostProfile(host="example.test", dbms=("mysql",)))

        summary = auto.run_stage(self.project, self.scan_id,
                                 packs=list(self.packs.values()),
                                 executor=executor)

        self.assertEqual(summary["executed"], 0)
        self.assertEqual(self.calls, [])
        self.assertIn("does not match",
                      summary["decisions"][0]["reason"])

    def test_per_host_cap_is_enforced(self):
        run.set_policy(self.project, "gated")
        rows = [_hypothesis("security-headers"),
                _hypothesis("reflection-context"),
                _hypothesis("ssti-evaluation")]
        executor = self._install(rows)
        with patch.dict(os.environ, {"UDJAT_TECHNIQUE_MAX_HOST": "1"}):
            summary = auto.run_stage(self.project, self.scan_id,
                                     packs=list(self.packs.values()),
                                     executor=executor)

        self.assertEqual(summary["executed"], 1)
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(any("cap" in item.get("reason", "")
                            for item in summary["decisions"]))

    def test_confirmed_result_is_persisted_as_a_finding(self):
        run.set_policy(self.project, "gated")
        executor = self._install([_hypothesis("security-headers")])

        summary = auto.run_stage(self.project, self.scan_id,
                                 packs=list(self.packs.values()),
                                 executor=executor)

        self.assertEqual(summary["findings"], 1)
        rows = db.get_scan_findings(self.project.db_path, self.scan_id)
        finding = next(row for row in rows
                       if row["kind"] == "technique:security-headers")
        self.assertEqual(finding["value"], URL)
        import json
        raw = json.loads(finding["raw_json"])
        self.assertEqual(raw["verdict"], "confirmed")
        self.assertEqual(raw["pack_id"], "security-headers")

    def test_waf_block_inconclusive_is_not_persisted(self):
        run.set_policy(self.project, "gated")
        profile = context.HostProfile(host="example.test",
                                      waf=("Cloudflare",))

        facts = _facts()
        plan = planner.Plan(project=self.project.name, endpoints=1,
                            hypotheses=(_hypothesis("reflection-context"),))
        row = {"id": self.endpoint_id, "host_id": self.host_id,
               "service_id": None, "origin": "http://example.test",
               "path": "/search", "full_path": "/search"}

        def blocked(project, pack, endpoint, **kwargs):
            self.calls.append((pack.id, endpoint.url))
            return {"pack_id": pack.id, "endpoint": endpoint.url,
                    "verdict": "negative", "reason": "echo",
                    "requests": [{"status": 403}], "file": "x.json"}

        with patch.object(auto.planner, "plan", return_value=plan), \
                patch.object(auto.target_model, "endpoints",
                             return_value=[facts]), \
                patch.object(auto, "_inventory_index",
                             return_value={facts.url: row}), \
                patch.object(auto.context, "profiles",
                             return_value={"example.test": profile}):
            summary = auto.run_stage(self.project, self.scan_id,
                                     packs=list(self.packs.values()),
                                     executor=blocked)

        self.assertEqual(summary["verdicts"].get("inconclusive"), 1)
        self.assertEqual(summary["findings"], 0)
        self.assertTrue(summary["decisions"][0]["waf_blocked"])
        self.assertEqual(db.get_scan_findings(self.project.db_path,
                                              self.scan_id), [])

    def test_second_confirmation_card_does_not_consume_the_stage(self):
        run.set_policy(self.project, "auto")
        executor = self._install([_hypothesis("stub-authn")])
        stub = SimpleNamespace(
            id="stub-authn", title="stub authn", category="AUTHN",
            severity="medium", probe={}, context=None,
            requires_second_confirmation=True)

        summary = auto.run_stage(self.project, self.scan_id, packs=[stub],
                                 executor=executor)

        self.assertEqual(summary["executed"], 0)
        self.assertEqual(self.calls, [])
        self.assertIn("confirmation", summary["decisions"][0]["reason"])

    def test_graph_counts_each_card_once_across_rescans(self):
        from app import tools

        payload = '{"verdict": "confirmed", "pack_id": "security-headers"}'
        for scan in (self.scan_id, db.create_scan(self.project.db_path)):
            db.add_finding(self.project.db_path, scan, self.host_id, None,
                           "CONFIG", "technique:security-headers", URL,
                           payload)
        with patch.object(tools, "_project_db",
                          return_value=self.project.db_path):
            data = tools.get_graph(self.project.name)

        node = next(item for item in data["nodes"]
                    if item["id"] == self.host_id)
        self.assertEqual(node["technique"]["confirmed"], 1)


if __name__ == "__main__":
    unittest.main()
