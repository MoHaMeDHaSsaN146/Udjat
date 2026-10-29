"""Round-3 batch contract tests: explicit format claims and chain corpus shape.

These are the two regressions that measurement caught after the first batch
report, so they get tests rather than a note:

  * a draft that names ONE document must not claim a neighbouring product's
    strong format from a shared word. `/api` (Kubernetes discovery) made five
    list drafts fire; a GCS listing draft fired on an S3 listing because it
    said "bucket listing".
  * the chain corpus must stay a corpus: ids unique, at least ten distinct
    dependencies, every spec draft/auto_try-false, and no spec that is just
    two findings with no link.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import chains, playbook_engine as pe  # noqa: E402


def finding(fid: int, host: str, path: str, *, formats=(),
            headers=None) -> dict:
    return {
        "id": fid, "hostname": host, "value": f"{host}{path}",
        "endpoint_path": path, "kind": "endpoint", "category": "config",
        "raw_json": json.dumps({"response": {"anon": {
            "status": 200, "formats": list(formats),
            "headers": dict(headers or {}),
            "params": [], "json_keys": [], "hints": {},
        }}}),
    }


class ExplicitBodyFormats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pbs = {pb.id: pb for pb in pe.load_playbooks()}

    def test_every_round3_draft_declares_exactly_one_format(self):
        r3 = [pb for pid, pb in self.pbs.items() if pid.startswith("r3-")]
        self.assertEqual(len(r3), 47)
        for pb in r3:
            with self.subTest(playbook=pb.id):
                self.assertEqual(len(pb.body_formats), 1, pb.id)
                self.assertIn(pb.body_formats[0], pe.BODY_FORMATS)
                self.assertTrue(pb.body_formats_required, pb.id)

    def test_kubernetes_list_draft_does_not_claim_the_discovery_envelope(self):
        pb = self.pbs["r3-k8s-secret-list-exposure"]
        self.assertEqual(pe._playbook_trigger_formats(pb), {"k8s-secret-list"})
        self.assertNotIn("kubernetes-api", pe._playbook_trigger_formats(pb))

    def test_gcs_listing_draft_does_not_claim_s3_listing(self):
        pb = self.pbs["r3-gcs-bucket-listing-exposure"]
        self.assertEqual(pe._playbook_trigger_formats(pb), {"gcs-listing"})
        self.assertNotIn("s3-listing", pe._playbook_trigger_formats(pb))

    def test_explicit_claim_is_authoritative_over_inference(self):
        pb = self.pbs["r3-prometheus-targets-exposure"]
        self.assertEqual(pe._playbook_trigger_formats(pb),
                         {"prometheus-targets"})
        self.assertNotIn("prometheus", pe._playbook_trigger_formats(pb))

    def test_every_round3_draft_fires_on_its_own_format(self):
        # The required-format gate must not turn a true positive into a miss.
        for index, (pid, pb) in enumerate(sorted(self.pbs.items())):
            if not pid.startswith("r3-"):
                continue
            with self.subTest(playbook=pid):
                service_headers = {}
                if pb.body_formats == ["gcs-listing"]:
                    service_headers = {"x-goog-generation": "1"}
                elif pb.body_formats == ["azure-blob-listing"]:
                    service_headers = {"x-ms-version": "2023-11-03"}
                real = finding(1000 + index, "127.0.0.1",
                               f"/neutral/asset-{index}.bin",
                               formats=pb.body_formats,
                               headers=service_headers)
                hits = [s for s in pe.match_all(list(self.pbs.values()), [real])
                        if s.playbook_id == pid]
                self.assertEqual(len(hits), 1, pid)

    def test_required_format_does_not_match_a_neighbouring_format(self):
        false_positive = finding(3, "127.0.0.1", "/api",
                                 formats=["kubernetes-api"])
        hits = [s for s in pe.match_all(list(self.pbs.values()),
                                        [false_positive])
                if s.playbook_id == "r3-k8s-secret-list-exposure"]
        self.assertEqual(hits, [])

    def test_required_format_does_not_fire_on_path_alone(self):
        # Measured FP: /docs/graphics/docker/overview.png matched the word
        # `docker` and was suggested as a Docker config file at 0.44.
        decoy = finding(4, "127.0.0.1",
                        "/docs/graphics/docker/overview.png")
        hits = [s for s in pe.match_all(list(self.pbs.values()), [decoy])
                if s.playbook_id == "r3-docker-config-exposure"]
        self.assertEqual(hits, [])

    def test_firebase_draft_does_not_fire_on_generic_settings_path(self):
        decoy = finding(1, "127.0.0.1", "/account/settings/.css")
        hits = [s for s in pe.match_all(list(self.pbs.values()), [decoy])
                if s.playbook_id == "r3-firebase-rules-exposure"]
        self.assertEqual(hits, [])

    def test_firebase_draft_still_fires_on_the_format(self):
        real = finding(2, "127.0.0.1", "/.settings/rules.json",
                       formats=["firebase-rules"])
        hits = [s for s in pe.match_all(list(self.pbs.values()), [real])
                if s.playbook_id == "r3-firebase-rules-exposure"]
        self.assertEqual(len(hits), 1)
        self.assertGreaterEqual(hits[0].score, pe.SUGGEST_THRESHOLD)


class ChainCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.specs, cls.errors = chains.load_chains()

    def test_corpus_loads_without_errors(self):
        self.assertEqual(self.errors, [])
        self.assertGreaterEqual(len(self.specs), 10)

    def test_ids_are_unique(self):
        ids = [s.id for s in self.specs]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_spec_is_draft_and_never_auto(self):
        for spec in self.specs:
            with self.subTest(chain=spec.id):
                self.assertEqual(spec.tier, "draft")
                self.assertFalse(spec.auto_try)

    def test_every_spec_has_a_dependency_not_just_two_findings(self):
        for spec in self.specs:
            with self.subTest(chain=spec.id):
                self.assertGreaterEqual(len(spec.steps), 2)
                self.assertGreaterEqual(len(spec.links), 1)
                from_step = {step.id for step in spec.steps}
                for link in spec.links:
                    self.assertIn(link.from_step, from_step)
                    self.assertIn(link.to_step, from_step)


if __name__ == "__main__":
    unittest.main()
