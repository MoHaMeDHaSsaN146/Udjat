"""Deterministic card classification: one of four outputs, same answer always.

The classifier is the new path's decision layer: executable check, honest
suggestion with named missing facts, control gap, or reference/dossier.  It is
a fixed rule over the validated card -- no model call, no preference.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import web
from app.techniques import classify, load_packs
from app.techniques.classify import (
    CONTROL_GAP,
    EXECUTABLE,
    REFERENCE,
    SUGGESTION,
    classify_packs,
    classify_directory,
)
from app.techniques.schema import parse_pack
from test_regressions import ProjectCase


def _data(**overrides):
    data = {
        "id": "origin-reflection",
        "title": "Origin reflection without Vary",
        "category": "CONFIG",
        "severity": "low",
        "safety_class": "read_only",
        "preconditions": ["endpoint_reflects_input"],
        "endpoint_archetype": "reflected_parameter",
        "probe": {"type": "http", "method": "GET",
                  "mutate": {"header.Origin": "https://evil.example"}},
        "oracle": {"type": "reflection",
                   "expect": "the Origin is echoed",
                   "control": "a plain GET does not echo it"},
        "controls": ["plain GET is clean"],
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
        "false_positive_notes": "",
        "lab_fixture": None,
        "tier": "draft",
    }
    data.update(overrides)
    return data


class ClassifyRuleTests(unittest.TestCase):

    def test_draft_with_payload_is_a_suggestion_naming_missing_facts(self):
        verdict = classify.classify(parse_pack(_data()))
        self.assertEqual(verdict.output_kind, SUGGESTION)
        self.assertIn("tier", " ".join(verdict.missing))
        self.assertIn("lab_fixture", " ".join(verdict.missing))

    def test_promoted_card_with_fixture_is_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.yaml").write_text("lab: yes\n", encoding="utf-8")
            pack = parse_pack(_data(tier="tested", lab_fixture="fixture.yaml"),
                              root=tmp)
            verdict = classify.classify(pack)
        self.assertEqual(verdict.output_kind, EXECUTABLE)
        self.assertEqual(verdict.missing, ())

    def test_state_change_is_a_reference_even_when_promoted(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.yaml").write_text("lab: yes\n", encoding="utf-8")
            pack = parse_pack(
                _data(safety_class="state_change",
                      probe={"type": "http", "method": "POST",
                             "mutate": {"body.role": "admin"}},
                      tier="tested", lab_fixture="fixture.yaml"),
                root=tmp)
            verdict = classify.classify(pack)
        self.assertEqual(verdict.output_kind, REFERENCE)
        self.assertIn("dossier", verdict.reason)

    def test_critical_severity_is_a_reference(self):
        verdict = classify.classify(parse_pack(_data(severity="critical")))
        self.assertEqual(verdict.output_kind, REFERENCE)

    def test_auth_attempt_is_a_dossier_not_a_suggestion(self):
        # The runner returns requires_approval for this class on every host,
        # so the classifier must not promise a run that cannot happen.
        verdict = classify.classify(parse_pack(_data(
            safety_class="auth_attempt",
            probe={"type": "http", "method": "POST", "mutate": {}})))
        self.assertEqual(verdict.output_kind, REFERENCE)
        self.assertIn("dossier", verdict.reason)

    def test_oracle_without_a_runner_is_a_named_gap(self):
        verdict = classify.classify(parse_pack(_data(oracle={
            "type": "length_delta", "expect": "a length change",
            "control": "no change"})))
        self.assertEqual(verdict.output_kind, CONTROL_GAP)
        self.assertIn("length_delta", verdict.reason)

    def test_draft_without_a_payload_is_a_suggestion(self):
        verdict = classify.classify(parse_pack(_data(
            probe={"type": "http", "method": "GET", "mutate": {}})))
        self.assertEqual(verdict.output_kind, SUGGESTION)

    def test_promoted_card_without_a_payload_is_still_executable(self):
        # A header/status delta is a complete check: the plan lists it as
        # executable, so an empty mutate must not demote it to a gap.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.yaml").write_text("lab: yes\n", encoding="utf-8")
            pack = parse_pack(_data(tier="tested", lab_fixture="fixture.yaml",
                                    probe={"type": "http", "method": "GET",
                                           "mutate": {}}), root=tmp)
            verdict = classify.classify(pack)
        self.assertEqual(verdict.output_kind, EXECUTABLE)
        self.assertTrue(pack.runnable)

    def test_promoted_oob_card_is_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.yaml").write_text("lab: yes\n", encoding="utf-8")
            pack = parse_pack(_data(
                tier="tested", lab_fixture="fixture.yaml",
                oracle={"type": "oob", "expect": "the target calls back",
                        "control": "no callback without the probe"}),
                root=tmp)
            verdict = classify.classify(pack)
        self.assertTrue(pack.runnable)
        self.assertEqual(verdict.output_kind, EXECUTABLE)
        self.assertIn("promoted", verdict.reason)

    def test_matrix_pack_carries_a_payload(self):
        verdict = classify.classify(parse_pack(_data(
            probe={"type": "matrix", "identities": ["a", "b"],
                   "objects": ["{id}"]})))
        self.assertEqual(verdict.output_kind, SUGGESTION)

    def test_same_card_same_verdict(self):
        pack = parse_pack(_data())
        self.assertEqual(classify.classify(pack), classify.classify(pack))

    def test_report_order_and_counts_are_deterministic(self):
        packs = [parse_pack(_data(id="b-card")), parse_pack(_data(id="a-card"))]
        first = classify_packs(packs)
        second = classify_packs(list(reversed(packs)))
        self.assertEqual([v.pack_id for v in first.verdicts], ["b-card", "a-card"])
        self.assertEqual(first.counts(), second.counts())
        self.assertEqual(sum(first.counts().values()), 2)


class ShippedCardsTests(unittest.TestCase):

    def test_only_a_promoted_card_with_a_fixture_is_executable(self):
        report = classify_directory()
        packs = {pack.id: pack for pack in load_packs(classify.PACKS_DIR).packs}
        self.assertEqual(report.errors, ())
        executables = [verdict for verdict in report.verdicts
                       if verdict.output_kind == EXECUTABLE]
        self.assertTrue(executables, "the lab-promoted cards are executable")
        for verdict in executables:
            pack = packs[verdict.pack_id]
            self.assertNotEqual(pack.tier, "draft",
                                "a draft card must never be claimed executable")
            self.assertTrue(pack.lab_fixture, verdict.pack_id)
            self.assertFalse(pack.critical, verdict.pack_id)
        self.assertEqual(sum(report.counts().values()), len(packs))
        self.assertTrue(all(v.output_kind in classify.OUTPUT_KINDS
                            for v in report.verdicts))

    def test_every_state_change_shipped_card_is_a_reference(self):
        report = classify_directory()
        packs = {pack.id: pack for pack in load_packs(classify.PACKS_DIR).packs}
        for verdict in report.verdicts:
            if packs[verdict.pack_id].critical:
                self.assertEqual(verdict.output_kind, REFERENCE)


class CliTests(unittest.TestCase):

    def test_json_report_is_parseable_and_counts_add_up(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = classify.main(["--json"])
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(set(payload["counts"]), set(classify.OUTPUT_KINDS))
        self.assertEqual(sum(payload["counts"].values()), len(payload["verdicts"]))


class TechniquePageTests(ProjectCase):

    def test_page_shows_the_classification_summary(self):
        response = TestClient(web.app, base_url="http://localhost",
                              client=("127.0.0.1", 50003)).get("/techniques")
        self.assertEqual(response.status_code, 200)
        for kind in classify.OUTPUT_KINDS:
            self.assertIn(kind, response.text)
        self.assertIn("the classifier is a fixed rule", response.text)


if __name__ == "__main__":
    unittest.main()
