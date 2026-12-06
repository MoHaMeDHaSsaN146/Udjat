"""Card -> capability coverage: the name rule and the measured split.

A `draft` card is not evidence that nothing implements the technique.  These
tests pin the deterministic name rule, the pairs the operator relies on, and
the fact that the classifier reports the module instead of hiding it.

No network: ``app.capabilities.available()`` only walks the package directory.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from app.techniques import classify, coverage, load_packs


def _packs():
    result = load_packs()
    if result.errors:
        raise AssertionError(result.errors)
    return result.packs


class CoverageRuleTests(unittest.TestCase):

    def test_known_pairs(self):
        pairs = {
            "security-headers": "security_headers_probe",
            "cookie-prefix-rules": "cookie_prefix_probe",
            "firebase-open-rules": "firebase_rules_probe",
            "ssti-evaluation": "ssti_probe",
            "trace-method-enabled": "trace_method_probe",
            "path-normalization-bypass": "path_normalization_bypass",
            "object-existence-oracle": "object_existence_oracle_probe",
        }
        for card_id, module in pairs.items():
            with self.subTest(card=card_id):
                self.assertEqual(coverage.capability_for(card_id), module)

    def test_declared_capability_wins_and_missing_is_uncovered(self):
        self.assertEqual(
            coverage.capability_for("unrelated-id", names=("cookie_prefix_probe",),
                                    declared="cookie_prefix_probe"),
            "cookie_prefix_probe")
        self.assertIsNone(
            coverage.capability_for("cookie-prefix-rules",
                                    names=("cookie_prefix_probe",),
                                    declared="missing_probe"))

    def test_one_shared_word_is_not_a_match(self):
        # These classes have no module of their own; a single common word must
        # not invent one.
        for card_id in ("denial-of-service-surface", "business-logic-flaw",
                        "cassandra-cql-injection", "webhook-signature",
                        "xss-payload-craft"):
            with self.subTest(card=card_id):
                self.assertIsNone(coverage.capability_for(card_id))

    def test_every_module_token_must_appear_in_the_card(self):
        names = ("command_injection_probe", "command_echo_probe")
        self.assertEqual(coverage.capability_for("command-injection", names),
                         "command_injection_probe")
        # `command` alone lacks `injection` and `echo`, so neither module fits.
        self.assertIsNone(coverage.capability_for("command", names))

    def test_every_mapping_is_a_real_module(self):
        modules = set(coverage.modules())
        self.assertGreaterEqual(len(modules), 100)
        for card_id, module in coverage.coverage(_packs()).items():
            with self.subTest(card=card_id):
                self.assertIn(module, modules)


class CoverageSummaryTests(unittest.TestCase):

    def test_the_split_covers_every_card(self):
        packs = _packs()
        data = coverage.summary(packs)
        self.assertEqual(data["cards"], len(packs))
        self.assertEqual(data["covered"] + data["uncovered"], len(packs))
        self.assertEqual(len(data["by_card"]), data["covered"])
        self.assertGreaterEqual(data["covered"], 45)
        self.assertIn("business-logic-flaw", data["without_capability"])
        self.assertNotIn("security-headers", data["without_capability"])

    def test_classifier_reports_the_capability(self):
        packs = {pack.id: pack for pack in _packs()}
        verdict = classify.classify(packs["security-headers"])
        self.assertEqual(verdict.capability, "security_headers_probe")
        self.assertEqual(verdict.to_dict()["capability"], "security_headers_probe")

    def test_a_card_without_a_module_keeps_an_empty_capability(self):
        packs = {pack.id: pack for pack in _packs()}
        verdict = classify.classify(packs["business-logic-flaw"])
        self.assertEqual(verdict.capability, "")

    def test_cli_coverage_is_machine_readable(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = classify.main(["--coverage", "--json"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["cards"], len(_packs()))
        self.assertEqual(payload["covered"] + payload["uncovered"],
                         payload["cards"])


if __name__ == "__main__":
    unittest.main()
