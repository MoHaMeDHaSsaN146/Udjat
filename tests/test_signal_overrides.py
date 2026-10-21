"""Deterministic signal overrides (operator directive, 2026-10-21).

The keyword matcher and SUGGEST_THRESHOLD stay untouched; a bounded table of
live signals can admit one explicit playbook and must say so in the match
reason. Suppression (applies_to/exclude) is never bypassed, and nothing here
can execute a test.
"""

import json
import unittest

from app import playbook_engine as engine
from app.playbook_engine import Playbook, Trigger
from test_regressions import ProjectCase


def reset_playbook() -> Playbook:
    return Playbook(
        id="host-header-password-reset-poisoning",
        category="AUTHN",
        trigger=Trigger(indicator="password reset email link host header"),
        keywords=["forgot"],
        technique="detection-only: replay the reset request with a canary Host",
        severity="high",
        auto_try=False,
        requires_second_confirmation=True,
        tier="draft",
    )


def finding(kind: str, path: str, raw: dict | None = None) -> dict:
    return {
        "id": 1, "hostname": "lab.test", "kind": kind, "category": "INFO",
        "value": f"lab.test{path}", "endpoint_path": path,
        "raw_json": json.dumps(raw or {}),
    }


class PasswordResetSignalTests(ProjectCase):
    def test_reset_endpoint_forces_suggestion_and_is_marked(self):
        f = finding("endpoint", "/forgot-password")
        suggestions = engine.match_all([reset_playbook()], [f], tech_map={})
        self.assertEqual(len(suggestions), 1)
        self.assertLess(suggestions[0].score, engine.SUGGEST_THRESHOLD)
        self.assertIn("[signal-override: password-reset-endpoint]",
                      suggestions[0].reason)

    def test_non_reset_endpoint_gets_no_override(self):
        f = finding("endpoint", "/login")
        self.assertIsNone(engine.signal_override(
            "host-header-password-reset-poisoning", f))
        self.assertEqual(engine.match_all([reset_playbook()], [f], tech_map={}), [])

    def test_override_never_bypasses_suppression(self):
        pb = reset_playbook()
        pb.applies_to = engine.AppliesTo(kind=["tech"])
        suggestions = engine.match_all([pb], [finding("endpoint", "/forgot-password")],
                                       tech_map={})
        self.assertEqual(suggestions, [])

    def test_other_playbook_ids_are_not_targeted(self):
        f = finding("endpoint", "/forgot-password")
        self.assertIsNone(engine.signal_override("cors-live-probe", f))


class FuzzSignalTests(ProjectCase):
    def test_class_plus_content_signature_overrides(self):
        f = finding("fuzz_hit", "/download",
                    {"vuln_class": "lfi", "status": 200, "length": 120,
                     "evidence": "root:x:0:0:"})
        rule = engine.signal_override("lfi-traversal-probe", f)
        self.assertEqual(rule, "fuzz-class-anomaly:lfi:content-signature")

    def test_class_without_anomaly_does_not_override(self):
        f = finding("fuzz_hit", "/download",
                    {"vuln_class": "lfi", "status": 200, "length": 120})
        self.assertIsNone(engine.signal_override("lfi-traversal-probe", f))

    def test_baseline_delta_and_server_error_are_anomalies(self):
        delta = finding("fuzz_hit", "/x",
                        {"vuln_class": "sqli", "status": 200, "length": 900,
                         "baseline": {"status": 200, "length": 100}})
        self.assertEqual(engine.signal_override("sqlmap-injection-probe", delta),
                         "fuzz-class-anomaly:sqli:length-delta")
        error = finding("fuzz_hit", "/x",
                        {"vuln_class": "xss", "status": 503, "length": 10})
        self.assertEqual(engine.signal_override("dalfox-xss-probe", error),
                         "fuzz-class-anomaly:xss:server-error")

    def test_class_mapping_stays_in_sync_with_runner(self):
        from app.fuzzer import runner
        self.assertEqual(runner.CLASS_PLAYBOOKS,
                         engine.FUZZ_CLASS_PLAYBOOKS)


if __name__ == "__main__":
    unittest.main()
