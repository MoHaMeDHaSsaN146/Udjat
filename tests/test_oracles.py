"""Regression tests for app.oracles: every branch of the decision rule."""
from __future__ import annotations

import unittest

from app.differential import Response, fingerprint
from app.oracles import (
    Decision,
    EvidenceLevel,
    OracleResult,
    content_similarity,
    decide,
    error_signature,
    header_delta,
    length_delta,
    level_for,
    negative_control,
    oob,
    reflection,
    status_delta,
    time_delay,
)


def page(body: str, status: int = 200) -> Response:
    return Response(
        status=status,
        headers={"Content-Type": "text/html"},
        body=body,
    )


class DecisionRuleTests(unittest.TestCase):
    def test_high_positive_with_passing_control_is_confirmed(self):
        result = decide([
            OracleResult("canary", "positive", "high", control="passed"),
        ])
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(result.level, 3)
        self.assertEqual(level_for(result), EvidenceLevel.E3)

    def test_high_positive_without_control_is_only_candidate(self):
        result = decide([OracleResult("canary", "positive", "high")])
        self.assertEqual(result.verdict, "candidate")
        self.assertEqual(result.level, 1)

    def test_failed_control_invalidates_everything(self):
        result = decide([
            OracleResult("canary", "positive", "high", control="passed"),
            negative_control(True),
        ])
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(result.level, 0)

    def test_two_independent_medium_oracles_confirm(self):
        result = decide([
            OracleResult("reflection", "positive", "medium"),
            OracleResult("length_delta", "positive", "medium"),
        ])
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(result.level, 2)

    def test_one_medium_oracle_is_a_candidate(self):
        result = decide([OracleResult("reflection", "positive", "medium")])
        self.assertEqual(result.verdict, "candidate")

    def test_no_positive_is_negative(self):
        result = decide([OracleResult("a", "negative", "high")])
        self.assertEqual(result.verdict, "negative")

    def test_inconclusive_blocks_a_clean_negative(self):
        result = decide([
            OracleResult("a", "negative", "high"),
            OracleResult("b", "inconclusive", "high"),
        ])
        self.assertEqual(result.verdict, "inconclusive")

    def test_empty_experiment_is_inconclusive(self):
        result = decide([])
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIsInstance(result, Decision)

    def test_invalid_result_is_rejected(self):
        with self.assertRaises(ValueError):
            OracleResult("bad", "maybe", "high")
        with self.assertRaises(ValueError):
            OracleResult("bad", "positive", "certain")
        with self.assertRaises(ValueError):
            OracleResult("bad", "positive", "high", control="unknown")


class ReflectionTests(unittest.TestCase):
    def test_marker_only_in_probe_is_positive(self):
        result = reflection("hello", "hello UDJAT_CANARY", "UDJAT_CANARY")
        self.assertEqual(result.verdict, "positive")
        self.assertEqual(result.confidence, "medium")

    def test_marker_in_baseline_is_inconclusive(self):
        result = reflection("UDJAT_CANARY", "UDJAT_CANARY again",
                            "UDJAT_CANARY")
        self.assertEqual(result.verdict, "inconclusive")

    def test_absent_marker_is_negative(self):
        result = reflection("hello", "hello", "UDJAT_CANARY")
        self.assertEqual(result.verdict, "negative")

    def test_empty_marker_is_refused(self):
        self.assertEqual(reflection("a", "b", "").verdict, "inconclusive")


class SignalOracleTests(unittest.TestCase):
    def test_status_delta_requires_a_clean_baseline(self):
        positive = status_delta(404, 200, [200])
        self.assertEqual(positive.verdict, "positive")
        self.assertEqual(positive.confidence, "high")
        self.assertEqual(status_delta(200, 200, [200]).verdict, "inconclusive")
        self.assertEqual(status_delta(404, 403, [200]).verdict, "negative")

    def test_error_signature_compares_against_the_baseline(self):
        baseline = fingerprint(page("ok"))
        probe = fingerprint(page("SQL syntax error near 'x'", status=500))
        result = error_signature(baseline, probe)
        self.assertEqual(result.verdict, "positive")
        self.assertEqual(result.confidence, "medium")

        same = fingerprint(page("SQL syntax error near 'y'", status=500))
        self.assertEqual(error_signature(probe, same).verdict, "negative")

    def test_header_delta(self):
        result = header_delta({}, {"x-frame-options": "DENY"},
                              "X-Frame-Options")
        self.assertEqual(result.verdict, "positive")
        self.assertEqual(
            header_delta({"x-frame-options": "DENY"},
                         {"x-frame-options": "DENY"},
                         "X-Frame-Options", expected="DENY").verdict,
            "inconclusive")

    def test_length_delta_needs_a_stable_direction(self):
        stable = length_delta([(1000, 1500), (1000, 1600), (1000, 1550)])
        self.assertEqual(stable.verdict, "positive")
        mixed = length_delta([(1000, 1500), (1000, 500)])
        self.assertEqual(mixed.verdict, "negative")
        self.assertEqual(length_delta([(1000, 1500)]).verdict, "inconclusive")

    def test_content_similarity(self):
        left = fingerprint(page("<html><body>alpha beta</body></html>"))
        right = fingerprint(page("<html><body>alpha beta</body></html>"))
        self.assertEqual(content_similarity(left, right).verdict, "positive")
        other = fingerprint(page("<html><title>Admin</title>"
                                 "<form action='/x'></form></html>"))
        self.assertEqual(content_similarity(left, other).verdict, "negative")

    def test_time_delay_is_robust_to_small_jitter(self):
        positive = time_delay([100, 105, 102], [800, 810, 790])
        self.assertEqual(positive.verdict, "positive")
        negative = time_delay([100, 105, 102], [101, 106, 103])
        self.assertEqual(negative.verdict, "negative")
        self.assertEqual(time_delay([100], [800]).verdict, "inconclusive")

    def test_oob_and_negative_control(self):
        self.assertEqual(oob(1).verdict, "positive")
        self.assertEqual(oob(0, listener_configured=True).verdict, "negative")
        self.assertEqual(oob(0).verdict, "inconclusive")
        self.assertEqual(decide([oob(0)]).verdict, "inconclusive")
        fired = negative_control(True)
        self.assertEqual(fired.verdict, "inconclusive")
        self.assertEqual(fired.control, "failed")
        clean = negative_control(False)
        self.assertEqual(clean.verdict, "negative")
        self.assertEqual(clean.control, "passed")

    def test_unbounded_samples_are_inconclusive(self):
        self.assertEqual(
            length_delta([(100, 120)] * 1001).verdict, "inconclusive")
        self.assertEqual(
            time_delay([100.0] * 1001, [200.0] * 1001).verdict,
            "inconclusive")
        many = [OracleResult("same", "positive", "medium")] * 1001
        self.assertEqual(decide(many).verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
