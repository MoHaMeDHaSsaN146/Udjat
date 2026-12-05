"""Multi-header oracle checks (schema v3) and the local technique lab.

The cards that describe a header policy as a list of checks -- "no
X-Frame-Options *and* no CSP frame-ancestors", "Allow lists PUT *or* DAV is
present" -- need a decidable shape, not one header name.  These tests pin that
shape: what the schema accepts, what the runner decides, and the fact that a
promoted card actually reaches its expected verdict on ``labs/techniques``.

No external host: the runner cases use an injected fetcher and the lab cases
bind loopback only.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.differential import Response
from app.technique_runner import ControlSpec, TargetContext, TechniqueRunner
from app.techniques import parse_pack
from app.techniques.classify import (CONTROL_GAP, EXECUTABLE, REFERENCE,
                                     classify)
from app.techniques.schema import PackError

ROOT = Path(__file__).resolve().parents[1]


def _data(**overrides) -> dict:
    data = {
        "id": "header-policy-check",
        "title": "A page carries the declared header policy",
        "category": "CONFIG",
        "severity": "low",
        "safety_class": "read_only",
        "preconditions": ["http_target"],
        "endpoint_archetype": "html_document",
        "probe": {"type": "http", "method": "GET", "mutate": {}},
        "oracle": {
            "type": "header_delta",
            "expect": "the page sets the declared policy",
            "control": "the hardened page is the negative",
            "headers": [{"name": "X-Frame-Options", "expected": "absent"}],
        },
        "controls": ["one GET; nothing is changed"],
        "references": ["https://owasp.org/www-project-secure-headers/"],
        "false_positive_notes": "",
        "lab_fixture": None,
        "tier": "draft",
    }
    data.update(overrides)
    return data


def _oracle(**overrides) -> dict:
    oracle = {
        "type": "header_delta",
        "expect": "the page sets the declared policy",
        "control": "the hardened page is the negative",
        "headers": [{"name": "X-Frame-Options", "expected": "absent"}],
    }
    oracle.update(overrides)
    return oracle


def _context(pack) -> TargetContext:
    return TargetContext(
        target="lab", endpoint="http://lab.test/page",
        facts={name: True for name in pack.preconditions},
        controls=(ControlSpec("default", "http://lab.test/page", "allow",
                              "plain GET baseline"),),
        lab=True, run_id="test-headers")


def _response(headers: dict, *, status: int = 200,
              body: str = "<html><body>page</body></html>") -> Response:
    return Response(status=status, headers=headers, body=body,
                    url="http://lab.test/page")


def _fetch(*, control: dict, probe: dict, method: str = "GET"):
    def fetch(request):
        return _response(probe if request.phase == "probe" else control)
    return fetch


class HeaderListSchemaTests(unittest.TestCase):

    def test_every_operator_parses(self):
        pack = parse_pack(_data(oracle=_oracle(headers=[
            {"name": "X-Frame-Options", "expected": "absent"},
            {"name": "Content-Security-Policy", "not_contains": "frame-ancestors"},
            {"name": "Referrer-Policy", "expected": "present"},
            {"name": "ETag", "matches": '^"?[0-9]+-[0-9]+-[0-9]+"?$'},
            {"name": "Server", "not_matches": "(?i)apache"},
        ])))
        self.assertEqual(len(pack.oracle["headers"]), 5)
        self.assertEqual(pack.oracle["match"], "all")

    def test_two_operators_on_one_check_are_refused(self):
        with self.assertRaises(PackError) as caught:
            parse_pack(_data(oracle=_oracle(headers=[
                {"name": "Server", "expected": "present",
                 "contains": "nginx"}])))
        self.assertIn("exactly one", str(caught.exception))

    def test_headers_require_header_delta(self):
        with self.assertRaises(PackError) as caught:
            parse_pack(_data(oracle={
                "type": "status_delta", "expect": "200", "control": "403",
                "headers": [{"name": "ETag", "expected": "present"}]}))
        self.assertIn("header_delta", str(caught.exception))

    def test_match_requires_headers(self):
        with self.assertRaises(PackError) as caught:
            parse_pack(_data(oracle=_oracle(match="any", headers=None)))
        self.assertIn("oracle.match", str(caught.exception))

    def test_single_header_and_list_are_mutually_exclusive(self):
        with self.assertRaises(PackError) as caught:
            parse_pack(_data(oracle=_oracle(
                header="ETag", header_expected="present")))
        self.assertIn("mutually exclusive", str(caught.exception))

    def test_invalid_pattern_is_refused(self):
        with self.assertRaises(PackError) as caught:
            parse_pack(_data(oracle=_oracle(headers=[
                {"name": "ETag", "matches": "(unclosed"}])))
        self.assertIn("regex", str(caught.exception))

    def test_gap_cannot_be_promoted(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(PackError) as caught:
                parse_pack(_data(tier="tested", lab_fixture="fixture.json",
                                 oracle=_oracle(headers=None,
                                                gap="needs a second arm")),
                           root=tmp)
        self.assertIn("control gap", str(caught.exception))


class HeaderListClassifyTests(unittest.TestCase):

    def test_gap_is_a_control_gap_with_the_cards_own_reason(self):
        pack = parse_pack(_data(oracle=_oracle(
            headers=None, gap="needs a denied baseline and a path variant")))
        verdict = classify(pack)
        self.assertEqual(verdict.output_kind, CONTROL_GAP)
        self.assertIn("path variant", verdict.reason)

    def test_a_list_card_with_a_fixture_is_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.json").write_text("{}", encoding="utf-8")
            pack = parse_pack(_data(tier="tested", lab_fixture="fixture.json"),
                              root=tmp)
            verdict = classify(pack)
        self.assertEqual(verdict.output_kind, EXECUTABLE)
        self.assertEqual(verdict.missing, ())


class HeaderListRunnerTests(unittest.TestCase):

    def _pack(self, **overrides):
        return parse_pack(_data(**overrides))

    def test_one_observation_without_a_mutation_is_a_candidate(self):
        pack = self._pack()
        result = TechniqueRunner(
            pack, _context(pack),
            _fetch(control={"Server": "nginx"}, probe={"Server": "nginx"})).run()
        self.assertEqual(result.verdict, "candidate")
        self.assertEqual(len(result.requests), 2)
        self.assertEqual(result.decision["level"], 1)

    def test_all_mode_fails_when_one_check_is_not_met(self):
        pack = self._pack(oracle=_oracle(headers=[
            {"name": "X-Frame-Options", "expected": "absent"},
            {"name": "Referrer-Policy", "expected": "absent"},
        ]))
        result = TechniqueRunner(
            pack, _context(pack),
            _fetch(control={}, probe={"Referrer-Policy": "no-referrer"})).run()
        self.assertEqual(result.verdict, "negative")
        details = " ".join(row["detail"] for row in result.decision["oracles"])
        self.assertIn("policy not met", details)
        self.assertIn("Referrer-Policy is present", details)

    def test_any_mode_passes_on_one_check(self):
        pack = self._pack(probe={"type": "http", "method": "OPTIONS",
                                 "mutate": {}},
                          oracle=_oracle(match="any", headers=[
                              {"name": "Allow",
                               "matches": r"(?i)\b(PUT|DELETE|PATCH)\b"},
                              {"name": "DAV", "expected": "present"},
                          ]))
        result = TechniqueRunner(
            pack, _context(pack),
            lambda request: _response({"Allow": "GET, PUT, DELETE"},
                                      body="")).run()
        self.assertEqual(result.verdict, "candidate")

    def test_an_empty_options_control_still_passes(self):
        pack = self._pack(probe={"type": "http", "method": "OPTIONS",
                                 "mutate": {}})
        result = TechniqueRunner(
            pack, _context(pack),
            lambda request: _response({}, body="")).run()
        self.assertEqual(result.verdict, "candidate")
        self.assertTrue(all(row["passed"] for row in result.controls))

    def test_a_mutation_makes_the_policy_a_controlled_delta(self):
        pack = self._pack(
            probe={"type": "http", "method": "GET",
                   "mutate": {"header.Origin": "https://canary.invalid"}},
            oracle=_oracle(headers=[
                {"name": "Access-Control-Allow-Origin",
                 "matches": r"(?i)^https://canary\.invalid$"},
                {"name": "Access-Control-Allow-Credentials",
                 "matches": "(?i)^true$"},
            ]))
        result = TechniqueRunner(
            pack, _context(pack),
            _fetch(control={},
                   probe={"Access-Control-Allow-Origin":
                          "https://canary.invalid",
                          "Access-Control-Allow-Credentials": "true"})).run()
        self.assertEqual(result.verdict, "candidate")
        positive = [row for row in result.decision["oracles"]
                    if row["verdict"] == "positive" and row["confidence"] == "medium"]
        self.assertTrue(positive)
        self.assertEqual(positive[0]["control"], "passed")

    def test_a_control_that_already_matches_is_inconclusive(self):
        pack = self._pack(
            probe={"type": "http", "method": "GET",
                   "mutate": {"header.Origin": "https://canary.invalid"}},
            oracle=_oracle(headers=[
                {"name": "Access-Control-Allow-Origin",
                 "matches": r"(?i)^https://canary\.invalid$"}]))
        same = {"Access-Control-Allow-Origin": "https://canary.invalid"}
        result = TechniqueRunner(
            pack, _context(pack),
            _fetch(control=same, probe=same)).run()
        self.assertEqual(result.verdict, "inconclusive")
        details = " ".join(row["detail"] for row in result.decision["oracles"])
        self.assertIn("induced no change", details)

    def test_a_prose_only_card_still_refuses_to_send(self):
        pack = parse_pack(_data(oracle={
            "type": "header_delta",
            "expect": "the page sets the policy",
            "control": "the hardened page is negative",
        }))
        result = TechniqueRunner(
            pack, _context(pack), _fetch(control={}, probe={})).run()
        self.assertEqual(result.verdict, "skipped")
        self.assertIn("oracle.header", result.reason)


class LabFixtureTests(unittest.TestCase):

    def test_every_promoted_card_reaches_its_fixture_verdict(self):
        from labs.techniques.run_lab import FIXTURES, run_all

        rows = run_all()
        failed = [row for row in rows if not row["ok"]]
        self.assertEqual(failed, [], failed)
        # One row per fixture; a card may have a weak and a hardened fixture.
        self.assertEqual(len(rows), len(list(FIXTURES.glob("*.json"))))
        verdicts = {row["verdict"] for row in rows}
        self.assertIn("candidate", verdicts)
        self.assertIn("negative", verdicts)
        cards = {row["card"] for row in rows}
        for card_id in ("reflection-context", "dbms-error-identification",
                        "idor-numeric-neighbour"):
            self.assertIn(card_id, cards)


class PromotedFactTests(unittest.TestCase):

    def test_every_promoted_card_can_run_on_a_real_endpoint_shape(self):
        from app.techniques import load_packs, target_model

        packs = load_packs(root=ROOT).by_id()
        endpoint = target_model.EndpointFacts(
            url="https://demo.firebaseio.com/", path="/", method="GET",
            archetype="api_endpoint", host="demo.firebaseio.com")
        for card_id in ("cors-misconfig", "etag-inode", "firebase-open-rules",
                        "frame-protection", "http-methods-surface",
                        "security-headers"):
            with self.subTest(card=card_id):
                pack = packs[card_id]
                facts = target_model.facts(endpoint, pack.preconditions)
                self.assertTrue(all(facts.values()),
                                f"{card_id} would always skip: {facts}")

    def test_the_firebase_host_is_only_recognised_not_guessed(self):
        from app.techniques import target_model

        plain = target_model.EndpointFacts(
            url="https://shop.example.test/", path="/", method="GET",
            archetype="api_endpoint", host="shop.example.test")
        self.assertFalse(target_model.facts(
            plain, ("firebase_database_host",))["firebase_database_host"])


class ShippedOracleTests(unittest.TestCase):

    def test_the_eleven_status_header_cards_are_decided(self):
        from app.techniques import load_packs

        cards = (
            "cookie-prefix-rules", "cors-misconfig", "etag-inode",
            "firebase-open-rules", "frame-protection", "http-methods-surface",
            "object-existence-oracle", "path-normalization-bypass",
            "product-specific-exploit", "response-header-override",
            "security-headers",
        )
        packs = load_packs(root=ROOT).by_id()
        for card_id in cards:
            with self.subTest(card=card_id):
                pack = packs[card_id]
                verdict = classify(pack)
                if card_id == "product-specific-exploit":
                    self.assertEqual(verdict.output_kind, REFERENCE)
                    self.assertTrue(pack.manual)
                    self.assertTrue(pack.manual_reason)
                    continue
                self.assertIn(verdict.output_kind, (EXECUTABLE, CONTROL_GAP))
                if verdict.output_kind == CONTROL_GAP:
                    self.assertTrue(pack.oracle.get("gap"),
                                    f"{card_id} has no recorded gap reason")
                else:
                    self.assertTrue(pack.runnable, card_id)
                    self.assertTrue(pack.lab_fixture, card_id)


if __name__ == "__main__":
    unittest.main()
