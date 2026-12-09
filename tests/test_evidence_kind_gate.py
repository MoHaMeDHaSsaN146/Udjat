"""Evidence-kind gate ([12]): a static document cannot feed an injection draft.

Measured case, 2026-12-08: `/.well-known/pgp_key.asc` produced three oracle
suggestions (LFI wrapper, padding oracle, encoding oracle).  The filename was
the only matched word.  These tests pin the rule that stops it.
"""

import unittest

from app import playbook_engine as pe


def _pb(playbook_id: str, category: str, **extra):
    return pe.Playbook(
        id=playbook_id,
        category=category,
        trigger={"indicator": "wrapper encoding oracle",
                 "context": "file read endpoint"},
        technique="read-only detection probe",
        **extra,
    )


STATIC = {"kind": "endpoint", "value": "pgp_key.asc",
          "endpoint_path": "/.well-known/pgp_key.asc", "raw_json": "{}"}

LIVE = {"kind": "endpoint", "value": "/api/users",
        "endpoint_path": "/api/users", "raw_json": "{}"}


class StaticAssetRuleTests(unittest.TestCase):
    def test_static_asset_is_recognised(self):
        self.assertTrue(pe._static_asset(STATIC))
        self.assertFalse(pe._static_asset(LIVE))

    def test_injection_draft_cannot_fire_on_a_static_document(self):
        pb = _pb("lfi-wrapper-read", "INPVAL")
        self.assertFalse(pe.evidence_kind_allows(pb, STATIC))
        self.assertEqual(pe.match_score(pb, STATIC)[0], 0.0)

    def test_crypto_draft_cannot_fire_on_a_static_document(self):
        pb = _pb("padding-oracle", "CRYPST")
        self.assertFalse(pe.evidence_kind_allows(pb, STATIC))

    def test_draft_that_declares_static_asset_may_fire(self):
        pb = _pb("static-key-review", "CONFIG",
                 requires_evidence_kind=["static_asset"])
        self.assertTrue(pe.evidence_kind_allows(pb, STATIC))

    def test_a_live_endpoint_is_unaffected(self):
        pb = _pb("lfi-wrapper-read", "INPVAL")
        self.assertTrue(pe.evidence_kind_allows(pb, LIVE))


class DeclaredKindTests(unittest.TestCase):
    def test_param_draft_does_not_fire_on_a_plain_endpoint(self):
        pb = _pb("sqli-probe", "INPVAL", requires_evidence_kind=["param"])
        self.assertFalse(pe.evidence_kind_allows(pb, LIVE))
        param = dict(LIVE, endpoint_path="/api/users?id=7")
        self.assertTrue(pe.evidence_kind_allows(pb, param))

    def test_header_draft_needs_a_header_kind(self):
        pb = _pb("cors-check", "CONFIG",
                 requires_evidence_kind=["response_header"])
        cors = {"kind": "cors_policy", "value": "ACAO *",
                "endpoint_path": "/x", "raw_json": "{}"}
        self.assertTrue(pe.evidence_kind_allows(pb, cors))
        self.assertFalse(pe.evidence_kind_allows(pb, LIVE))

    def test_unknown_kind_is_rejected_by_the_schema(self):
        with self.assertRaises(Exception):
            _pb("bad-kind", "CONFIG", requires_evidence_kind=["not-a-kind"])

    def test_empty_list_keeps_the_previous_behaviour(self):
        pb = _pb("generic", "CONFIG")
        self.assertTrue(pe.evidence_kind_allows(pb, LIVE))


if __name__ == "__main__":
    unittest.main()
