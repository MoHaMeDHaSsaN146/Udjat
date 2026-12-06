"""`encoding-oracle-probe` could not be suggested on ANY target.

Measured 2026-10-28: its evidence inventory held eight prose tokens and zero
Tier B tokens, so `_tier_gate` (>=1 Tier B hit) rejected every pair before the
score mattered. That is a library defect, not a property of PracticeA: the draft
described "confirm the exact Base64 output" and the engine had no token that
could ever represent "the response carried an encoding of a message".

The fix adds one body format, `encoded-text-blob`, detected by a callable
(`detect_body_formats` gained a `detector` hook for shapes that cannot be
written as fixed phrases). These tests pin the detector's precision, the
token's presence, and the fact that the draft now fires on a synthetic oracle
response — and still does not fire on a path alone.
"""

import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import playbook_engine as pe  # noqa: E402

PLAYBOOK_ID = "encoding-oracle-probe"


def finding(fid: int, path: str, *, formats=(), params=()) -> dict:
    """A stored capture the matcher can read (same shape the collector writes)."""
    return {
        "id": fid, "hostname": "127.0.0.1", "value": f"127.0.0.1{path}",
        "endpoint_path": path, "kind": "endpoint", "category": "CRYPST",
        "raw_json": json.dumps({"response": {"anon": {
            "status": 200, "formats": list(formats),
            "headers": {}, "params": list(params), "json_keys": [], "hints": {},
        }}}),
    }


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


class EncodedTextDetectorTests(unittest.TestCase):
    def test_an_encoded_message_is_detected(self):
        body = f"<div>Your token is: {_b64('attack at dawn, bring 3 markers')}</div>"
        self.assertIn("encoded-text-blob", pe.detect_body_formats(body))

    def test_an_inline_asset_is_not_an_encoded_message(self):
        # `data:image/png;base64,` is base64 that stands for BYTES. Every
        # modern page carries some; counting it would flag the whole web.
        payload = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(64))).decode()
        body = f'<img src="data:image/png;base64,{payload}">'
        self.assertNotIn("encoded-text-blob", pe.detect_body_formats(body))

    def test_a_digest_is_not_an_encoded_message(self):
        # A binary digest decodes to bytes, not to text.
        body = f"<p>checksum {base64.b64encode(bytes(range(48))).decode()}</p>"
        self.assertNotIn("encoded-text-blob", pe.detect_body_formats(body))

    def test_an_ordinary_page_is_not_an_encoded_message(self):
        body = "<html><body><h1>Sign in</h1><form></form></body></html>"
        self.assertNotIn("encoded-text-blob", pe.detect_body_formats(body))

    def test_the_detector_reads_raw_case(self):
        # `detect_body_formats` lowercases the body for phrase matching; base64
        # is case-sensitive, so decoding the lowercased copy would never pass
        # the printable-text test.
        body = f"<p>{_b64('Mixed Case Payload Text')}</p>"
        self.assertIn("encoded-text-blob", pe.detect_body_formats(body))


class EncodingOracleEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pbs = {pb.id: pb for pb in pe.load_playbooks()}

    def test_the_draft_now_carries_a_tier_b_token(self):
        pb = self.pbs[PLAYBOOK_ID]
        evidence = pe._playbook_evidence(pb)
        tier_b = {tok: cls for tok, (_w, cls) in evidence.items()
                  if cls in pe.TIER_B_CLASSES}
        self.assertIn("body:encoded-text-blob", tier_b)

    def test_a_synthetic_oracle_response_is_suggested(self):
        hit = finding(1, "/vulnerabilities/cryptography/",
                      formats=["encoded-text-blob"], params=["token"])
        hits = [s for s in pe.match_all(list(self.pbs.values()), [hit])
                if s.playbook_id == PLAYBOOK_ID]
        self.assertEqual(len(hits), 1, hits)

    def test_the_route_alone_does_not_suggest_it(self):
        # Precision guard: the module route names the class, but naming a
        # class is not observing it.
        decoy = finding(2, "/vulnerabilities/cryptography/")
        hits = [s for s in pe.match_all(list(self.pbs.values()), [decoy])
                if s.playbook_id == PLAYBOOK_ID]
        self.assertEqual(hits, [])

    def test_another_format_does_not_suggest_it(self):
        other = finding(3, "/vulnerabilities/cryptography/",
                        formats=["autoindex"])
        hits = [s for s in pe.match_all(list(self.pbs.values()), [other])
                if s.playbook_id == PLAYBOOK_ID]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
