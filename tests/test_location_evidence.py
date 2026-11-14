"""`hdr:location` is stable evidence, not an admission signal (2026-10-28).

Measured on ginandjuice.shop: `/login` + one redirect header admitted
`opencode2-2fa-simple-bypass` at 0.4985 (margin +0.1485) on a shop with no
second factor anywhere, and the same suggestion vanished between two runs
because one capture stored an absolute Location and the next stored a relative
one. Two properties are pinned here:

1. the token exists for BOTH forms, so the same route yields the same evidence;
2. it cannot decide a match on its own — same precedent as `status` and
   `hdr:set-cookie` — while it still corroborates a real structural signal.
"""
import unittest

from app import playbook_engine as pe


def _finding(*, path="/login", raw=None, kind="endpoint", fid=1):
    return {"id": fid, "hostname": "shop.test", "kind": kind,
            "value": f"shop.test{path}", "endpoint_path": path,
            "category": "INFO",
            "raw_json": raw or '{"response": {"anon": {"status": 302, '
                               '"headers": {"location": "%s"}}}}' % path}


class LocationTokenTests(unittest.TestCase):
    def test_relative_location_is_promoted(self):
        toks = pe._response_tokens(_finding(path="/login"))
        self.assertIn("hdr:location", toks)
        self.assertEqual(toks["hdr:location"][1], "hdr")

    def test_absolute_location_is_promoted(self):
        raw = ('{"response": {"anon": {"status": 302, "headers": '
               '{"location": "https://shop.test/my-account"}}}}')
        toks = pe._response_tokens(_finding(path="/my-account", raw=raw))
        self.assertIn("hdr:location", toks)

    def test_location_does_not_leak_the_redirect_target_into_tokens(self):
        # The header value is navigation; only the header NAME is evidence.
        toks = pe._response_tokens(_finding(path="/login"))
        self.assertFalse([t for t in toks if "my-account" in t or "/login" in t])


class LocationIsNotAnAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.pbs = {p.id: p for p in pe.load_playbooks()}

    def test_2fa_playbook_no_longer_fires_on_a_plain_login_redirect(self):
        pb = self.pbs.get("opencode2-2fa-simple-bypass")
        self.assertIsNotNone(pb, "playbook removed from the library")
        score, matched = pe.match_score(pb, _finding(path="/login"))
        self.assertEqual((score, matched), (0.0, []),
                         "a redirect header alone must not admit a 2FA bypass")

    def test_2fa_playbook_no_longer_fires_on_my_account_redirect(self):
        pb = self.pbs["opencode2-2fa-simple-bypass"]
        score, _ = pe.match_score(pb, _finding(path="/my-account"))
        self.assertEqual(score, 0.0)

    def test_location_still_corroborates_a_real_structural_signal(self):
        pb = pe.Playbook.model_validate({
            "id": "t-location-corroborates",
            "category": "INFO",
            "trigger": {
                "indicator": "redirect Location header X-Frame-Options",
                "context": "the endpoint answers 302 with a Location header "
                           "and sets X-Frame-Options on the same response",
            },
            "technique": "test technique",
            "confidence": "low",
            "severity": "info",
            "source": "test",
            # A real structural signal (a named header) must be present for
            # the pair to be admitted; location only joins the citation.
            "steps": ["Read the Location header and the X-Frame-Options "
                      "header from the 302 response."],
        })
        raw = ('{"response": {"anon": {"status": 302, "headers": '
               '{"location": "/next", "x-frame-options": "SAMEORIGIN"}}}}')
        score, matched = pe.match_score(pb, _finding(path="/go", raw=raw))
        self.assertGreater(score, 0.0)
        self.assertTrue(any("location (header)" in m for m in matched), matched)
        self.assertTrue(any("x-frame-options" in m for m in matched), matched)

    def test_status_plus_location_is_still_not_enough(self):
        # Both are universal facts about a session-gated route: 302 + Location.
        raw = ('{"response": {"anon": {"status": 302, '
               '"headers": {"location": "/login"}}}}')
        pb = self.pbs["opencode2-2fa-simple-bypass"]
        score, _ = pe.match_score(pb, _finding(path="/login", raw=raw))
        self.assertEqual(score, 0.0)


if __name__ == "__main__":
    unittest.main()
