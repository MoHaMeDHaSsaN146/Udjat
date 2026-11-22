"""OAuth authorize review: missing state/PKCE, implicit flow, bad redirects."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import oauth_request_review_probe as module
from app.capabilities.base import Context

CLEAN = ("https://idp.example/authorize?client_id=app&response_type=code"
         "&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid"
         "&state=abc&code_challenge=xyz&code_challenge_method=S256")


def run_with(url: str):
    ctx = Context("http://127.0.0.1:9",
                  profile={"objects": {"oauth_authorize_url": url}},
                  opener=urllib.request.urlopen)
    return module.run(ctx)[0]


class OAuthRequestReviewTests(unittest.TestCase):
    def test_a_bound_request_is_negative(self):
        self.assertEqual(run_with(CLEAN).verdict, "negative")

    def test_missing_state_and_pkce_are_reported(self):
        result = run_with("https://idp.example/authorize?response_type=code"
                          "&redirect_uri=https%3A%2F%2Fapp.example%2Fcb")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("no state", result.evidence)
        self.assertIn("without PKCE", result.evidence)

    def test_an_implicit_flow_is_reported(self):
        result = run_with("https://idp.example/authorize?response_type=token"
                          "&redirect_uri=https%3A%2F%2Fapp.example%2Fcb"
                          "&state=abc")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("implicit", result.evidence)

    def test_a_plaintext_redirect_with_userinfo_is_reported(self):
        result = run_with("https://idp.example/authorize?response_type=code"
                          "&redirect_uri=http%3A%2F%2Fevil%40app.example%2Fcb"
                          "&state=abc&code_challenge=xyz")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("userinfo", result.evidence)

    def test_no_url_is_blocked(self):
        ctx = Context("http://127.0.0.1:9", opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
