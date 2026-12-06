"""Phase 2 / REQUEST-002: cookie attribute evidence, and its measured FP class.

What the change does:

  * `cookie:<attr>` is a structural namespace (`structural_tokens`), a Tier-B
    class, and is emitted by `_response_tokens` from the per-cookie facts the
    capture already stores (name/samesite/secure/httponly; values never read).
  * `hdr:set-cookie` is NOT emitted. The capture redacts that header, so a
    draft anchored on it could never match real data -- and "this response set
    a cookie" is true of every login page on the internet.

What the PilotLab control then caught: `cookie:no-samesite` is a Tier-B token,
and `_tier_gate` admits a pair on ONE Tier-B hit, so the csrf playbook was
suggested on `/login/` with nothing else matching. The playbook's own technique
text already excluded a login form (it creates a session; it cannot be the
target of the token-less state-change it describes), so the rule is now in
`exclude`. Tests below pin both the mechanism and the exclusion.
"""

import json
import unittest

from app import playbook_engine as pe

CSRF = "csrf-detection-methodology-state-changing-endpoint-with-no-a"


def _finding(path: str, cookies, *, scheme="http", extra_headers=None,
             forms=None):
    entry = {
        "status": 200,
        "final_url": f"{scheme}://target.test{path}",
        "headers": dict(extra_headers or {}),
        "cookies": cookies,
        "forms": list(forms or ()),
    }
    return {
        "id": 1,
        "kind": "endpoint",
        "value": "target.test" + path,
        "endpoint_path": path,
        "raw_json": json.dumps({"response": {"anon": entry}}),
    }


def _suggested(finding):
    return {s.playbook_id for s in
            pe.match_all(list(pe.load_playbooks()), [finding])}


class CookieAttributeTokensTest(unittest.TestCase):
    def test_plain_http_does_not_claim_missing_secure(self):
        # On an http origin a non-Secure cookie is CORRECT: setting Secure would
        # make it undeliverable. Flagging it there would be a fabricated signal.
        toks = pe._cookie_attribute_tokens(
            [{"name": "PHPSESSID", "samesite": "", "secure": False,
              "httponly": True}], "http")
        self.assertEqual({"cookie:no-samesite"}, toks)

    def test_https_can_claim_missing_secure(self):
        toks = pe._cookie_attribute_tokens(
            [{"name": "PHPSESSID", "samesite": "", "secure": False,
              "httponly": True}], "https")
        self.assertEqual({"cookie:no-samesite", "cookie:no-secure"}, toks)

    def test_unknown_scheme_fails_closed(self):
        toks = pe._cookie_attribute_tokens(
            [{"samesite": "", "secure": False, "httponly": True}], "")
        self.assertNotIn("cookie:no-secure", toks)

    def test_samesite_none_insecure_is_its_own_token(self):
        toks = pe._cookie_attribute_tokens(
            [{"samesite": "none", "secure": False, "httponly": False}], "https")
        self.assertIn("cookie:samesite-none-insecure", toks)
        self.assertIn("cookie:no-httponly", toks)

    def test_a_well_configured_cookie_produces_nothing(self):
        self.assertEqual(set(), pe._cookie_attribute_tokens(
            [{"samesite": "strict", "secure": True, "httponly": True}], "https"))

    def test_junk_facts_are_ignored(self):
        self.assertEqual(set(), pe._cookie_attribute_tokens("nope", "http"))
        self.assertEqual(set(), pe._cookie_attribute_tokens([None, 3], "http"))

    def test_namespace_parses_from_playbook_text(self):
        toks = pe.structural_tokens(
            "cookie:no-samesite and cookie:NO-HTTPONLY were observed")
        self.assertEqual({"cookie:no-samesite", "cookie:no-httponly"}, set(toks))
        self.assertTrue(all(cls == "cookie" for cls in toks.values()))
        self.assertIn("cookie", pe.TIER_B_CLASSES)


class ResponseTokensTest(unittest.TestCase):
    def test_cookie_facts_reach_the_matcher(self):
        toks = pe._response_tokens(_finding(
            "/x", [{"samesite": "", "secure": False, "httponly": True}]))
        self.assertIn("cookie:no-samesite", toks)
        self.assertEqual("cookie", toks["cookie:no-samesite"][1])

    def test_redacted_set_cookie_header_is_never_promoted(self):
        # The header is redacted in the capture; even if it survived, the token
        # is a freebie and must not be emitted.
        toks = pe._response_tokens(_finding(
            "/x", [{"samesite": "strict", "secure": True, "httponly": True}],
            extra_headers={"set-cookie": "PHPSESSID=abc; HttpOnly; SameSite=Strict"}))
        self.assertNotIn("hdr:set-cookie", toks)


class CsrfReachabilityTest(unittest.TestCase):
    def test_csrf_route_is_suggested(self):
        # Round 6 added a second precondition: a draft about a state-changing
        # request needs a request. This route has a form and no anti-CSRF
        # field, which is the shape the draft describes.
        self.assertIn(CSRF, _suggested(_finding(
            "/vulnerabilities/csrf/",
            [{"name": "PHPSESSID", "samesite": "", "secure": False,
              "httponly": True}],
            forms=[{"action": "/vulnerabilities/csrf/", "method": "post",
                    "fields": [{"name": "password_new", "type": "password"},
                               {"name": "password_conf", "type": "password"}]}])))

    def test_a_route_with_no_form_is_not_a_state_change(self):
        # Measured on PracticeA at `impossible`: `test_credentials.php` was suggested
        # at 0.377 on nothing but the word "csrf" in its own path.
        self.assertNotIn(CSRF, _suggested(_finding(
            "/vulnerabilities/csrf/test_credentials.php",
            [{"name": "PHPSESSID", "samesite": "", "secure": False,
              "httponly": True}])))

    def test_a_visible_token_field_suppresses_the_draft(self):
        # Measured on PracticeA at `high`: the form carries `user_token`.
        self.assertNotIn(CSRF, _suggested(_finding(
            "/vulnerabilities/csrf/",
            [{"name": "PHPSESSID", "samesite": "", "secure": False,
              "httponly": True}],
            forms=[{"action": "/vulnerabilities/csrf/", "method": "post",
                    "fields": [{"name": "password_new", "type": "password"},
                               {"name": "user_token", "type": "hidden"}]}])))

    def test_login_page_is_excluded(self):
        # Measured false positive on PilotLab before `exclude: [/login]`.
        self.assertNotIn(CSRF, _suggested(_finding(
            "/login/",
            [{"name": "sid", "samesite": "", "secure": False, "httponly": False}])))

    def test_no_cookie_facts_means_no_suggestion(self):
        self.assertNotIn(CSRF, _suggested(_finding("/vulnerabilities/csrf/", [])))


if __name__ == "__main__":
    unittest.main()
