"""G-17: a draft whose claim is ABSENCE must be able to observe absence.

Measured on testaspnet.vulnweb.com 2026-10-30: `login.aspx` returned 2xx HTML
with neither X-Frame-Options nor CSP, and a cross-origin iframe rendered it —
a real, browser-confirmed clickjacking. The tool could not say so: the draft's
only structural tokens were the PRESENCE ones (`hdr:x-frame-options`, mined
from the prose that names the header), so `_tier_gate` could only be satisfied
by the header that FALSIFIES the claim, and `_contradicted_by_capture`
suppressed exactly that case. The pair was unsatisfiable in both directions.

The fix is a declared `absent_headers` list plus an `hdr-absent:<name>` token
emitted from the header dict the server actually sent. These tests pin the
claim, the token, and the three cases where absence must NOT be claimed.
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import playbook_engine as pe  # noqa: E402

CJ = "clickjacking-frame-protection-missing"


FORM = [{"action": "/login.aspx", "method": "post",
         "fields": [{"name": "tbUsername", "type": "text"},
                    {"name": "tbPassword", "type": "password"}]}]


def finding(fid: int, *, status=200, content_type="text/html; charset=utf-8",
            headers=None, path="/login.aspx", forms=None) -> dict:
    return {
        "id": fid, "hostname": "target.test", "kind": "endpoint",
        "value": "target.test" + path, "endpoint_path": path,
        "raw_json": json.dumps({"response": {"anon": {
            "status": status,
            "content_type": content_type,
            "final_url": "http://target.test" + path,
            "headers": dict(headers or {}),
            "cookies": [],
            "forms": list(FORM if forms is None else forms),
        }}}),
    }


class AbsenceTokenTests(unittest.TestCase):
    def test_both_missing_headers_are_emitted(self):
        toks = pe._response_tokens(finding(1))
        self.assertIn("hdr-absent:x-frame-options", toks)
        self.assertIn("hdr-absent:content-security-policy", toks)
        self.assertEqual(toks["hdr-absent:x-frame-options"][1], "hdr-absent")

    def test_a_present_header_is_not_reported_absent(self):
        toks = pe._response_tokens(finding(2, headers={
            "x-frame-options": "DENY", "content-security-policy": "default-src 'self'"}))
        self.assertNotIn("hdr-absent:x-frame-options", toks)
        self.assertNotIn("hdr-absent:content-security-policy", toks)
        self.assertIn("hdr:x-frame-options", toks)

    def test_a_non_html_response_claims_no_absence(self):
        # "No HSTS on a PNG" is not a finding. Absence only means something for
        # a document a browser will frame.
        toks = pe._response_tokens(finding(3, content_type="application/json"))
        self.assertEqual([t for t in toks if t.startswith("hdr-absent:")], [])

    def test_an_error_page_claims_no_absence(self):
        toks = pe._response_tokens(finding(4, status=404))
        self.assertEqual([t for t in toks if t.startswith("hdr-absent:")], [])

    def test_a_page_with_no_action_claims_no_absence(self):
        # Clickjacking hijacks an ACTION. A frameable page with nothing to
        # submit has no victim action — measured as an FP on a docs page, a
        # guide page and a landing page that only links a service.
        toks = pe._response_tokens(finding(5, forms=[]))
        self.assertEqual([t for t in toks if t.startswith("hdr-absent:")], [])

    def test_a_form_of_hidden_fields_only_is_not_an_action(self):
        # ASP.NET postback scaffolding (__VIEWSTATE, __EVENTVALIDATION) is a
        # form but not an action: measured on /about.aspx and /default.aspx.
        postback = [{"action": "/about.aspx", "method": "post", "fields": [
            {"name": "__VIEWSTATE", "type": "hidden"},
            {"name": "__EVENTVALIDATION", "type": "hidden"}]}]
        toks = pe._response_tokens(finding(6, forms=postback))
        self.assertEqual([t for t in toks if t.startswith("hdr-absent:")], [])


class ClickjackingReachabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pbs = {pb.id: pb for pb in pe.load_playbooks()}

    def suggested(self, fid, **kw):
        return {s.playbook_id for s in
                pe.match_all(list(self.pbs.values()), [finding(fid, **kw)])}

    def test_a_frameable_page_is_suggested(self):
        self.assertIn(CJ, self.suggested(10))

    def test_a_protected_page_is_not_suggested(self):
        self.assertNotIn(CJ, self.suggested(
            11, headers={"x-frame-options": "DENY"}))

    def test_csp_frame_ancestors_is_not_claimed_frameable(self):
        # The protection that matters is the DIRECTIVE, not the header: a page
        # that sends `frame-ancestors 'none'` cannot be framed even with no
        # X-Frame-Options. `_contradicted_by_capture` owns this rule.
        self.assertNotIn(CJ, self.suggested(
            12, headers={"content-security-policy": "frame-ancestors 'none'"}))

    def test_csp_without_frame_ancestors_is_still_frameable(self):
        # ...and the converse: a CSP that never mentions frame-ancestors does
        # not stop framing, so the page is still claimable. Asserting the
        # opposite would hide a real clickjacking behind "a CSP exists".
        self.assertIn(CJ, self.suggested(
            13, headers={"content-security-policy": "default-src 'self'"}))

    def test_the_draft_declares_the_claim(self):
        pb = self.pbs[CJ]
        self.assertEqual(pb.absent_headers,
                         ["x-frame-options", "content-security-policy"])
        ev = pe._playbook_evidence(pb)
        self.assertIn("hdr-absent:x-frame-options", ev)
        self.assertEqual(ev["hdr-absent:x-frame-options"][1], "hdr-absent")


if __name__ == "__main__":
    unittest.main()


class RequiredHeaderTests(unittest.TestCase):
    """G-12: a claim about a SPECIFIC header must not be admitted by the
    product word. Measured on testaspnet.vulnweb.com 2026-10-30:
    `opencode4-x-aspnetmvc-version-disclosure` fired on a tech row while
    X-AspNetMvc-Version was absent from every response."""

    def _draft(self, **kw):
        return pe.Playbook(id="t", category="CONFIG", technique="x",
                           trigger=pe.Trigger(indicator="x", context="y"), **kw)

    def test_the_header_is_a_hard_gate(self):
        pb = self._draft(required_headers=["x-aspnetmvc-version"])
        score, _ = pe._score_with(pb, "tech", "", [], [], set(), set(),
                                  evidence={"tech:asp.net": 1.0})
        self.assertEqual(score, 0.0)

    def test_the_gate_is_the_only_difference(self):
        # Same evidence, same inventory, one draft declares the requirement and
        # one does not: the difference must be the gate, not the scoring.
        ev = {"tech:asp.net": 1.0, "hdr:content-type": 1.0}
        gated = self._draft(required_headers=["x-aspnetmvc-version"])
        control = self._draft()
        gated_score, _ = pe._score_with(gated, "tech", "", [], [], set(), set(),
                                        evidence=ev)
        control_score, _ = pe._score_with(control, "tech", "", [], [], set(),
                                          set(), evidence=ev)
        self.assertEqual(gated_score, 0.0)
        self.assertGreaterEqual(control_score, 0.0)
        # and with the header present the gate no longer blocks anything
        ev2 = dict(ev, **{"hdr:x-aspnetmvc-version": 1.0})
        gated_score2, _ = pe._score_with(gated, "tech", "", [], [], set(), set(),
                                         evidence=ev2)
        self.assertEqual(gated_score2, control_score)

    def test_the_mvc_draft_stays_quiet_on_a_banner_only_finding(self):
        pbs = {pb.id: pb for pb in pe.load_playbooks()}
        mvc = pbs["opencode4-x-aspnetmvc-version-disclosure"]
        self.assertEqual(mvc.required_headers, ["x-aspnetmvc-version"])
        banner = {
            "id": 1, "kind": "tech", "value": "ASP.NET",
            "hostname": "target.test", "tech": ["ASP.NET"],
            "raw_json": json.dumps({"tech": ["ASP.NET"]}),
        }
        self.assertNotIn(mvc.id, {s.playbook_id for s in
                                  pe.match_all(list(pbs.values()), [banner])})
