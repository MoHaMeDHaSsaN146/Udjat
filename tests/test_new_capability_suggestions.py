"""A detector that never surfaces is dead code.

Each round-1 capability is turned into the finding row the collector writes
(kind=capability_candidate, capability name and evidence inside raw_json) and
scored against its playbook through the production matcher.  A zero score means
the operator would never see the technique, so the test treats it as a failure
even though the capability itself passed its own tests.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from app import playbook_engine as pe
from app.capabilities.base import Result
from app.collectors.capabilities import _findings

CASES = (
    ("http-methods-surface", "http_methods_surface_probe", "CONFIG",
     "The route speaks WebDAV",
     "OPTIONS /: status=207; allow=OPTIONS,GET,PROPFIND; dav=1", "/"),
    ("trace-method-enabled", "trace_method_probe", "CONFIG",
     "TRACE echoes the request back",
     "TRACE /: status=200; canary_echo=yes; body_bytes=90", "/"),
    ("csp-nonce-reuse", "csp_nonce_reuse_probe", "CONFIG",
     "The CSP nonce is identical in two responses",
     "GET /: statuses=(200, 200); nonce_1=stat…/header; nonce_2=stat…/header",
     "/"),
    ("path-relative-stylesheet-import", "prssi_probe", "CLIENT",
     "A stylesheet imports another sheet by a relative path",
     "GET /static/app.css: status=200; imports=1; relative=1",
     "/static/app.css"),
    ("cookie-prefix-rules", "cookie_prefix_probe", "CONFIG",
     "A security-prefixed cookie ignores its prefix rules",
     "GET /: status=200; set_cookie=2; prefixed=1; "
     "__Host-sid[domain,path,secure] breaks host-prefix-with-domain",
     "/"),
    ("host-header-reflection", "host_header_injection_probe", "CONFIG",
     "The application echoes a host header it was given",
     "GET /: baseline=200; canary=udjat-abc.invalid; Host=200; "
     "Host echoed in body",
     "/"),
    ("esi-surface", "esi_surface_probe", "CONFIG",
     "The response comes from an ESI-aware edge",
     "GET /: status=200; signals=2; surrogate-control: content=\"ESI/1.0\"",
     "/"),
    ("jwt-key-source", "jwt_key_source_probe", "CONFIG",
     "The issued JWT lets the client influence key resolution",
     "GET /: status=200; tokens=1; alg=rs256; token 1: jku claim",
     "/"),
    ("http-parameter-pollution", "hpp_probe", "INPVAL",
     "A repeated parameter is concatenated instead of resolved",
     "GET /search?q=<a> and ?q=<a>&q=<b>: statuses=(200, 200); "
     "repeated_reflects_a=True; repeated_reflects_b=True",
     "/search"),
)


class NewCapabilitySuggestionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.books = {book.id: book for book in
                     pe.load_playbooks(Path("playbooks"))}

    def rows(self, module, category, title, evidence, path):
        result = Result(module, category, "candidate", title, evidence,
                        url="http://t.test" + path, status=200,
                        raw={"param": "q"})
        return [vars(finding) for finding in _findings([result], "t.test")]

    def test_every_round_one_capability_matches_its_playbook(self):
        for playbook_id, module, category, title, evidence, path in CASES:
            with self.subTest(playbook=playbook_id):
                book = self.books.get(playbook_id)
                self.assertIsNotNone(book, f"missing playbook {playbook_id}")
                rows = self.rows(module, category, title, evidence, path)
                self.assertEqual(len(rows), 1)
                score, reasons = pe.match_score(book, rows[0])
                self.assertGreater(score, 0.0, reasons)

    def test_the_capability_name_is_the_evidence_anchor(self):
        rows = self.rows("prssi_probe", "CLIENT",
                         "A stylesheet imports another sheet by a relative path",
                         "GET /static/app.css: status=200; relative=1",
                         "/static/app.css")
        self.assertIn('"capability": "prssi_probe"', rows[0]["raw_json"])
        # The matcher turns the module name into a structural anchor, which is
        # what lets a playbook name a capability without the finding having to
        # spell the mechanism out in prose.
        self.assertIn("capabilityprssiprobe", pe._finding_evidence(rows[0]))


if __name__ == "__main__":
    unittest.main()
