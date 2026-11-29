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
    ("management-surface", "debug_surface_probe", "CONFIG",
     "Management surface reachable: DotNetNuke PersonaBar status",
     "/API/PersonaBar/GetStatus: status=200, matched='dnnversion', "
     "78 bytes; this endpoint exposes configuration, runtime state or "
     "profiling data that is not part of the app",
     "/API/PersonaBar/GetStatus"),
    ("xslt-injection", "xslt_injection_probe", "INPVAL",
     "The caller's XSLT is executed by the server",
     "parameter='sheet'; baseline=200; vendor=200 [libxslt]; "
     "system-property() reported the processor's own vendor",
     "/report"),
    ("xml-tag-injection", "xml_tag_injection_probe", "INPVAL",
     "A value reaches an XML document without escaping",
     "parameter='name'; baseline=200; lt=500 [SAXParseException]; "
     "element=200; the parser rejected the injected markup",
     "/export"),
    ("dbms-error-identification", "verbose_error_probe", "INFO",
     "A malformed request returns a stack trace",
     "/catalog/item: status=500, markers=['microsoft jet database engine', "
     "'data type mismatch in criteria expression'], dbms=msaccess, "
     "baseline_markers=[], bytes=117",
     "/catalog/item"),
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
