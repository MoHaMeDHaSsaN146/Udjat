"""G-9: a vendor banner names a product, not every product that vendor ships.

Measured on demo.example.test (2026-10-30): the tech finding
``Apache-Coyote/1.1`` produced five suggestions, four of them for products it
is not — Superset, httpd 2.4.49, Struts 2 and the httpd-only server-status
page. The banner names Tomcat (Coyote is Tomcat's connector); the matcher was
reading the vendor token ``apache`` as if it were product identity.

These tests pin the product table and the scope rule, and they keep the one
safe generic lead (``broad-server-banner-eol``) alive: when the banner has no
exact version, the queue should say "verify the banner", not guess a CVE.
"""

import json
import unittest

from app import playbook_engine as pe

WRONG_ON_COYOTE = {
    "cve-2023-27524-apache-superset-default-secret-key-session-si",
    "cve-2021-41773-apache-http-server-2-4-49-path-traversal",
    "cve-2017-5638-apache-struts-2-content-type-parser-expression",
    "opencode4-apache-server-status",
}


def _tech(value: str, fid: int = 1) -> dict:
    return {
        "id": fid,
        "hostname": "demo.example.test",
        "kind": "tech",
        "value": value,
        "endpoint_path": None,
        "category": "INFO",
        "raw_json": json.dumps({"software": value, "source": "banner-grab"}),
    }


class TechProductTable(unittest.TestCase):
    def test_coyote_is_tomcat(self):
        self.assertEqual(pe._tech_products("Apache-Coyote/1.1"), {"tomcat"})

    def test_versioned_apache_is_httpd(self):
        self.assertEqual(pe._tech_products("Apache/2.4.49"), {"httpd"})

    def test_apache_http_server_is_httpd(self):
        self.assertEqual(pe._tech_products("Apache HTTP Server 2.4.49"),
                         {"httpd"})

    def test_named_products(self):
        self.assertEqual(pe._tech_products("Apache Tomcat/9.0"), {"tomcat"})
        self.assertEqual(pe._tech_products("Apache Struts/2.5"), {"struts"})
        self.assertEqual(pe._tech_products("Apache Superset/2.0"),
                         {"superset"})

    def test_vendor_alone_names_no_product(self):
        self.assertEqual(pe._tech_products("Apache"), set())
        self.assertEqual(pe._tech_products("Apache build"), set())


class TechVersionIdentity(unittest.TestCase):
    """A version names the draft; it must survive the finding tokenizer.

    Measured 2026-11-25: ``Apache/2.4.49`` tokenized to ``apache``, ``2``,
    ``4``, ``49``; the 3-char floor dropped two of them and ``49`` matches
    nothing, so a 2.4.49 draft could never fire on the banner that proves it.
    """

    def test_version_survives_the_tokenizer_floor(self):
        tokens = pe._tech_identity_tokens(_tech("Apache/2.4.49"))
        self.assertIn("2.4.49", tokens, "dotted version must stay one token")
        self.assertIn("2-4-49", tokens, "id spelling must stay one token")
        self.assertIn("httpd", tokens)

    def test_multiword_declared_keyword_is_split_not_fatal(self):
        # A rejected keyword retires the whole file (the loader skips a schema
        # failure), so "path traversal" must become two tokens, not an error.
        playbook = pe.Playbook(
            id="unit-multiword-keyword", category="INFO",
            trigger={"indicator": "unit test indicator"},
            keywords=["path traversal"], steps=["one"],
        )
        self.assertIn("path", playbook.keywords)
        self.assertIn("traversal", playbook.keywords)


class TechProductScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.playbooks = list(pe.load_playbooks())

    def _ids(self, value: str) -> set[str]:
        finding = _tech(value)
        tech_map = {"demo.example.test": [value]}
        return {s.playbook_id
                for s in pe.match_all(self.playbooks, [finding], tech_map)}

    def test_coyote_banner_does_not_guess_other_products(self):
        ids = self._ids("Apache-Coyote/1.1")
        self.assertEqual(ids & WRONG_ON_COYOTE, set(),
                         f"vendor banner fired product drafts: "
                         f"{sorted(ids & WRONG_ON_COYOTE)}")
        # The safe generic lead is the whole point: no exact Tomcat version,
        # so the queue asks the operator to verify the banner.
        self.assertIn("broad-server-banner-eol", ids)

    def test_plain_apache_banner_is_generic_only(self):
        self.assertEqual(self._ids("Apache"), {"broad-server-banner-eol"})

    def test_httpd_banner_keeps_httpd_drafts(self):
        ids = self._ids("Apache/2.4.49")
        self.assertIn(
            "cve-2021-41773-apache-http-server-2-4-49-path-traversal", ids)
        self.assertIn("opencode4-apache-server-status", ids)
        self.assertNotIn(
            "cve-2023-27524-apache-superset-default-secret-key-session-si", ids)
        self.assertNotIn(
            "cve-2017-5638-apache-struts-2-content-type-parser-expression", ids)

    def test_struts_banner_keeps_struts_draft_only(self):
        ids = self._ids("Apache Struts/2.5")
        self.assertIn(
            "cve-2017-5638-apache-struts-2-content-type-parser-expression", ids)
        self.assertNotIn(
            "cve-2021-41773-apache-http-server-2-4-49-path-traversal", ids)
        self.assertNotIn(
            "cve-2023-27524-apache-superset-default-secret-key-session-si", ids)

    def test_superset_banner_keeps_superset_draft_only(self):
        ids = self._ids("Apache Superset/2.0")
        self.assertIn(
            "cve-2023-27524-apache-superset-default-secret-key-session-si", ids)
        self.assertNotIn(
            "cve-2021-41773-apache-http-server-2-4-49-path-traversal", ids)
        self.assertNotIn(
            "cve-2017-5638-apache-struts-2-content-type-parser-expression", ids)

    def test_product_specific_draft_cannot_use_vendor_token(self):
        superset = next(
            p for p in self.playbooks
            if p.id == "cve-2023-27524-apache-superset-default-secret-key-session-si")
        self.assertTrue(pe._tech_product_conflict(
            superset, "tech", _tech("Apache-Coyote/1.1")))
        self.assertFalse(pe._tech_product_conflict(
            superset, "tech", _tech("Apache Superset/2.0")))

    def test_generic_banner_draft_is_not_product_scoped(self):
        generic = next(p for p in self.playbooks
                       if p.id == "broad-server-banner-eol")
        self.assertFalse(pe._tech_product_conflict(
            generic, "tech", _tech("Apache-Coyote/1.1")))

    def test_guard_only_applies_to_tech_findings(self):
        superset = next(
            p for p in self.playbooks
            if p.id == "cve-2023-27524-apache-superset-default-secret-key-session-si")
        endpoint = {"id": 2, "hostname": "demo.example.test",
                    "kind": "endpoint",
                    "value": "demo.example.test/CVE-2023-27524",
                    "endpoint_path": "/CVE-2023-27524",
                    "category": "INFO", "raw_json": None}
        self.assertFalse(pe._tech_product_conflict(superset, "endpoint",
                                                   endpoint))


if __name__ == "__main__":
    unittest.main()
