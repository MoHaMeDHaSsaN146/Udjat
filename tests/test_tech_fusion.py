"""Multi-source technology facts: one product per host, best version wins.

The collectors legitimately report the same product several times (banner,
httpx -td, whatweb, a versioned asset). Before this layer, the watchlist
copied every row, so searchsploit could be asked about "nginx" while another
row already knew "nginx 1.24.0". These tests pin the merge, the conflict rule
and the version parsing that feeds it.
"""

import unittest

from app import db, normalize, tech_fusion
from app.collectors import tech_fingerprint
from app.watchlist import store
from test_regressions import ProjectCase


class SoftwareVersionTests(unittest.TestCase):
    def test_server_header_prefix_and_version(self):
        self.assertEqual(normalize.software_version("server-header: nginx/1.24.0"),
                         ("nginx", "1.24.0"))

    def test_os_suffix_is_not_part_of_the_version(self):
        self.assertEqual(normalize.software_version("Apache/2.4.57 (Ubuntu)"),
                         ("Apache", "2.4.57"))

    def test_trailing_punctuation_is_removed(self):
        self.assertEqual(normalize.software_version("nginx/1.24.0;"),
                         ("nginx", "1.24.0"))
        self.assertEqual(normalize.software_version("PHP 8.2.29,"),
                         ("PHP", "8.2.29"))

    def test_v_prefix(self):
        self.assertEqual(normalize.software_version("jQuery v3.7.1"),
                         ("jQuery", "3.7.1"))

    def test_a_second_word_is_not_a_version(self):
        self.assertEqual(normalize.software_version("Microsoft SQL Server"),
                         ("Microsoft SQL Server", None))
        self.assertEqual(normalize.software_version("Google"),
                         ("Google", None))

    def test_asp_net_dotted_name_keeps_its_version(self):
        self.assertEqual(normalize.software_version("ASP.NET 4.0.30319.42000"),
                         ("ASP.NET", "4.0.30319.42000"))


class FusionTests(unittest.TestCase):
    def test_version_from_a_direct_source_fills_a_catalogue_hit(self):
        fused = tech_fusion.fuse_rows([
            {"host": "a.test", "software_name": "nginx",
             "detection_source": "httpx-td"},
            {"host": "a.test", "software_name": "nginx/1.24.0",
             "detection_source": "banner-grab"},
        ])
        self.assertEqual(len(fused), 1)
        self.assertEqual(fused[0]["version"], "1.24.0")
        self.assertEqual(fused[0]["sources"], ["banner-grab", "httpx-td"])
        self.assertEqual(fused[0]["confidence"], tech_fusion.TWO_ENGINES)
        self.assertFalse(fused[0]["conflict"])

    def test_trailing_zero_is_specificity_not_a_conflict(self):
        fused = tech_fusion.fuse_rows([
            {"host": "a.test", "software_name": "nginx 1.24.0",
             "detection_source": "banner-grab"},
            {"host": "a.test", "software_name": "nginx", "version": "1.24",
             "detection_source": "whatweb"},
        ])
        self.assertEqual(len(fused), 1)
        self.assertFalse(fused[0]["conflict"])
        self.assertEqual(fused[0]["version"], "1.24.0")

    def test_two_real_versions_conflict_and_cannot_pin(self):
        fused = tech_fusion.fuse_rows([
            {"host": "a.test", "software_name": "nginx/1.25.1",
             "detection_source": "banner-grab"},
            {"host": "a.test", "software_name": "nginx 1.24.0",
             "detection_source": "whatweb"},
        ])
        self.assertEqual(len(fused), 1)
        self.assertTrue(fused[0]["conflict"])
        self.assertEqual(fused[0]["version"], "1.25.1")
        self.assertEqual(fused[0]["confidence"], tech_fusion.QUALITATIVE)
        self.assertLess(fused[0]["confidence"], 0.85)

    def test_aliases_merge_but_different_products_do_not(self):
        fused = tech_fusion.fuse_rows([
            {"host": "a.test", "software_name": "Microsoft-IIS/10.0",
             "detection_source": "banner-grab"},
            {"host": "a.test", "software_name": "IIS",
             "detection_source": "whatweb"},
            {"host": "a.test", "software_name": "jQuery 3.7.1",
             "detection_source": "asset-version"},
            {"host": "a.test", "software_name": "jQuery UI 1.13.2",
             "detection_source": "asset-version"},
        ])
        by_product = {row["product"]: row for row in fused}
        self.assertEqual(by_product["iis"]["version"], "10.0")
        self.assertEqual(by_product["iis"]["software"], "IIS")
        self.assertIn("jquery", by_product)
        self.assertIn("jquery ui", by_product)

    def test_hosts_are_never_merged(self):
        fused = tech_fusion.fuse_rows([
            {"host": "a.test", "software_name": "nginx 1.24.0",
             "detection_source": "banner-grab"},
            {"host": "b.test", "software_name": "nginx 1.24.0",
             "detection_source": "banner-grab"},
        ])
        self.assertEqual(len(fused), 2)

    def test_one_engine_twice_is_not_independence(self):
        fused = tech_fusion.fuse_rows([
            {"host": "a.test", "software_name": "jQuery 3.7.1",
             "detection_source": "asset-version"},
            {"host": "a.test", "software_name": "jQuery",
             "detection_source": "asset-version"},
        ])
        self.assertEqual(fused[0]["confidence"], tech_fusion.QUALITATIVE)

    def test_weak_sources_stay_weak(self):
        fused = tech_fusion.fuse_rows([
            {"host": "a.test", "software_name": "Acme Gateway",
             "detection_source": "banner-grab"},
        ])
        self.assertEqual(fused[0]["confidence"], tech_fusion.WEAK)

    def test_evidence_names_every_source(self):
        fused = tech_fusion.fuse_rows([
            {"host": "a.test", "software_name": "nginx",
             "detection_source": "httpx-td"},
            {"host": "a.test", "software_name": "nginx/1.24.0",
             "detection_source": "banner-grab"},
        ])
        self.assertIn("httpx-td", fused[0]["evidence"])
        self.assertIn("banner-grab", fused[0]["evidence"])


class MarkupExtractionTests(unittest.TestCase):
    def test_meta_generator_wordpress_version(self):
        findings = tech_fingerprint._generator_findings(
            "a.test", '<meta name="generator" content="WordPress 6.4.2">')
        self.assertEqual([f.value for f in findings], ["WordPress 6.4.2"])
        self.assertIn('"meta-generator"', findings[0].raw_json)

    def test_meta_generator_attribute_order_does_not_matter(self):
        findings = tech_fingerprint._generator_findings(
            "a.test", "<meta content='Drupal 10 (https://www.drupal.org)' "
                     "name='generator'>")
        self.assertEqual([f.value for f in findings], ["Drupal 10"])

    def test_typo3_cms_generator(self):
        findings = tech_fingerprint._generator_findings(
            "a.test", '<meta name="generator" content="TYPO3 CMS 12.4.7">')
        self.assertEqual([f.value for f in findings], ["TYPO3 12.4.7"])

    def test_ng_version_and_versioned_assets(self):
        body = ('<app-root ng-version="17.0.0"></app-root>'
                '<script src="/assets/jquery-3.7.1.min.js"></script>'
                '<link href="/static/bootstrap.min.css?v=5.3.2">'
                '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
                '<script src="/wp-includes/js/wp-emoji-release.min.js?ver=6.4.2"></script>')
        values = {f.value for f in tech_fingerprint._asset_findings("a.test", body)}
        self.assertIn("Angular 17.0.0", values)
        self.assertIn("jQuery 3.7.1", values)
        self.assertIn("Bootstrap 5.3.2", values)
        self.assertIn("WordPress 6.4.2", values)
        self.assertNotIn("WordPress 3.7.1", values)

    def test_cookie_signatures_keep_every_set_cookie(self):
        findings = tech_fingerprint._cookie_findings(
            "a.test", ["PHPSESSID=abc; Path=/; HttpOnly",
                       "SSESS0123=xyz; Path=/",
                       "_shopify_s=token; Path=/"])
        self.assertEqual({f.value for f in findings},
                         {"PHP", "Drupal", "Shopify"})

    def test_waf_and_cdn_cookies_are_not_tech_products(self):
        self.assertEqual(
            tech_fingerprint._cookie_findings(
                "a.test", ["cf_clearance=token", "BIGipServerpool=1"]), [])

    def test_generic_session_name_is_not_a_framework_claim(self):
        self.assertEqual(
            tech_fingerprint._cookie_findings("a.test", ["sessionid=abc"]), [])

    def test_header_signatures(self):
        values = {f.value for f in tech_fingerprint._header_signature_findings(
            "a.test", {"x-generator": "WordPress 6.4.2",
                       "x-joomla-version": "4.3.2",
                       "x-magento-vary": "abc",
                       "x-shopify-stage": "production"})}
        self.assertIn("WordPress 6.4.2", values)
        self.assertIn("Joomla 4.3.2", values)
        self.assertIn("Magento", values)
        self.assertIn("Shopify", values)

    def test_waf_and_cdn_headers_stay_with_their_own_stage(self):
        self.assertEqual(
            tech_fingerprint._header_signature_findings(
                "a.test", {"x-sucuri-id": "training-lab",
                           "x-amz-cf-id": "abc",
                           "x-served-by": "cache-fra123"}),
            [])


class WhatwebParserTests(unittest.TestCase):
    def test_plugin_versions_and_noise(self):
        values = []
        for name, detail in {
            "WordPress": {"version": ["6.4.2"]},
            "Apache": {"version": ["2.4.57"]},
            "PHP": {"version": ["8.2.29"]},
            "Title": {"string": ["Welcome"]},
            "Country": {"string": ["RESERVED"]},
            "HTTPServer": {"string": ["SimpleHTTP/0.6 Python/3.14.7"]},
        }.items():
            values.extend(tech_fingerprint._whatweb_plugin_value(name, detail))
        self.assertIn("WordPress 6.4.2", values)
        self.assertIn("Apache 2.4.57", values)
        self.assertIn("PHP 8.2.29", values)
        self.assertIn("SimpleHTTP 0.6", values)
        self.assertNotIn("Title", values)
        self.assertNotIn("Country", values)


class WatchlistFusionTests(ProjectCase):
    def test_the_watchlist_gets_one_versioned_row(self):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id, is_root=True,
                                 status="alive")
        db.add_tech(self.project.db_path, host_id, "nginx", None, "httpx-td")
        db.add_tech(self.project.db_path, host_id, "nginx/1.24.0", None,
                    "banner-grab")
        watch_db = self.root / "watchlist.db"
        store.init_db(watch_db)
        n = store.upsert_project_tech("fixture", self.project.db_path,
                                      db_path=watch_db)
        rows = store.list_tech(watch_db)
        self.assertEqual(n, 1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["software_name"], "nginx")
        self.assertEqual(rows[0]["version"], "1.24.0")


if __name__ == "__main__":
    unittest.main()
