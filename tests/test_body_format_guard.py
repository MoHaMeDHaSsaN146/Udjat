"""Response content-type / header guards for body-format evidence (2026-10-27).

A documentation page that QUOTES a sample response must not become proof that
the target served the service's own document. These tests pin:

  * the 14 CyberGym machine-document formats (and the pre-existing strong
    formats with the same exposure) require a non-HTML response;
  * the same formats also require a route that does not read as documentation
    or as a sample file, because a tutorial serves its quote as text/plain or
    application/json, which content-type alone cannot reject (2026-10-28);
  * an S3 listing additionally requires the service's own response headers;
  * HTML-native formats (phpinfo, autoindex, apache-status) are untouched;
  * a strong format named only by a draft id is recognised as evidence, so
    the strong-format floor can engage; a weak format named only by the id is
    not, because its markers are too broad to be identity evidence.
"""

import json
import unittest

from app import playbook_engine as pe


def _pb(indicator, context=None, *, steps=None, pid="t-guard", **over):
    data = {
        "id": pid,
        "category": "INFO",
        "trigger": {"indicator": indicator, "context": context},
        "technique": "test technique",
        "confidence": "low",
        "severity": "info",
        "source": "test",
    }
    if steps:
        data["steps"] = steps
    data.update(over)
    return pe.Playbook.model_validate(data)


def _finding(value, *, path=None, raw=None):
    return {"id": 1, "hostname": "example.test", "kind": "endpoint",
            "value": value, "endpoint_path": path or value,
            "category": "INFO",
            "raw_json": json.dumps(raw or {})}


def _response(formats, *, content_type="application/json", headers=None,
              final_url=None):
    block = {
        "status": 200,
        "content_type": content_type,
        "formats": formats,
        "json_keys": [],
        "forms": [],
        "params": [],
        "headers": headers if headers is not None else {
            "content-type": content_type},
    }
    if final_url:
        block["final_url"] = final_url
    return {"response": {"anon": block}}


class DocumentationCopyTests(unittest.TestCase):
    def test_html_page_quoting_an_openapi_spec_is_not_evidence(self):
        pb = _pb("https://host/v3/api-docs — OpenAPI specification",
                 steps=["Confirm when the body is an OpenAPI document with "
                        "paths."])
        finding = _finding(
            "example.test/docs/openapi-sample",
            raw=_response(["openapi-spec"], content_type="text/html"))
        self.assertEqual(pe.match_score(pb, finding), (0.0, []))

    def test_json_service_answer_is_still_evidence(self):
        pb = _pb("https://host/v3/api-docs — OpenAPI specification",
                 steps=["Confirm when the body is an OpenAPI document with "
                        "paths."])
        finding = _finding(
            "example.test/v3/api-docs",
            raw=_response(["openapi-spec"], content_type="application/json"))
        score, matched = pe.match_score(pb, finding)
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("openapi-spec (body format) [Tier B]", matched)

    def test_html_native_format_is_not_guarded(self):
        pb = _pb("https://host/phpinfo.php — phpinfo page", pid="phpinfo-page-exposed",
                 steps=["Confirm the page is the phpinfo table."])
        finding = _finding(
            "example.test/phpinfo.php",
            raw=_response(["phpinfo"], content_type="text/html"))
        score, matched = pe.match_score(pb, finding)
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("phpinfo (body format) [Tier B]", matched)


class S3ListingHeaderTests(unittest.TestCase):
    def setUp(self):
        self.pb = _pb("https://host/ — S3 bucket listing",
                      steps=["Confirm the body is a ListBucketResult."],
                      pid="s3-bucket-listing")

    def _score(self, content_type, headers):
        finding = _finding(
            "example.test/bucket/",
            raw=_response(["s3-listing"], content_type=content_type,
                          headers=headers))
        return pe.match_score(self.pb, finding)

    def test_pasted_xml_sample_without_service_headers_is_not_evidence(self):
        self.assertEqual(
            self._score("text/plain", {"content-type": "text/plain"}),
            (0.0, []))

    def test_aws_headers_keep_the_real_listing(self):
        score, matched = self._score(
            "application/xml",
            {"content-type": "application/xml", "server": "AmazonS3",
             "x-amz-request-id": "3F7A2C1B9E4D8A60"})
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("s3-listing (body format) [Tier B]", matched)

    def test_minio_header_keeps_a_compatible_listing(self):
        score, _ = self._score(
            "application/xml",
            {"content-type": "application/xml", "server": "MinIO"})
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)

    def test_guard_helpers(self):
        self.assertFalse(pe._format_evidence_allowed(
            "s3-listing", "text/xml", {"server": "nginx"}))
        self.assertTrue(pe._format_evidence_allowed(
            "s3-listing", "text/xml", {"x-amz-id-2": "abc"}))
        self.assertFalse(pe._format_evidence_allowed(
            "openapi-spec", "text/html; charset=utf-8", {}))
        self.assertTrue(pe._format_evidence_allowed(
            "openapi-spec", "application/json", {}))


class DocumentationRouteTests(unittest.TestCase):
    """The non-HTML half of the same defect (2026-10-28).

    A tutorial quoting a response is served as text/plain or application/json,
    which the content-type guard cannot reject. Measured false positives: a
    prometheus sample at /download/prometheus-sample.txt (0.468) and a
    graphql introspection sample at /tutorial/graphql-introspection.json
    (0.358 on three drafts).
    """

    def _score(self, pid, indicator, route, formats, content_type, headers=None):
        pb = _pb(indicator, steps=["Confirm the served document."], pid=pid)
        finding = _finding(route, raw=_response(formats,
                                               content_type=content_type,
                                               headers=headers))
        return pe.match_score(pb, finding)

    def test_plain_text_sample_file_is_not_evidence(self):
        self.assertEqual(
            self._score("prometheus-metrics-exposed",
                        "http://host/metrics — Prometheus exposition",
                        "example.test/download/prometheus-sample.txt",
                        ["prometheus"], "text/plain"),
            (0.0, []))

    def test_json_doc_page_is_not_evidence(self):
        self.assertEqual(
            self._score("graphql-introspection-exposure",
                        "https://host/graphql — introspection enabled",
                        "example.test/tutorial/graphql-introspection.json",
                        ["graphql-introspection"], "application/json"),
            (0.0, []))

    def test_the_real_service_route_keeps_firing(self):
        score, matched = self._score(
            "prometheus-metrics-exposed",
            "http://host/metrics — Prometheus exposition",
            "example.test/metrics", ["prometheus"], "text/plain")
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("prometheus (body format) [Tier B]", matched)

    def test_renamed_positive_under_download_is_kept(self):
        # The round-3 lab serves genuine positives from /download/asset-NN.bin,
        # so "download" must never be read as a documentation segment.
        score, _ = self._score(
            "r3-terraform-state-exposure",
            "https://host/terraform.tfstate — Terraform state file",
            "example.test/download/asset-02.bin", ["terraform-state"],
            "application/json")
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)

    def test_api_docs_file_route_is_not_a_docs_directory(self):
        score, _ = self._score(
            "opencode2-api-doc-exposure",
            "https://host/v3/api-docs — OpenAPI specification",
            "example.test/v3/api-docs", ["openapi-spec"],
            "application/json")
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)

    def test_query_string_is_not_read_as_a_route(self):
        # /redirect?next=https://example.org/ is a live open-redirect route, not
        # a documentation page; the guard may only read the path.
        self.assertFalse(pe._doc_copy_route(
            "/redirect?next=https://example.org/"))
        self.assertFalse(pe._doc_copy_route("/apiv1/list?file=sample.txt"))
        self.assertTrue(pe._doc_copy_route("/tutorial/graphql"))
        self.assertTrue(pe._doc_copy_route("/download/tfstate-sample.txt"))
        self.assertFalse(pe._doc_copy_route("/redirect?x=sample"))
        self.assertFalse(pe._doc_copy_route("/api/v1/items"))
        self.assertFalse(pe._doc_copy_route(""))

    def test_guard_accepts_a_path_argument(self):
        self.assertFalse(pe._format_evidence_allowed(
            "prometheus", "text/plain", {}, "/blog/metrics-guide"))
        self.assertTrue(pe._format_evidence_allowed(
            "prometheus", "text/plain", {}, "/metrics"))
        self.assertTrue(pe._format_evidence_allowed(
            "prometheus", "text/plain", {}))


class FormatIdentityTests(unittest.TestCase):
    def test_strong_id_only_format_is_in_the_evidence_inventory(self):
        # R2: elasticsearch-unauth-api names its format only in the id/steps
        # wording "cluster_name", never the product. The claimed format must
        # still be an evidence token, or the floor can never engage.
        pb = _pb("http://host:9200/", pid="elasticsearch-unauth-api",
                 steps=["Confirm the body mentions cluster_name and version."])
        self.assertIn("elasticsearch-root", pe._playbook_trigger_formats(pb))
        self.assertIn("elasticsearch-root", pe._playbook_body_formats(pb))

    def test_weak_id_only_format_is_not_identity_evidence(self):
        # The same width for a weak format would make every page that links
        # "tomcat manager" evidence; weak formats must be named in the text.
        pb = _pb("https://host/manager/html", pid="tomcat-manager-reachable",
                 steps=["Confirm the manager page returns a login form."])
        self.assertIn("tomcat-manager", pe._playbook_trigger_formats(pb))
        self.assertNotIn("tomcat-manager", pe._playbook_body_formats(pb))


if __name__ == "__main__":
    unittest.main()
