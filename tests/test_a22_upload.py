"""A-22: two-request file-upload probe (inert marker + fetch-back).

Acceptance under test: one multipart POST with an inert .html marker file
(never script content), then at most one fetch-back GET whose body must
carry the marker and a text/html content-type for a confirmation; the
check needs the second confirmation, is bounded at 2 requests, and
upload-shaped endpoint findings reach it through the scan-time bridge.
"""

import json
import unittest
import urllib.error
import urllib.parse
from unittest.mock import patch

from app import checks, db, playbook_engine, scan
from test_regressions import ProjectCase


class _UploadHTTP:
    def __init__(self, post_code=201, location="/uploads/", body_kind="location",
                 fetch_code=200, content_type="text/html", fetch_fail=False,
                 no_candidate=False, serve_marker=True):
        self.post_code = post_code
        self.location = location
        self.body_kind = body_kind
        self.fetch_code = fetch_code
        self.content_type = content_type
        self.fetch_fail = fetch_fail
        self.no_candidate = no_candidate
        self.serve_marker = serve_marker
        self.calls = []
        self.marker = None
        self.fname = None

    def __call__(self, method, url, **kwargs):
        self.calls.append((method, url))
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 201\n\n"))
        if method == "POST":
            body = kwargs.get("body") or b""
            import re
            m = re.search(rb'filename="([^"]+)"', body)
            self.fname = m.group(1).decode() if m else "unknown"
            self.marker = "udjat-upload-" + self.fname.split("-")[1].split(".")[0]
            if self.no_candidate:
                return (self.post_code, {}, "saved")
            if self.body_kind == "json":
                return (self.post_code, {},
                        json.dumps({"path": "/uploads/" + self.fname}))
            return (self.post_code, {"location": self.location + self.fname}, "")
        if self.fetch_fail:
            raise urllib.error.URLError("boom")
        served = (f"<p>{self.marker}</p>"
                  if self.fetch_code == 200 and self.serve_marker else "")
        return (self.fetch_code, {"content-type": self.content_type}, served)


class UploadProbeTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/upload",
                "category": "INFO", "kind": "endpoint",
                "value": "example.test/upload",
                "raw_json": json.dumps({"url": "http://example.test/upload"}),
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs or {"url": "http://example.test/upload",
                            "confirm": "on"}
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_upload_probe(self._finding(), inputs,
                                             self.project)

    def test_stored_html_upload_confirms_in_two_requests(self):
        fake = _UploadHTTP()
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual([m for m, _ in fake.calls], ["POST", "GET"])
        self.assertIn("text/html", result.summary)
        self.assertIn("no script was ever sent", result.summary)
        self.assertIn("fetch_source=location", result.evidence)
        self.assertNotIn("<script", str(fake.calls).lower())

    def test_json_body_candidate_is_used(self):
        fake = _UploadHTTP(body_kind="json")
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 2)
        self.assertIn("fetch_source=json", result.evidence)

    def test_wrong_content_type_is_not_found(self):
        fake = _UploadHTTP(content_type="text/plain")
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("not served as text/html", result.summary)

    def test_access_denied_upload_is_inconclusive_after_one_request(self):
        fake = _UploadHTTP(post_code=403, no_candidate=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("access", result.summary)

    def test_accepted_without_candidate_is_inconclusive(self):
        fake = _UploadHTTP(no_candidate=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("fetch_url", result.summary)
        self.assertEqual(len(fake.calls), 1)

    def test_operator_fetch_url_override(self):
        fake = _UploadHTTP(no_candidate=True)
        result = self._run(fake, inputs={
            "url": "http://example.test/upload", "confirm": "on",
            "fetch_url": "http://example.test/files/udjat-x.html"})
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(fake.calls[1][1], "http://example.test/files/udjat-x.html")
        self.assertIn("fetch_source=operator", result.evidence)

    def test_fetch_back_failure_is_inconclusive(self):
        fake = _UploadHTTP(fetch_fail=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_marker_at_the_derived_url_is_inconclusive(self):
        # The safe upload may have succeeded and the guessed fetch URL may be
        # wrong. That is not a clean negative; the operator needs the exact
        # stored URL before the class can be decided.
        fake = _UploadHTTP(serve_marker=False)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("fetch_url", result.summary)

    def test_confirm_is_mandatory(self):
        fake = _UploadHTTP()
        result = self._run(fake, inputs={"url": "http://example.test/upload"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("second confirmation", result.summary)
        self.assertEqual(fake.calls, [])

    def test_scope_registry_and_whitelist(self):
        fake = _UploadHTTP()
        result = self._run(fake, inputs={"url": "http://foreign.test/upload",
                                         "confirm": "on"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)
        self.assertTrue(checks.is_automated("file-upload-probe"))
        self.assertTrue(checks.needs_second_confirmation("file-upload-probe"))
        fields = {f.name: f for f in checks.needs_input("file-upload-probe")}
        self.assertTrue(fields["confirm"].required)
        self.assertEqual(fields["field"].default, "file")
        err = checks._validate_inputs("file-upload-probe",
                                      {"url": "http://example.test/upload"})
        self.assertIn("confirmation", err or "")
        self.assertIsNone(checks._validate_inputs(
            "file-upload-probe",
            {"url": "http://example.test/upload", "confirm": "on"}))
        ids = {pb.id for pb in playbook_engine.load_playbooks()}
        self.assertIn("file-upload-probe", ids)

    def test_prefill_from_endpoint_finding(self):
        filled = {f.name: f for f in checks.prefill_fields(
            {"hostname": "example.test", "endpoint_path": "/upload",
             "raw_json": json.dumps({"host": "example.test",
                                     "path": "/upload"})},
            checks.needs_input("file-upload-probe"))}
        self.assertEqual(filled["url"].default,
                         "https://example.test/upload")


class UploadBridgeTests(ProjectCase):
    def _seed(self, path):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        db.add_finding(self.project.db_path, scan_id, host_id, None, "INFO",
                       "endpoint", f"example.test{path}",
                       json.dumps({"host": "example.test", "path": path}))
        return scan_id

    def _matches(self):
        return [m for m in db.list_matches(self.project.db_path)
                if m["playbook_id"] == "file-upload-probe"]

    def test_upload_shaped_endpoint_reaches_the_playbook(self):
        scan_id = self._seed("/account/avatar")
        n = scan._bridge_upload_paths(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 1)
        rows = self._matches()
        self.assertEqual(rows[0]["status"], "suggested")
        self.assertIn("upload-shaped", rows[0]["result"])

    def test_non_upload_path_is_ignored(self):
        scan_id = self._seed("/blog/post-1")
        self.assertEqual(scan._bridge_upload_paths(self.project, scan_id,
                                                   playbook_engine), 0)
        self.assertEqual(self._matches(), [])

    def test_query_parameter_names_are_not_upload_paths(self):
        # /download?file=notes.txt is a download link; the word `file` lives in
        # the query, so it must not queue an upload probe.
        scan_id = self._seed("/download?file=notes.txt")
        self.assertEqual(scan._bridge_upload_paths(self.project, scan_id,
                                                   playbook_engine), 0)
        self.assertEqual(self._matches(), [])

    def test_the_route_named_by_the_word_still_counts(self):
        for path in ("/files", "/image", "/upload.php", "/account/avatar",
                     "/attachments/9"):
            scan_id = self._seed(path)
            self.assertEqual(scan._bridge_upload_paths(self.project, scan_id,
                                                       playbook_engine), 1, path)
            self.assertIn("example.test" + path,
                          [r["finding_value"] for r in self._matches()])

    def test_static_asset_file_is_not_an_upload_surface(self):
        # Measured on ginandjuice (2026-10-26): the word `image` in
        # /image/scanme/blog/posts/1.jpg queued a file-upload probe against a
        # plain JPEG GET. A URL whose last segment names a static asset is a
        # read surface.
        for path in ("/image/scanme/blog/posts/1.jpg", "/files/report.pdf",
                     "/photo/hero.webp", "/static/logo.svg",
                     "/image/scanme/blog/posts/saved", "/files/report",
                     "/resources/images/avatar.svg"):
            scan_id = self._seed(path)
            self.assertEqual(scan._bridge_upload_paths(self.project, scan_id,
                                                       playbook_engine), 0, path)
            self.assertEqual(self._matches(), [], path)

    def test_upload_verb_keeps_a_file_named_path(self):
        # An explicit upload verb is structural evidence; a served filename
        # after it does not cancel it (e.g. an avatar upload responding with
        # the stored /uploads/1.jpg).
        scan_id = self._seed("/uploads/1.jpg")
        self.assertEqual(scan._bridge_upload_paths(self.project, scan_id,
                                                   playbook_engine), 1)


if __name__ == "__main__":
    unittest.main()
