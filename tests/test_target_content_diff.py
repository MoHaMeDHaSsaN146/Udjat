"""The anon/auth comparison keeps a small content shape, never the body."""

from __future__ import annotations

import json
import unittest

from app import crawl_modes, db
from test_regressions import ProjectCase


PAGE = b"""<html><title>Public</title>
<a href=\"/a\">A</a><a href=\"/b\">B</a>
<script src=\"/app.js\"></script>
<form action=\"/login\" method=\"post\"><input name=\"user\"></form>
</html>"""


class ContentSummaryTests(unittest.TestCase):
    def test_summary_keeps_paths_and_names_not_values(self):
        forms = [{"action": "/login", "action_path": "/login",
                  "method": "post", "fields": [{"name": "user", "type": "text"}]}]
        summary = crawl_modes.content_summary(
            PAGE, "https://app.example.test/", {"set-cookie": "[redacted]"},
            forms, ["q"], "Public", "text/html")
        self.assertEqual(summary["title"], "Public")
        self.assertIn("/a", summary["links"])
        self.assertIn("/app.js", summary["scripts"])
        self.assertIn("POST /login", summary["forms"])
        self.assertIn("user:text", summary["fields"])
        self.assertNotIn("set-cookie", summary["headers"])
        self.assertNotIn("secret", json.dumps(summary))

    def test_diff_reports_new_content_but_never_header_values(self):
        left = {"content_summary": {
            "title": "Public", "links": ["/a"], "scripts": [],
            "forms": [], "fields": [], "headers": ["server"],
            "json_keys": [], "length": 10, "text_length": 10}}
        right = {"content_summary": {
            "title": "Dashboard", "links": ["/a", "/private"],
            "scripts": ["/app.js"], "forms": ["POST /admin"],
            "fields": ["role:text"], "headers": ["server", "x-user"],
            "json_keys": ["role"], "length": 20, "text_length": 20}}
        diff = crawl_modes.compare_content(left, right)
        self.assertTrue(diff["available"])
        self.assertTrue(diff["content_changed"])
        self.assertIn("/private", diff["added_links"])
        self.assertIn("POST /admin", diff["added_forms"])
        self.assertIn("x-user", diff["added_headers"])
        self.assertNotIn("secret", json.dumps(diff))


class ContentPersistenceTests(ProjectCase):
    def test_content_diff_is_persisted_and_parsed(self):
        scan_id = db.create_scan(self.project.db_path)
        rows = [{
            "host": "app.example.test", "path": "/x",
            "url": "https://app.example.test/x", "classification": "same",
            "anon": {"content_summary": {"title": "Public", "links": ["/a"]}},
            "auth": {"content_summary": {"title": "Public", "links": ["/a", "/b"]}},
            "content_diff": {"available": True, "content_changed": True,
                             "added_links": ["/b"]},
            "session_name": "alice", "role": "user",
        }]
        crawl_modes.record(self.project, scan_id, rows, self.root)
        stored = db.list_crawl_modes(self.project.db_path, scan_id)
        self.assertTrue(stored[0]["content_diff"]["content_changed"])
        artifact = json.loads((self.root / "crawl-modes.json").read_text("utf-8"))
        self.assertEqual(artifact["rows"][0]["content_diff"]["added_links"], ["/b"])
        self.assertTrue(artifact["content_changed"] == 1)


if __name__ == "__main__":
    unittest.main()
