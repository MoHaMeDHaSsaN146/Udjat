"""Fuzzer sources page: bundle round-trip and merge preview (no target traffic)."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from app import db, web
from test_regressions import ProjectCase


class FuzzerSourcesPageTests(ProjectCase):

    def setUp(self):
        super().setUp()
        self.client = TestClient(web.app, base_url="http://localhost",
                                 client=("127.0.0.1", 50003))

    def test_page_renders_custom_list_and_bundle_controls(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get("/projects/fixture/fuzzer")

        self.assertEqual(response.status_code, 200)
        self.assertIn("Add your own list", response.text)
        self.assertIn("Saved bundles", response.text)
        self.assertIn("Preview merge", response.text)
        self.assertIn("xss/xss.txt", response.text)

    def test_bundle_round_trip_prefills_the_job(self):
        data = {
            "bname": "XSS-all", "bcls": "xss", "bsort": "on",
            "binclude": "", "bexclude": "",
            "bsources": ["xss/xss.txt", "custom/my-xss.txt"],
        }
        with patch.object(web, "get_project_or_404", return_value=self.project):
            created = self.client.post("/projects/fixture/fuzzer/bundles",
                                       data=data, follow_redirects=False)

        self.assertEqual(created.status_code, 302)
        bundle = db.list_bundles(self.project.db_path)[0]
        self.assertEqual(bundle["name"], "XSS-all")
        self.assertEqual(bundle["sort"], 1)

        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = self.client.get(
                f"/projects/fixture/fuzzer?bundle={bundle['id']}")

        self.assertEqual(page.status_code, 200)
        self.assertIn("loaded: 2 sources", page.text)
        self.assertIn('value="xss/xss.txt" onchange=', page.text)

    def test_preview_counts_unique_words_without_touching_the_target(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get(
                "/api/projects/fixture/fuzzer/wordlists/preview",
                params={"names": "xss/xss.txt", "sort": "false"})

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["sources"], 1)
        self.assertGreater(body["unique"], 0)
        self.assertEqual(body["unique"], body["lines"] - body["duplicates"])

    def test_bad_regex_is_a_400(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get(
                "/api/projects/fixture/fuzzer/wordlists/preview",
                params={"names": "xss/xss.txt", "include": "["})

        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
