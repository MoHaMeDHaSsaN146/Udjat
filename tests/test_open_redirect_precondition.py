"""A form field named `url` is not, by itself, a redirect sink.

The form/param bridge used to queue open-redirect-probe for any control in
the redirect-name family. A profile/edit form can store a URL without ever
using it for navigation, which was the remaining false open-redirect row.
The redirect bridge keeps the two observed shapes: a URL-shaped value, or a
route with a Location history.
"""

import json
import unittest

from app import db, inputs, playbook_engine as pe, scan
from test_regressions import ProjectCase


class OpenRedirectPreconditionTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True)

    def _endpoint(self, path, query="", page=None):
        endpoint = path + (f"?{query}" if query else "")
        eid = db.add_endpoint(
            self.project.db_path, self.host_id, endpoint, self.scan_id,
            source="crawler", url=f"http://example.test{endpoint}")
        db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, eid, "INFO",
            "endpoint", f"example.test{path}",
            json.dumps({"host": "example.test", "path": path}), None)
        if page:
            forms = inputs.parse_forms(page.encode(),
                                       f"http://example.test{path}")
            db.replace_endpoint_inputs(self.project.db_path, eid,
                                       {"anon": {"forms": forms}})
        return eid

    def _matches(self):
        return [row for row in db.list_matches(self.project.db_path)
                if row["playbook_id"] == "open-redirect-probe"]

    def test_a_form_field_name_alone_is_not_queued(self):
        self._endpoint("/profile", page=(
            "<form method='post' action='/profile'>"
            "<input name='url'><input type='submit'></form>"))
        scan._bridge_form_inputs(self.project, self.scan_id, pe)
        self.assertEqual(self._matches(), [])

    def test_a_url_shaped_value_still_reaches_the_redirect_bridge(self):
        self._endpoint("/go", query="next=https://example.org/", page=(
            "<p>go</p>"))
        scan._bridge_redirect_params(self.project, self.scan_id, pe)
        rows = self._matches()
        self.assertEqual(len(rows), 1, rows)
        self.assertIn("URL-shaped", rows[0]["result"])


if __name__ == "__main__":
    unittest.main()