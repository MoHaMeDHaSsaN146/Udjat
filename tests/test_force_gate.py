import unittest
from types import SimpleNamespace

from app.playbook_engine import _force_allowed


class ForceGateTest(unittest.TestCase):
    def test_draft_cannot_be_force_listed(self):
        pb = SimpleNamespace(tier="draft", id="grafana-anon-dashboards")
        self.assertFalse(_force_allowed(pb, {"endpoint_path": "/styles.css"}))

    def test_upload_probe_needs_an_upload_surface(self):
        pb = SimpleNamespace(tier="tested", id="file-upload-probe")
        self.assertFalse(_force_allowed(pb, {"endpoint_path": "/static/main.js"}))
        self.assertFalse(_force_allowed(pb, {"endpoint_path": "/rest/products/search"}))
        self.assertTrue(_force_allowed(pb, {"endpoint_path": "/file-upload"}))
        self.assertTrue(_force_allowed(pb, {"endpoint_path": "/uploads/1.jpg"}))


if __name__ == "__main__":
    unittest.main()
