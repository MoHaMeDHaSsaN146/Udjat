"""JSON/form-confusion checks need a served JSON document, not a form.

Measured regression (2026-11-15): the forged-feedback and
opencode4-json-accepts-form suggestions matched crypto encoding forms because
they contain the words "form" and "encoding". Neither endpoint serves JSON, so
neither can answer the question the playbook asks.
"""

import json
import unittest

from app import playbook_engine as pe


def _finding(value, *, path="/api/Feedbacks", formats=None, content_type=None):
    response = {"status": 200, "content_type": content_type or "text/html",
                "formats": formats or [],
                "json_keys": []}
    return {"id": 1, "hostname": "example.test", "kind": "endpoint",
            "value": value, "endpoint_path": path, "category": "INFO",
            "raw_json": json.dumps({"response": {"auth": response}})}


class JsonDocumentDetectorTests(unittest.TestCase):
    def test_a_json_object_or_array_is_a_document(self):
        self.assertIn("json-document", pe.detect_body_formats(
            b'{"UserId":1,"comment":"hello"}'))
        self.assertIn("json-document", pe.detect_body_formats(b"[1,2,3]"))

    def test_html_or_a_json_snippet_inside_html_is_not_a_json_document(self):
        self.assertNotIn("json-document", pe.detect_body_formats(
            b"<html><form><input name='message'></form></html>"))
        self.assertNotIn("json-document", pe.detect_body_formats(
            b"<script>var x = {\"a\": 1};</script>"))


class PlaybookPreconditionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.books = {pb.id: pb for pb in pe.load_playbooks()}

    def test_both_json_body_playbooks_declare_the_required_shape(self):
        for pid in ("forged-feedback", "opencode4-json-accepts-form"):
            pb = self.books[pid]
            self.assertEqual(pb.body_formats, ["json-document"], pid)
            self.assertTrue(pb.body_formats_required, pid)

    def test_forged_feedback_needs_a_json_response(self):
        pb = self.books["forged-feedback"]
        html = _finding("feedback UserId comment rating",
                        formats=[], content_type="text/html")
        self.assertEqual(pe.match_score(pb, html), (0.0, []))
        api = _finding("feedback UserId comment rating",
                       formats=["json-document"],
                       content_type="application/json")
        score, matched = pe.match_score(pb, api)
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("json-document (body format) [Tier B]", matched)

    def test_json_form_confusion_needs_a_json_response(self):
        pb = self.books["opencode4-json-accepts-form"]
        form = _finding("api json content-type form encoding",
                        path="/PracticeD/crypto/encoding/xor", formats=[])
        self.assertEqual(pe.match_score(pb, form), (0.0, []))
        api = _finding("api json content-type form encoding",
                       path="/api/user", formats=["json-document"],
                       content_type="application/json")
        score, matched = pe.match_score(pb, api)
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("json-document (body format) [Tier B]", matched)


if __name__ == "__main__":
    unittest.main()