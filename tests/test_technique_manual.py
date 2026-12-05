"""Manual technique-card entry: schema as form, no model call, no network.

The pack is data.  These tests prove the deterministic request parser, the
mutate-prefix rule (header./query./body. only — the runner ignores path.*), the
promotion ladder still applying to hand-written cards, and the two web routes.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml
from fastapi.testclient import TestClient

from app import web
from app.techniques import manual
from app.techniques.schema import PackError, parse_pack
from test_regressions import ProjectCase

RAW_REQUEST = """POST /api/orders/42?mode=full HTTP/1.1
Host: shop.example.test
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature
Cookie: sid=supersecretvalue
Origin: https://shop.example.test
Content-Type: application/json
X-Trace: 123

{"order_id": 42, "note": "hello"}
"""


def _form(**overrides):
    data = {
        "id": "manual-origin-reflection",
        "title": "Origin reflection without Vary",
        "category": "CONFIG",
        "severity": "low",
        "safety_class": "read_only",
        "preconditions": "endpoint_reflects_input",
        "endpoint_archetype": "reflected_parameter",
        "probe_type": "http",
        "probe_method": "GET",
        "mutate_key": ["header.Origin"],
        "mutate_value": ["https://evil.example"],
        "identities": "",
        "objects": "",
        "oracle_type": "reflection",
        "oracle_expect": "the submitted Origin is echoed back",
        "oracle_control": "a plain GET returns no Access-Control-Allow-Origin",
        "controls": "control GET without Origin stays clean",
        "references": "https://owasp.org/www-project-web-security-testing-guide/",
        "false_positive_notes": "",
        "lab_fixture": "",
        "tier": "draft",
    }
    data.update(overrides)
    return data


class ParseRequestTests(unittest.TestCase):

    def test_request_line_query_headers_and_json_body(self):
        parsed = manual.parse_http_request(RAW_REQUEST)
        self.assertEqual(parsed.method, "POST")
        self.assertEqual(parsed.path, "/api/orders/42")
        # Field names only: a query value can be a token, so it is not kept.
        self.assertEqual(parsed.query, {"mode": ""})
        self.assertEqual(parsed.headers["Content-Type"], "application/json")
        self.assertEqual(parsed.body_fields, {"order_id": "", "note": ""})

    def test_mutate_candidates_are_names_only(self):
        parsed = manual.parse_http_request(RAW_REQUEST)
        candidates = parsed.mutate_candidates()
        self.assertIn("header.Origin", candidates)
        self.assertIn("header.Authorization", candidates)
        self.assertIn("query.mode", candidates)
        self.assertIn("body.order_id", candidates)
        self.assertTrue(all(value == "" for value in candidates.values()))
        rendered = str(candidates)
        self.assertNotIn("supersecretvalue", rendered)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", rendered)

    def test_first_line_must_be_a_request_line(self):
        with self.assertRaises(ValueError):
            manual.parse_http_request("just some notes")

    def test_header_without_colon_is_refused(self):
        with self.assertRaises(ValueError):
            manual.parse_http_request("GET / HTTP/1.1\nnot a header\n\n")


class FormTests(unittest.TestCase):

    def test_form_builds_the_pack_shape(self):
        data = manual.form_to_pack(_form())
        self.assertEqual(data["probe"]["method"], "GET")
        self.assertEqual(data["probe"]["mutate"], {"header.Origin": "https://evil.example"})
        self.assertEqual(data["preconditions"], ["endpoint_reflects_input"])
        self.assertEqual(data["controls"], ["control GET without Origin stays clean"])
        self.assertIsNone(data["lab_fixture"])

    def test_content_match_pattern_round_trips(self):
        data = manual.form_to_pack(_form(
            oracle_type="content_match",
            oracle_pattern=r"Disallow:\s*/admin",
            oracle_json_path="paths",
            oracle_json_contains="openapi, swagger",
        ))
        pack = parse_pack(data)
        self.assertEqual(pack.oracle["pattern"], r"Disallow:\s*/admin")
        self.assertEqual(pack.oracle["json_path"], "paths")
        self.assertEqual(pack.oracle["json_contains"],
                         ["openapi", "swagger"])

    def test_path_prefixed_mutate_is_refused(self):
        with self.assertRaises(PackError) as caught:
            manual.form_to_pack(_form(mutate_key=["path.segment"]))
        self.assertIn("header.", str(caught.exception))

    def test_read_only_with_post_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PackError) as caught:
                manual.save_pack(manual.form_to_pack(_form(probe_method="POST")),
                                 directory=tmp)
            self.assertIn("safe method", str(caught.exception))

    def test_matrix_needs_two_identities(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PackError):
                manual.save_pack(manual.form_to_pack(_form(
                    probe_type="matrix", identities="tenant_a",
                    objects="{id}")), directory=tmp)

    def test_tested_without_fixture_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PackError) as caught:
                manual.save_pack(manual.form_to_pack(_form(tier="tested")),
                                 directory=tmp)
            self.assertIn("lab_fixture", str(caught.exception))


class SaveTests(unittest.TestCase):

    def test_save_writes_one_valid_draft_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = manual.save_pack(manual.form_to_pack(_form()), directory=tmp)
            self.assertEqual(path.name, "manual-origin-reflection.yaml")
            saved = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["tier"], "draft")
            self.assertEqual(saved["safety_class"], "read_only")
            self.assertNotIn("runnable", saved)
            with self.assertRaises(FileExistsError):
                manual.save_pack(manual.form_to_pack(_form()), directory=tmp)
            replaced = manual.save_pack(
                manual.form_to_pack(_form(title="Replaced")),
                directory=tmp, overwrite=True)
            self.assertEqual(yaml.safe_load(replaced.read_text(encoding="utf-8"))["title"],
                             "Replaced")

    def test_vocabulary_comes_from_the_shipped_cards(self):
        vocabulary = manual.vocabulary()
        self.assertIn("object_read", vocabulary["archetypes"])
        self.assertIn("GET", vocabulary["methods"])


class ManualWebTests(ProjectCase):

    def _client(self):
        return TestClient(web.app, base_url="http://localhost",
                          client=("127.0.0.1", 50002))

    def test_library_page_lists_cards(self):
        response = self._client().get("/techniques")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Technique cards", response.text)
        self.assertIn("New card by hand", response.text)

    def test_form_renders_the_schema_fields(self):
        response = self._client().get("/techniques/new")
        self.assertEqual(response.status_code, 200)
        for field in ('name="safety_class"', 'name="oracle_type"',
                      'name="mutate_key"', 'name="raw_request"'):
            self.assertIn(field, response.text)

    def test_parse_intent_prefills_without_saving(self):
        with patch.object(manual, "PACKS_DIR", Path(self.root)):
            response = self._client().post(
                "/techniques/new",
                data={"intent": "parse", "raw_request": RAW_REQUEST},
                follow_redirects=False)
            self.assertEqual(response.status_code, 200)
            self.assertIn("parsed POST /api/orders/42", response.text)
            self.assertIn("header.Origin", response.text)
            self.assertEqual(list(Path(self.root).glob("*.yaml")), [])

    def test_manual_save_writes_a_draft(self):
        with patch.object(manual, "PACKS_DIR", Path(self.root)):
            response = self._client().post("/techniques/new", data=_form(),
                                           follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        files = sorted(Path(self.root).glob("*.yaml"))
        self.assertEqual([p.name for p in files], ["manual-origin-reflection.yaml"])
        saved = yaml.safe_load(files[0].read_text(encoding="utf-8"))
        self.assertEqual(saved["tier"], "draft")
        self.assertEqual(saved["probe"]["mutate"],
                         {"header.Origin": "https://evil.example"})
