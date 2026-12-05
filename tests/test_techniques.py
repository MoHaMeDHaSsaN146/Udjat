"""Tests for technique packs (Track C).

The pack is data.  These tests prove the promotion ladder (a pack without an
existing lab fixture cannot be tested), the critical/dossier-only rule, strict
key validation, the loader's per-file errors, and that no module imports a
network client.
"""

from __future__ import annotations

import ast
import copy
import tempfile
import unittest
from pathlib import Path

from app.techniques import (
    PACKS_DIR,
    PackError,
    lint_pack,
    load_pack,
    load_packs,
    parse_pack,
)


def _pack() -> dict:
    return {
        "id": "idor-numeric-neighbour",
        "title": "Numeric identifier neighbour read (BOLA)",
        "category": "AUTHZ",
        "severity": "high",
        "safety_class": "read_only",
        "preconditions": ["identity_a_owns_object"],
        "endpoint_archetype": "object_read",
        "probe": {
            "type": "matrix",
            "identities": ["a", "b"],
            "objects": ["{id}"],
        },
        "oracle": {
            "type": "content_similarity",
            "expect": "b matches a's owned object",
            "control": "a reading its own object is 200",
        },
        "controls": ["a reading its own object is 200"],
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/",
        ],
        "false_positive_notes": "",
        "lab_fixture": None,
        "tier": "draft",
    }


class SeedPackTests(unittest.TestCase):

    def test_seed_packs_load_and_only_promote_with_a_fixture(self):
        result = load_packs(PACKS_DIR)
        self.assertEqual(result.errors, ())
        self.assertGreaterEqual(len(result.packs), 28)
        by_id = result.by_id()
        self.assertIn("idor-numeric-neighbour", by_id)
        self.assertIn("jwt-jwk-header-injection", by_id)
        self.assertIn("graphql-field-authz", by_id)
        self.assertIn("client-side-path-traversal", by_id)
        self.assertIn("static-alias-traversal", by_id)
        for pack_id in ("http-methods-surface", "trace-method-enabled",
                        "csp-nonce-reuse",
                        "path-relative-stylesheet-import"):
            self.assertIn(pack_id, by_id)
        # A promotion is a fixture on disk, never a label: the lab-proven
        # cards are ``tested`` and the rest stay honest drafts.
        for pack in result.packs:
            if pack.tier == "draft":
                continue
            self.assertTrue(pack.lab_fixture,
                            f"{pack.id} is {pack.tier} without a fixture")
            self.assertFalse(pack.critical,
                             f"{pack.id} is critical but not a draft")
        jwt = by_id["jwt-jwk-header-injection"]
        self.assertFalse(jwt.critical)
        self.assertFalse(jwt.dossier_only)
        self.assertTrue(jwt.requires_second_confirmation)
        self.assertFalse(jwt.runnable)
        idor = by_id["idor-numeric-neighbour"]
        self.assertFalse(idor.critical)
        self.assertFalse(idor.requires_second_confirmation)
        # Promoted with a matrix fixture: two session identities, one planted
        # cross-identity read, and a random-id control.
        self.assertTrue(idor.runnable)
        self.assertEqual(idor.lab_fixture,
                         "labs/techniques/fixtures/idor-numeric-neighbour.json")

    def test_load_is_deterministic(self):
        first = load_packs(PACKS_DIR)
        second = load_packs(PACKS_DIR)
        self.assertEqual([p.id for p in first.packs],
                         [p.id for p in second.packs])


class PromotionTests(unittest.TestCase):

    def test_tested_without_fixture_is_rejected(self):
        data = _pack()
        data["tier"] = "tested"
        with self.assertRaises(PackError) as caught:
            parse_pack(data)
        self.assertIn("lab_fixture", str(caught.exception))

    def test_tested_with_existing_fixture_is_runnable(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.yaml").write_text("lab: yes\n",
                                                 encoding="utf-8")
            data = _pack()
            data["tier"] = "tested"
            data["lab_fixture"] = "fixture.yaml"
            pack = parse_pack(data, root=tmp)
            self.assertTrue(pack.runnable)

    def test_trusted_requires_false_positive_notes(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.yaml").write_text("lab: yes\n",
                                                 encoding="utf-8")
            data = _pack()
            data["tier"] = "trusted"
            data["lab_fixture"] = "fixture.yaml"
            with self.assertRaises(PackError) as caught:
                parse_pack(data, root=tmp)
            self.assertIn("false_positive_notes", str(caught.exception))
            data["false_positive_notes"] = "public catalog pages"
            pack = parse_pack(data, root=tmp)
            self.assertTrue(pack.runnable)

    def test_fixture_cannot_escape_the_root(self):
        data = _pack()
        data["lab_fixture"] = "../outside"
        with self.assertRaises(PackError) as caught:
            parse_pack(data, root=Path.cwd())
        self.assertIn("must not contain", str(caught.exception))

    def test_missing_fixture_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = _pack()
            data["lab_fixture"] = "nope"
            with self.assertRaises(PackError) as caught:
                parse_pack(data, root=tmp)
            self.assertIn("does not exist", str(caught.exception))


class SchemaTests(unittest.TestCase):

    def test_control_is_mandatory(self):
        data = _pack()
        data["controls"] = []
        with self.assertRaises(PackError):
            parse_pack(data)

    def test_oracle_needs_expect_and_control(self):
        data = _pack()
        del data["oracle"]["control"]
        with self.assertRaises(PackError) as caught:
            parse_pack(data)
        self.assertIn("oracle.control", str(caught.exception))

    def test_unknown_probe_type_is_rejected(self):
        data = _pack()
        data["probe"] = {"type": "curl"}
        with self.assertRaises(PackError):
            parse_pack(data)

    def test_unknown_top_level_key_is_rejected(self):
        data = _pack()
        data["extra"] = True
        with self.assertRaises(PackError) as caught:
            parse_pack(data)
        self.assertIn("unknown pack keys", str(caught.exception))

    def test_bad_category_is_rejected(self):
        data = _pack()
        data["category"] = "NOPE"
        with self.assertRaises(PackError):
            parse_pack(data)

    def test_secret_in_mutation_is_rejected(self):
        data = _pack()
        data["probe"] = {
            "type": "http",
            "method": "GET",
            "mutate": {
                "header.Authorization":
                    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
            },
        }
        with self.assertRaises(PackError) as caught:
            parse_pack(data)
        self.assertIn("secret", str(caught.exception))

    def test_state_change_is_critical_and_never_runnable(self):
        data = _pack()
        data["category"] = "CONFIG"
        data["safety_class"] = "state_change"
        pack = parse_pack(data)
        self.assertTrue(pack.critical)
        self.assertTrue(pack.dossier_only)
        self.assertFalse(pack.runnable)

    def test_read_only_cannot_declare_a_write_method(self):
        data = _pack()
        data["probe"] = {"type": "http", "method": "DELETE", "mutate": {}}
        with self.assertRaises(PackError) as caught:
            parse_pack(data)
        self.assertIn("read_only", str(caught.exception))

    def test_state_change_may_use_delete_but_stays_a_dossier(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.yaml").write_text("lab: yes\n",
                                                 encoding="utf-8")
            data = _pack()
            data["category"] = "CONFIG"
            data["safety_class"] = "state_change"
            data["probe"] = {"type": "http", "method": "DELETE",
                             "mutate": {}}
            data["tier"] = "tested"
            data["lab_fixture"] = "fixture.yaml"
            pack = parse_pack(data, root=tmp)
            self.assertTrue(pack.critical)
            self.assertFalse(pack.runnable)

    def test_auth_attempt_allows_post_but_rejects_put(self):
        data = _pack()
        data["safety_class"] = "auth_attempt"
        data["probe"] = {"type": "http", "method": "POST", "mutate": {}}
        pack = parse_pack(data)
        self.assertFalse(pack.critical)
        self.assertTrue(pack.requires_second_confirmation)
        data["probe"]["method"] = "PUT"
        with self.assertRaises(PackError) as caught:
            parse_pack(data)
        self.assertIn("auth_attempt", str(caught.exception))

    def test_authn_tested_is_runnable_with_second_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.yaml").write_text("lab: yes\n",
                                                 encoding="utf-8")
            data = _pack()
            data["category"] = "AUTHN"
            data["safety_class"] = "read_only"
            data["tier"] = "tested"
            data["lab_fixture"] = "fixture.yaml"
            pack = parse_pack(data, root=tmp)
            self.assertFalse(pack.critical)
            self.assertFalse(pack.dossier_only)
            self.assertTrue(pack.requires_second_confirmation)
            self.assertTrue(pack.runnable)

    def test_lint_returns_errors_without_raising(self):
        self.assertEqual(lint_pack(_pack()), ())
        data = _pack()
        data["category"] = "NOPE"
        self.assertTrue(lint_pack(data))


class LoaderTests(unittest.TestCase):

    def test_duplicate_ids_and_bad_yaml_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "a.yaml"
            good.write_text(
                "id: idor-numeric-neighbour\n"
                "title: A\ncategory: AUTHZ\nseverity: high\n"
                "safety_class: read_only\n"
                "preconditions: [identity_a_owns_object]\n"
                "endpoint_archetype: object_read\n"
                "probe: {type: matrix, identities: [a, b], "
                "objects: ['{id}']}\n"
                "oracle: {type: content_similarity, expect: x, control: y}\n"
                "controls: [a reading its own object is 200]\n"
                "references: ['https://owasp.org/']\n"
                "lab_fixture: null\ntier: draft\n",
                encoding="utf-8")
            (root / "b.yaml").write_text(good.read_text(encoding="utf-8"),
                                         encoding="utf-8")
            (root / "bad.yaml").write_text("id: [\n", encoding="utf-8")
            result = load_packs(root)
            self.assertEqual(len(result.packs), 1)
            self.assertEqual(len(result.errors), 2)
            with self.assertRaises(PackError):
                load_packs(root, strict=True)

    def test_missing_directory_is_an_error(self):
        with self.assertRaises(PackError):
            load_packs(Path.cwd() / "no-such-techniques")

    def test_load_pack_reports_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.yaml"
            path.write_text("id: [\n", encoding="utf-8")
            with self.assertRaises(PackError) as caught:
                load_pack(path)
            self.assertIn("bad.yaml", str(caught.exception))

    def test_no_network_imports(self):
        base = Path(__file__).resolve().parents[1] / "app" / "techniques"
        banned = {"socket", "urllib", "http", "requests", "httpx",
                  "aiohttp"}
        for path in sorted(base.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".")[0]
                                    for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertFalse(imported & banned, (path, imported & banned))


if __name__ == "__main__":
    unittest.main()
