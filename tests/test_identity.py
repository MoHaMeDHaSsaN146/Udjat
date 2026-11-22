"""Tests for the identity / ownership / matrix planner (Track B).

No network and no target: the module is a planner.  The tests prove the two
rejection paths that make a matrix trustworthy (no liveness note, no negative
control), the conflict handling that keeps an unknown owner unknown, and the
sqlite round-trip.
"""

from __future__ import annotations

import ast
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app.identity import (
    Endpoint,
    Identity,
    IdentityStore,
    MatrixPlan,
    ObjectRef,
    Ownership,
    PlanError,
)


def _identity(label: str = "alice", role: str = "member",
              tenant: str | None = "tenant-a",
              liveness: str | None = "GET /me returns 200") -> Identity:
    return Identity(label=label, role=role, tenant=tenant,
                    session_name=f"{label}-session", liveness=liveness)


def _object(owner: str = "alice", tenant: str = "tenant-a",
            external_id: str = "1001", confidence: float = 1.0) -> ObjectRef:
    return ObjectRef(type="invoice", external_id=external_id,
                     owner_label=owner, tenant=tenant, source="operator",
                     confidence=confidence)


def _ownership(objects):
    ownership = Ownership()
    for obj in objects:
        ownership.add(obj)
    return ownership


def _plan(identities, objects, endpoints) -> MatrixPlan:
    return MatrixPlan(_ownership(objects), identities, endpoints)


class IdentityValidationTests(unittest.TestCase):

    def test_secret_shaped_attribute_key_is_rejected(self):
        with self.assertRaises(ValueError):
            Identity("alice", attributes={"cookie": "session=abc"})

    def test_jwt_attribute_value_is_rejected(self):
        with self.assertRaises(ValueError):
            Identity("alice", attributes={
                "sub": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"})

    def test_long_base64_attribute_value_is_rejected(self):
        with self.assertRaises(ValueError):
            Identity("alice", attributes={"blob": "A" * 48})

    def test_safe_attributes_round_trip(self):
        identity = Identity("alice", role="member", tenant="tenant-a",
                            attributes={"user_id": "42", "plan": "pro"})
        self.assertEqual(identity.to_dict()["attributes"],
                         {"user_id": "42", "plan": "pro"})

    def test_repr_contains_no_session_value(self):
        identity = _identity()
        self.assertIn("alice-session", repr(identity))
        self.assertNotIn("cookie", repr(identity).lower())
        self.assertNotIn("bearer", repr(identity).lower())

    def test_anonymous_flag(self):
        self.assertTrue(Identity("anonymous", role="anonymous").is_anonymous)
        self.assertFalse(_identity().is_anonymous)


class ObjectTests(unittest.TestCase):

    def test_confidence_must_be_in_range(self):
        with self.assertRaises(ValueError):
            ObjectRef("invoice", "1", confidence=1.5)
        with self.assertRaises(ValueError):
            ObjectRef("invoice", "1", confidence=-0.1)

    def test_source_must_be_known(self):
        with self.assertRaises(ValueError):
            ObjectRef("invoice", "1", source="guess")

    def test_key_is_type_and_id(self):
        self.assertEqual(ObjectRef("invoice", "7").key, ("invoice", "7"))


class OwnershipTests(unittest.TestCase):

    def test_same_owner_keeps_the_higher_confidence(self):
        ownership = Ownership()
        ownership.add(_object(confidence=0.4))
        ownership.add(_object(confidence=0.9))
        self.assertEqual(ownership.get("invoice", "1001").confidence, 0.9)
        self.assertEqual(ownership.conflicts, [])

    def test_conflicting_owner_becomes_unknown(self):
        ownership = Ownership()
        ownership.add(_object(owner="alice"))
        ownership.add(_object(owner="bob"))
        merged = ownership.get("invoice", "1001")
        self.assertIsNone(merged.owner_label)
        self.assertEqual(merged.source, "conflict")
        self.assertEqual(ownership.conflicts, [("invoice", "1001")])

    def test_unknown_owner_is_reported_not_guessed(self):
        ownership = Ownership()
        ownership.add(ObjectRef("invoice", "9", owner_label=None,
                                tenant=None, source="url", confidence=0.2))
        self.assertEqual(len(ownership.unknown()), 1)
        self.assertEqual(ownership.owned_by("alice"), [])


class PlanRejectionTests(unittest.TestCase):

    def test_identity_without_liveness_is_rejected(self):
        with self.assertRaises(PlanError) as caught:
            _plan([_identity(liveness=None)], [_object()],
                  [Endpoint("/invoices/1001", object_type="invoice")])
        self.assertIn("liveness", str(caught.exception))

    def test_row_without_negative_control_is_rejected(self):
        with self.assertRaises(PlanError) as caught:
            _plan([_identity(role="admin")], [_object(owner="alice")],
                  [Endpoint("/invoices/1001", object_type="invoice")])
        self.assertIn("negative control", str(caught.exception))

    def test_row_without_positive_expectation_is_rejected(self):
        with self.assertRaises(PlanError) as caught:
            _plan([Identity("anonymous", role="anonymous",
                            liveness="GET / returns 200")],
                  [_object()],
                  [Endpoint("/invoices/1001", object_type="invoice")])
        self.assertIn("positive expectation", str(caught.exception))

    def test_missing_objects_are_rejected(self):
        with self.assertRaises(PlanError) as caught:
            _plan([_identity(), Identity("anonymous", role="anonymous",
                                         liveness="GET / returns 200")],
                  [], [Endpoint("/invoices/1001", object_type="invoice")])
        self.assertIn("no objects", str(caught.exception))

    def test_duplicate_labels_are_rejected(self):
        with self.assertRaises(PlanError):
            _plan([_identity(), _identity()], [_object()],
                  [Endpoint("/invoices/1001", object_type="invoice")])

    def test_function_level_without_policy_is_rejected(self):
        with self.assertRaises(PlanError) as caught:
            _plan([_identity(role="admin"),
                   Identity("anonymous", role="anonymous",
                            liveness="GET / returns 200")],
                  [], [Endpoint("/admin/export", method="POST",
                                action="admin")])
        self.assertIn("positive expectation", str(caught.exception))

    def test_oversized_matrix_is_rejected(self):
        identities = [_identity(role="admin"), _identity("bob"),
                      Identity("anonymous", role="anonymous",
                               liveness="GET / returns 200")]
        with mock.patch("app.identity.MAX_CELLS", 2):
            with self.assertRaises(PlanError) as caught:
                _plan(identities, [_object()],
                      [Endpoint("/invoices/1001", object_type="invoice")])
        self.assertIn("cap", str(caught.exception))

    def test_empty_plan_is_rejected(self):
        with self.assertRaises(PlanError) as caught:
            _plan([_identity()], [_object()], [])
        self.assertIn("at least one endpoint", str(caught.exception))

    def test_duplicate_endpoints_are_rejected(self):
        with self.assertRaises(PlanError) as caught:
            _plan(
                [_identity(role="admin"), _identity("bob"),
                 Identity("anonymous", role="anonymous",
                          liveness="GET / returns 200")],
                [_object()],
                [Endpoint("/invoices/1001", object_type="invoice"),
                 Endpoint("/invoices/1001", object_type="invoice")])
        self.assertIn("duplicate endpoint", str(caught.exception))


class PlanTests(unittest.TestCase):

    def test_object_row_has_allow_deny_and_one_control(self):
        plan = _plan(
            [_identity(role="admin"), _identity("bob"),
             Identity("anonymous", role="anonymous",
                      liveness="GET / returns 200")],
            [_object(owner="alice")],
            [Endpoint("/invoices/1001", object_type="invoice")])
        cells = plan.cells
        self.assertEqual(len(cells), 3)
        expected = {cell.identity: cell.expected for cell in cells}
        self.assertEqual(expected["alice"], "allow")
        self.assertEqual(expected["bob"], "deny")
        self.assertEqual(expected["anonymous"], "deny")
        controls = plan.controls()
        self.assertEqual(len(controls), 1)
        self.assertEqual(controls[0].identity, "bob")

    def test_cross_tenant_member_is_denied(self):
        plan = _plan(
            [_identity(role="admin"), _identity("bob", tenant="tenant-b"),
             Identity("anonymous", role="anonymous",
                      liveness="GET / returns 200")],
            [_object(owner="alice", tenant="tenant-a")],
            [Endpoint("/invoices/1001", object_type="invoice")])
        bob = [cell for cell in plan.cells if cell.identity == "bob"][0]
        self.assertEqual(bob.expected, "deny")
        self.assertIn("tenant", bob.reason)

    def test_function_level_uses_declared_roles(self):
        plan = _plan(
            [_identity(role="admin"),
             Identity("anonymous", role="anonymous",
                      liveness="GET / returns 200")],
            [],
            [Endpoint("/admin/export", method="POST", action="admin",
                      allowed_roles=("admin",))])
        expected = {cell.identity: cell.expected for cell in plan.cells}
        self.assertEqual(expected["alice"], "allow")
        self.assertEqual(expected["anonymous"], "deny")
        self.assertEqual(len(plan.controls()), 1)

    def test_admin_role_is_configurable(self):
        identities = [
            _identity("alice", role="member"),
            _identity("root", role="superuser"),
            _identity("bob", role="member"),
            Identity("anonymous", role="anonymous",
                     liveness="GET / returns 200"),
        ]
        plan = MatrixPlan(
            _ownership([_object(owner="alice")]), identities,
            [Endpoint("/invoices/1001", object_type="invoice")],
            admin_roles=("superuser",))
        expected = {cell.identity: cell.expected for cell in plan.cells}
        self.assertEqual(expected["root"], "allow")
        self.assertEqual(expected["bob"], "deny")

    def test_default_admin_role_does_not_match_superuser(self):
        identities = [
            _identity("alice", role="member"),
            _identity("root", role="superuser"),
            _identity("bob", role="member"),
            Identity("anonymous", role="anonymous",
                     liveness="GET / returns 200"),
        ]
        plan = _plan(identities, [_object(owner="alice")],
                     [Endpoint("/invoices/1001", object_type="invoice")])
        expected = {cell.identity: cell.expected for cell in plan.cells}
        self.assertEqual(expected["root"], "deny")

    def test_every_row_has_exactly_one_control(self):
        plan = _plan(
            [_identity(role="admin"), _identity("bob"),
             Identity("anonymous", role="anonymous",
                      liveness="GET / returns 200")],
            [_object(external_id="1001"), _object(external_id="1002")],
            [Endpoint("/invoices/1001", object_type="invoice"),
             Endpoint("/invoices/1001", method="POST", object_type="invoice",
                      action="write")])
        rows = plan.rows()
        self.assertEqual(len(rows), 4)
        self.assertEqual(len(plan.controls()), 4)
        for row in rows.values():
            self.assertEqual(sum(1 for cell in row if cell.control), 1)

    def test_cell_id_is_stable_and_readable(self):
        plan = _plan(
            [_identity(role="admin"), _identity("bob"),
             Identity("anonymous", role="anonymous",
                      liveness="GET / returns 200")],
            [_object()],
            [Endpoint("/invoices/1001", object_type="invoice")])
        cell = plan.cells[0]
        self.assertEqual(cell.cell_id,
                         "GET /invoices/1001 invoice:1001 alice")


class StoreTests(unittest.TestCase):

    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "identity.db"
            with IdentityStore(path) as store:
                store.save_identity(_identity())
                store.save_object(_object())
                identities = store.load_identities()
                ownership = store.load_ownership()
            self.assertEqual(len(identities), 1)
            self.assertEqual(identities[0].label, "alice")
            self.assertEqual(identities[0].attributes, {})
            self.assertEqual(len(ownership), 1)
            self.assertEqual(ownership.get("invoice", "1001").owner_label,
                             "alice")

    def test_schema_is_created_lazily(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "identity.db"
            store = IdentityStore(path)
            self.assertFalse(path.exists())
            self.assertEqual(store.load_identities(), [])
            self.assertTrue(path.exists())
            store.close()

    def test_shared_project_db_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                IdentityStore(Path(tmp) / "project.db")
            store = IdentityStore(Path(tmp) / "project.db",
                                  allow_shared_db=True)
            self.assertEqual(store.load_identities(), [])
            store.close()

    def test_corrupted_identity_row_raises_plan_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "identity.db"
            store = IdentityStore(path)
            store.save_identity(_identity())
            store.close()
            conn = sqlite3.connect(path)
            conn.execute(
                "UPDATE identities SET attributes_json='{bad' "
                "WHERE label='alice'")
            conn.commit()
            conn.close()
            store = IdentityStore(path)
            with self.assertRaises(PlanError) as caught:
                store.load_identities()
            self.assertIn("alice", str(caught.exception))
            store.close()

    def test_no_network_imports(self):
        source = Path("app/identity.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0]
                                for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        forbidden = {"socket", "urllib", "requests", "httpx", "aiohttp",
                     "urllib3", "http"}
        self.assertFalse(imported & forbidden,
                         f"network import found: {imported & forbidden}")


if __name__ == "__main__":
    unittest.main()
