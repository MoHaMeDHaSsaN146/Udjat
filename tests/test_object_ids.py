"""Regression tests for the generic object-identifier grammar.

These pin the general rule the authz matrix depends on: a fixture response
must yield its identifiers with the correct field/type, while words that only
end in the letters "id" (paid, valid) and credential fields (idToken) must not
become identifiers.
"""
from __future__ import annotations

import unittest

from app import object_ids


class ObjectIdGrammarTests(unittest.TestCase):
    def test_generic_json_ids_are_extracted_with_their_types(self):
        payload = {
            "data": {
                "vehicles": [
                    {"id": 41, "carId": "veh-77", "name": "not an id"},
                    {"id": 42, "name": "second"},
                ],
                "user": {"userId": 7, "email": "driver@example.org"},
            },
            "paid": 1,
            "valid": True,
            "idToken": "credential-material",
        }
        rows = object_ids.extract(payload, route="/api/v2/vehicle/vehicles")
        pairs = {(row["field"], row["value"], row["object_type"]) for row in rows}
        self.assertIn(("id", "41", "vehicle"), pairs)
        self.assertIn(("id", "42", "vehicle"), pairs)
        self.assertIn(("carId", "veh-77", "car"), pairs)
        self.assertIn(("userId", "7", "user"), pairs)
        self.assertNotIn("1", {row["value"] for row in rows})
        self.assertNotIn("credential-material", {row["value"] for row in rows})
        self.assertTrue(all(row["source"] == "body" for row in rows))

    def test_uuid_values_are_ids_but_credentials_are_not(self):
        uuid = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
        rows = object_ids.extract({
            "id": uuid,
            "sessionId": "01234567-89ab-cdef-0123-456789abcdef",
            "token": uuid,
            "passwordHash": uuid,
        }, route="/api/v1/objects")
        values = {row["value"] for row in rows}
        self.assertIn(uuid, values)
        self.assertNotIn("01234567-89ab-cdef-0123-456789abcdef", values)
        self.assertEqual([row["field"] for row in rows], ["id"])

    def test_path_identifiers_are_typed_by_the_previous_segment(self):
        rows = object_ids.path_ids("/api/v2/vehicle/42/location")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["value"], "42")
        self.assertEqual(rows[0]["object_type"], "vehicle")
        self.assertEqual(rows[0]["source"], "path")

    def test_field_and_value_shapes_are_strict(self):
        self.assertTrue(object_ids.is_id_field("carId"))
        self.assertTrue(object_ids.is_id_field("userID"))
        self.assertTrue(object_ids.is_id_field("order_id"))
        self.assertTrue(object_ids.is_id_field("uuid"))
        self.assertFalse(object_ids.is_id_field("paid"))
        self.assertFalse(object_ids.is_id_field("valid"))
        self.assertFalse(object_ids.is_id_field("idToken"))
        self.assertIsNone(object_ids.id_value("plain-name"))
        self.assertEqual(object_ids.id_value(0), None)
        self.assertEqual(object_ids.id_value("10"), "10")

    def test_template_substitution_and_affinity(self):
        route = "/api/v2/vehicle/<carId>/location"
        self.assertEqual(object_ids.placeholders(route), ["<carId>"])
        self.assertEqual(
            object_ids.substitute_one(route, "101"),
            [("carId", "/api/v2/vehicle/101/location")])
        self.assertTrue(object_ids.affinity(
            "/api/v2/vehicle/vehicles", route, "vehicle"))
        self.assertTrue(object_ids.affinity(
            "/api/shop/orders/all", "/api/shop/orders/<orderId>", "order"))
        self.assertFalse(object_ids.affinity(
            "/api/v2/user/dashboard", route, "user"))
        self.assertEqual(object_ids.substitute_one(
            "/api/a/<one>/b/<two>", "1"), [])


if __name__ == "__main__":
    unittest.main()
