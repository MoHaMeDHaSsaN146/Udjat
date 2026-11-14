"""The file-read XXE check must prove a difference, not assert one.

Every case here is a response shape measured on a real endpoint (round 13):
the false-positive trap is an endpoint whose body changes on its own, and the
false-negative trap is a filter that answers the same error to every entity.
"""
import unittest
from types import SimpleNamespace
from unittest import mock

from app import checks
from app.checks_pilot_batch3.Opencode3_xxe_file_read import (
    check_xxe_file_read,
)

TEMPLATE = ("<stockCheck><productId>{entity}</productId>"
            "<storeId>1</storeId></stockCheck>")
PROJECT = SimpleNamespace(name="xxe", db_path=None)


def _call(responses, **overrides):
    inputs = {"url": "https://shop.test/", "path": "catalog/product/stock",
              "xml_template": TEMPLATE, "runs": 3}
    inputs.update(overrides)
    with mock.patch.object(checks, "_http", side_effect=responses) as http:
        result = check_xxe_file_read({"hostname": "shop.test"}, inputs, PROJECT)
    return result, http


class FileReadDifferentialTests(unittest.TestCase):
    def test_a_stable_difference_is_confirmed(self):
        # Existing file: the value becomes non-numeric -> 400. Missing file:
        # the include fails -> 500. Deterministic on both arms.
        seq = [(400, {}, "must be a number")] * 3 + [(500, {}, "parser error")] * 3
        result, http = _call(seq)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(http.call_count, 6)
        self.assertNotIn("root:", result.evidence)

    def test_identical_answers_are_not_a_finding(self):
        result, _ = _call([(400, {}, "XML parsing error")] * 6)
        self.assertEqual(result.verdict, "not_found")

    def test_one_fixed_rejection_is_explained_as_a_filter(self):
        # Measured on ginandjuice round 13: the same element with xmlns is a
        # bare "XML parsing error" while the bare element answers 200.
        result, _ = _call([(400, {}, "XML parsing error")] * 6)
        self.assertIn("before any file access", result.summary)

    def test_an_unstable_body_is_inconclusive(self):
        # The stock figure is random per request: this must never confirm.
        seq = [(200, {}, "320"), (200, {}, "729"), (200, {}, "189")] * 2
        result, _ = _call(seq)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("not stable", result.summary)

    def test_missing_template_never_guesses_one(self):
        result, http = _call([], xml_template="<stockCheck/>")
        self.assertEqual(result.verdict, "inconclusive")
        http.assert_not_called()

    def test_empty_path_is_refused(self):
        result, http = _call([], path="")
        self.assertEqual(result.verdict, "inconclusive")
        http.assert_not_called()

    def test_two_runs_are_the_minimum(self):
        seq = [(400, {}, "a"), (400, {}, "a"), (500, {}, "b"), (500, {}, "b")]
        result, http = _call(seq, runs=1)
        self.assertEqual(http.call_count, 4)
        self.assertEqual(result.verdict, "confirmed")

    def test_a_refused_mutation_is_inconclusive(self):
        result, _ = _call(OSError("mutation refused by policy"))
        self.assertEqual(result.verdict, "inconclusive")


class PayloadShapeTests(unittest.TestCase):
    def _sent(self, responses):
        seen = []

        def fake(method, url, **kwargs):
            seen.append(kwargs.get("body", b""))
            return responses[len(seen) - 1]

        with mock.patch.object(checks, "_http", side_effect=fake):
            check_xxe_file_read({"hostname": "shop.test"},
                                {"url": "https://shop.test/",
                                 "path": "x", "xml_template": TEMPLATE,
                                 "runs": 2}, PROJECT)
        return seen

    def test_the_doctype_name_comes_from_the_template_root(self):
        body = self._sent([(400, {}, "a")] * 2 + [(500, {}, "b")] * 2)[0]
        text = body.decode()
        self.assertIn("<!DOCTYPE stockCheck [", text)
        self.assertIn("&udjat;", text)

    def test_the_two_arms_use_the_same_entity_name(self):
        bodies = self._sent([(400, {}, "a")] * 2 + [(500, {}, "b")] * 2)
        self.assertIn("<!ENTITY udjat SYSTEM", bodies[0].decode())
        self.assertIn("<!ENTITY udjat SYSTEM", bodies[-1].decode())

    def test_the_missing_arm_is_a_path_that_cannot_exist(self):
        bodies = self._sent([(400, {}, "a")] * 2 + [(500, {}, "b")] * 2)
        self.assertIn("nonexistent-udjat-", bodies[-1].decode())

    def test_the_existing_arm_is_the_default_non_sensitive_file(self):
        body = self._sent([(400, {}, "a")] * 2 + [(500, {}, "b")] * 2)[0]
        self.assertIn("file:///etc/hostname", body.decode())


if __name__ == "__main__":
    unittest.main()
