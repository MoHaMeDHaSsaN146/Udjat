"""The XXE php://filter extension must reach the operator through a playbook.

`439df43` extended `xxe_entity_probe` with the php://filter source read but left
no playbook, so a confirmed finding had no suggestion behind it.  These tests pin
the playbook, its safety shape (read-only, own script only, no other path) and
the matcher link.

The technique *card* is deliberately absent: the pack schema rejects
``safety_class: read_only`` with a POST probe ("a read_only pack must use a safe
method"), and the XXE probe must POST a body because that body is the parser's
input.  Relaxing that invariant for 30+ packs is an operator decision, recorded
as a pending-decision in the round log; it is not worked around here.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from app import playbook_engine as pe
from app.capabilities.base import Result
from app.collectors.capabilities import _findings

ROOT = Path(__file__).resolve().parents[1]
BOOK = ROOT / "playbooks" / "xxe-php-filter-source.yaml"


class XxePhpFilterPlaybookTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.books = {book.id: book for book in
                     pe.load_playbooks(ROOT / "playbooks")}
        cls.book = cls.books.get("xxe-php-filter-source")

    def test_the_playbook_ships_and_never_auto_runs(self):
        self.assertIsNotNone(self.book, "xxe-php-filter-source is missing")
        self.assertFalse(self.book.auto_try)
        self.assertEqual(self.book.category, "INPVAL")

    def test_the_read_stays_on_the_application_own_script(self):
        text = BOOK.read_text(encoding="utf-8")
        self.assertIn("php://filter", text)
        self.assertIn("own script", text)
        self.assertIn("never /etc/passwd", text)
        self.assertIn("three requests", text)

    def test_the_card_is_blocked_by_the_schema_not_missing(self):
        """A read-only POST cannot be a pack; this is the recorded reason."""
        from app.techniques.schema import PackError, parse_pack

        data = {
            "id": "xxe-php-filter-source",
            "title": "XML entity reads the application's own source",
            "category": "INPVAL", "severity": "high",
            "safety_class": "read_only",
            "preconditions": ["xml_parser_reads_request_body"],
            "endpoint_archetype": "upload_endpoint",
            "probe": {"type": "http", "method": "POST", "mutate": {}},
            "oracle": {"type": "content_similarity", "expect": "a source blob",
                       "control": "the plain marker returns no blob"},
            "controls": ["the app's own script only"],
            "references": ["https://cwe.mitre.org/data/definitions/611.html"],
            "false_positive_notes": "",
            "tier": "draft",
        }
        with self.assertRaises(PackError) as caught:
            parse_pack(data)
        self.assertIn("safe method", str(caught.exception))


class XxePhpFilterMatcherTests(unittest.TestCase):
    """A finding from the capability must score against the new playbook."""

    @classmethod
    def setUpClass(cls):
        cls.books = {book.id: book for book in
                     pe.load_playbooks(ROOT / "playbooks")}

    def test_confirmed_finding_reaches_the_playbook(self):
        result = Result(
            "xxe_entity_probe", "INPVAL", "confirmed",
            "An external entity read the application's own source",
            "POST /import: status=200, internal=expanded, "
            "wrapper=200/php-source, baseline_markers=[]",
            url="http://t.test/import", status=200,
            raw={"route": "/import", "signal": "php-wrapper"})
        rows = [vars(f) for f in _findings([result], "t.test")]
        self.assertEqual(len(rows), 1)
        score, reasons = pe.match_score(self.books["xxe-php-filter-source"],
                                        rows[0])
        self.assertGreater(score, 0, reasons)


if __name__ == "__main__":
    unittest.main()
