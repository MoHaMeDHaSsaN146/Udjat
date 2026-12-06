"""Every technique card in ``techniques/`` parses, and the dossier classes have one.

Cycle 1 of the 2026-11-28 reading round found 131 rows that were recorded as
``dossier`` with no card in the program: a decision with no artefact.  The test
below makes that state fail instead of being discovered by the next audit.

It also pins the fail-closed rule from ``app/techniques/schema.py``: a card that
covers a dossier class must be critical (``state_change`` or ``severity:
critical``), because a ``read_only`` card is runnable.
"""
from __future__ import annotations

import unittest
from pathlib import Path

import yaml

from app.techniques.schema import PackError, parse_pack

ROOT = Path(__file__).resolve().parents[1]
TECHNIQUES = ROOT / "techniques"

# The classes the 2026-11-24 ledgers recorded as dossiers, and the card that now
# carries each one.  Adding a dossier class without a card is what this fails on.
DOSSIER_CARDS = (
    "file-upload-sink",
    "stored-render-sink",
    "xslt-injection",
    "type-juggling",
    "xs-leak",
    "cassandra-cql-injection",
    "vault-management-surface",
    "xml-deserialization-surface",
    "saml-assertion-surface",
    "service-state-divergence",
    "agentic-browser-isolation",
)


def _load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class TechniqueCardCatalogTest(unittest.TestCase):
    def test_every_card_parses(self) -> None:
        paths = sorted(TECHNIQUES.glob("*.yaml"))
        self.assertTrue(paths, "no technique cards found")
        for path in paths:
            with self.subTest(card=path.name):
                try:
                    parse_pack(_load(path), root=ROOT)
                except PackError as exc:  # pragma: no cover - failure path
                    self.fail(f"{path.name}: {exc}")

    def test_capability_is_optional_and_validated(self) -> None:
        data = _load(TECHNIQUES / "security-headers.yaml")
        data["capability"] = "security_headers_probe"
        pack = parse_pack(data, root=ROOT)
        self.assertEqual(pack.capability, "security_headers_probe")
        self.assertEqual(pack.to_dict()["capability"], "security_headers_probe")

        data["capability"] = "Not A Module"
        with self.assertRaisesRegex(PackError, "capability must be"):
            parse_pack(data, root=ROOT)

    def test_every_dossier_class_has_a_card(self) -> None:
        for card_id in DOSSIER_CARDS:
            with self.subTest(card=card_id):
                path = TECHNIQUES / f"{card_id}.yaml"
                self.assertTrue(path.exists(), f"missing dossier card {card_id}")
                pack = parse_pack(_load(path), root=ROOT)
                self.assertTrue(
                    pack.critical,
                    f"{card_id} covers a dossier class but is runnable: "
                    f"safety_class={pack.safety_class!r}")


if __name__ == "__main__":
    unittest.main()
