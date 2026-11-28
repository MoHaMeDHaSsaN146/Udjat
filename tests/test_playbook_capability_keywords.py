"""The two cycle-1 playbook defects stay fixed.

1. A playbook whose technique is the built-in capability check must carry the
   ``capability<module>`` token (``app/playbook_engine.py`` builds it as
   ``"capability" + alnum(module.lower())``), otherwise the match can never
   reach the suggestions list.
2. A playbook must not describe itself as read-only while its technique card
   declares ``state_change``: the stronger of the two is the behaviour.
"""
from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _playbook(name: str) -> dict:
    path = ROOT / "playbooks" / name
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class PlaybookCapabilityKeywordTest(unittest.TestCase):
    def test_host_header_injection_reaches_its_capability(self) -> None:
        playbook = _playbook("host-header-injection.yaml")
        self.assertIn("capabilityhostheaderprobe", playbook.get("keywords") or [])

    def test_xxe_playbook_does_not_call_itself_read_only(self) -> None:
        playbook = _playbook("xxe-php-filter-source.yaml")
        notes = str(playbook.get("notes") or "")
        self.assertNotIn("Read-only", notes)
        self.assertIn("Dossier-only", notes)


if __name__ == "__main__":
    unittest.main()
