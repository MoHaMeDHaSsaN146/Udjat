"""Generate playbooks_drafts/r3-*.yaml from scenarios.py.

The draft and the lab fixture come from one row, so the trigger phrase that
names the format and the body that produces it cannot drift apart. Re-run after
editing scenarios.py; the generator only writes files whose id starts with
``r3-`` (never an existing draft).
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from scenarios import DRAFT_EXEMPT, NOTES, SCENARIOS, SOURCE  # noqa: E402

OUT = ROOT / "playbooks_drafts"


def main() -> int:
    written = 0
    for row in SCENARIOS:
        if row["id"] in DRAFT_EXEMPT:
            continue
        pb = {
            "id": row["id"],
            "category": row["category"],
            "severity": row["severity"],
            "trigger": {
                "indicator": row["indicator"],
                "context": row["context"],
            },
            "confidence": "low",
            "auto_try": False,
            "requires_second_confirmation": False,
            "source": SOURCE,
            "notes": NOTES,
            "exclude": row.get("exclude") or [],
            "steps": row["steps"],
            "references": [],
            "tier": "draft",
            "keywords": row["keywords"],
            # Explicit and exclusive: the strong-format floor must not infer a
            # neighbouring product's format from a shared word, and a route
            # word alone must not fire a document detector.
            "body_formats": [row["format"]],
            "body_formats_required": True,
        }
        path = OUT / f"{row['id']}.yaml"
        path.write_text(
            yaml.safe_dump(pb, sort_keys=False, allow_unicode=True,
                           width=100),
            encoding="utf-8")
        written += 1
    print(f"wrote {written} drafts to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
