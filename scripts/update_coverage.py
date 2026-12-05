"""Write ``labs/techniques/coverage.json`` from the classifier.

The matrix uses the status vocabulary the operator's directive requires:
``automated_finding`` (never used here: a candidate is not a finding),
``bounded_probe`` (an executable read-only card with a lab fixture),
``session_assisted`` (executable but needs an operator session),
``suggestion_only`` (usable probe, missing named facts),
``manual`` (dossier), and ``blocked`` (named capability gap or invalid).

Run on Kali after a card change::

    python scripts/update_coverage.py --write
    python scripts/update_coverage.py --check
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.techniques.classify import classify_directory  # noqa: E402
from app.techniques.loader import load_packs  # noqa: E402

DEST = ROOT / "labs" / "techniques" / "coverage.json"
STATUS_ORDER = ("bounded_probe", "session_assisted", "suggestion_only",
                "manual", "blocked")


def build() -> dict:
    report = classify_directory()
    loaded = load_packs(root=ROOT)
    packs = {pack.id: pack for pack in loaded.packs}
    cards: list[dict] = []
    for verdict in report.verdicts:
        pack = packs.get(verdict.pack_id)
        if pack is None:
            status, reason = "blocked", "pack could not be loaded"
            row = {"id": verdict.pack_id}
        else:
            reason = verdict.reason
            if verdict.output_kind == "executable":
                status = ("session_assisted"
                          if pack.safety_class == "auth_attempt"
                          or pack.requires_second_confirmation
                          else "bounded_probe")
            elif verdict.output_kind == "reference":
                status = "manual"
            elif verdict.output_kind == "suggestion":
                status = "suggestion_only"
            else:
                status = "blocked"
            row = {
                "id": pack.id,
                "title": pack.title,
                "category": pack.category,
                "tier": pack.tier,
                "safety_class": pack.safety_class,
                "fixture": pack.lab_fixture,
            }
        row.update({"status": status, "reason": reason})
        cards.append(row)
    counts = {name: sum(1 for card in cards if card["status"] == name)
              for name in STATUS_ORDER}
    return {
        "pack": "labs/techniques",
        "generated_by": "scripts/update_coverage.py",
        "cards": len(cards),
        "counts": counts,
        "errors": [{"path": str(path), "message": message}
                   for path, message in report.errors],
        "items": sorted(cards, key=lambda card: card["id"]),
    }


def _rendered() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    text = _rendered()
    if args.write:
        DEST.write_text(text, encoding="utf-8")
        print(f"wrote {DEST.relative_to(ROOT)}")
        return 0
    if not DEST.is_file() or DEST.read_text(encoding="utf-8") != text:
        print("coverage matrix is stale; run scripts/update_coverage.py --write")
        return 1
    print("coverage matrix is current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
