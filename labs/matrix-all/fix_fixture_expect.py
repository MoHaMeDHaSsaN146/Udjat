"""Make each fixture's `expect` list include the class the fixture is keyed on.

A fixture's `class_key` is the draft the scenario was harvested for; its `expect`
list is what the source lab declared. When the two disagree — the harvested
class came from a different lab than the one that declared the expectation — the
fixture ends up saying "the broad alias is acceptable, the specific class is
not", even though `run_matrix.verdict()` quietly adds `class` back:

    if row["class"] in (ids or set()):
        expect.add(row["class"])

Measured 2026-10-26: 32 of 195 fixtures had `class_key` outside `expect`, 24 of
them with a non-empty expectation. `/server-status` is the visible one: the
manifest accepted `apache-status-page-anonymous-access` only, so a move to
`opencode4-apache-server-status` (the class the fixture was built for, and a
living playbook) read as a strict regression in `measure_layer.py` while the
harness called it neutral. Two different answers for the same row is the defect;
the fix is to make the data say what the harness already assumes.

Only rows with a non-empty `expect` are touched: an empty list marks a fixture
that deliberately expects nothing (behavioural / no living draft), and adding to
it would silently make that route scorable.

    python labs/matrix-all/fix_fixture_expect.py [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures.json"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    ids = {pb.id for pb in pe.load_playbooks()}
    data = json.loads(FIXTURES.read_text(encoding="utf-8"))
    rows = data["classes"]
    changed = []
    for row in rows:
        key = row.get("class_key")
        expect = list(row.get("expect") or [])
        if not key or not expect or key not in ids or key in expect:
            continue
        row["expect"] = sorted(set(expect) | {key})
        changed.append({"class": key, "path": row.get("path"),
                        "before": expect, "after": row["expect"]})

    print(f"fixtures: {len(rows)}  changed: {len(changed)}")
    for item in changed:
        print(f"  {item['path']:26} {item['class']:48} "
              f"{len(item['before'])} -> {len(item['after'])}")
    if args.dry_run:
        print("dry run: not written")
        return 0
    FIXTURES.write_text(json.dumps(data, indent=1), encoding="utf-8")
    print(f"wrote {FIXTURES}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
