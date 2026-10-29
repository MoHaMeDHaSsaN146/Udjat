"""Which classes does the layer need evidence for, measured rather than guessed.

The layer can only break a tie between classes that have a corpus entry. So the
question "what do I add next?" is answerable: take every route in the recorded
matrix where the expected class sits inside a near-tie band, and report whether
that class has an entry.

Reads `results-hdr.json` (the newest 561-route run) for the suggestion lists and
`app/disambiguation/corpus.jsonl` for coverage, and prints the shopping list
ordered by how many tied routes the class would unlock.

    python labs/disambig/gap_list.py [--results PATH] [--delta 0.05]
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402
from app.disambiguation.schema import load_corpus  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(ROOT / "labs/matrix-all/results-hdr.json"))
    ap.add_argument("--delta", type=float, default=0.05)
    args = ap.parse_args()

    data = json.loads(Path(args.results).read_text(encoding="utf-8"))
    ids = {pb.id for pb in pe.load_playbooks()}
    entries, problems = load_corpus(known_classes=ids)
    covered = collections.Counter(e.label for e in entries)

    tied = collections.Counter()          # class -> routes where it is in a band
    tied_first = collections.Counter()    # class -> routes where it is in a band but not rank 1
    missing = collections.Counter()       # expected class -> routes it would unlock
    total_bands = 0
    bands_with_expected = 0

    for row in data["rows"]:
        expect = set(row.get("expect") or [])
        for role, route in (row.get("routes") or {}).items():
            plays = route.get("suggestions") or []
            if len(plays) < 2:
                continue
            top = max(s["score"] for s in plays)
            band = [s for s in plays if top - s["score"] <= args.delta]
            if len(band) < 2:
                continue
            total_bands += 1
            band_ids = [s["playbook"] for s in band]
            for pid in band_ids:
                tied[pid] += 1
                if pid != plays[0]["playbook"]:
                    tied_first[pid] += 1
            present = [pid for pid in band_ids if pid in expect]
            if present:
                bands_with_expected += 1
                for pid in present:
                    if covered.get(pid, 0) < 2:
                        # <2 exemplars means the class cannot be judged on its
                        # own even when it has one entry (min_entries gate).
                        missing[pid] += 1

    print(f"bands (delta={args.delta}) across {len(data['rows'])} classes: {total_bands}")
    print(f"bands containing the expected class: {bands_with_expected}")
    print(f"corpus: {len(entries)} entries over {len(covered)} classes, "
          f"{sum(1 for c in covered.values() if c >= 2)} with >=2 exemplars\n")
    print("expected classes that sit in a tie but cannot be judged "
          "(entries needed, routes unlocked):")
    for pid, count in missing.most_common(40):
        have = covered.get(pid, 0)
        print(f"  {pid:58} have={have} unlocks={count}")

    print("\nclasses most often tied at all (band members, not rank 1):")
    for pid, count in tied_first.most_common(15):
        print(f"  {pid:58} ties={count} entries={covered.get(pid, 0)}")
    if problems:
        print(f"\ncorpus problems: {problems}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
