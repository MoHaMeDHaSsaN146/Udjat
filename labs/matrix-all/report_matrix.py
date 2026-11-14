"""Render labs/matrix-all/results-<label>.json as the review tables.

    python labs/matrix-all/report_matrix.py [--label run] [--source SRC]
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent


def evidence(route: dict, expect: set) -> str:
    rows = route.get("evidence") or []
    if not rows:
        return "-"
    bits = []
    for item in rows[:3]:
        playbook, score = item.split(":", 2)[:2]
        mark = "*" if playbook in expect else "?"
        bits.append(f"{mark}{playbook}@{float(score):.3f}")
    extra = len(rows) - len(bits)
    return ", ".join(bits) + (f" +{extra}" if extra > 0 else "")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="run")
    ap.add_argument("--source")
    ap.add_argument("--full", action="store_true",
                    help="one line per class instead of per-source tables")
    args = ap.parse_args()
    data = json.loads((HERE / f"results-{args.label}.json").read_text("utf-8"))
    rows = data["rows"]
    if args.source:
        rows = [r for r in rows if r["source"] == args.source]

    by_source: dict[str, list] = defaultdict(list)
    for row in rows:
        by_source[row["source"] or "?"].append(row)

    for source in sorted(by_source):
        print(f"\n## {source}")
        print(f"{'class':52} {'exact':34} {'renamed':26} {'decoy':26}")
        for row in sorted(by_source[source], key=lambda r: r["class"]):
            r = row["result"]
            expect = set(row["expect"])

            def mark(key):
                ok = r[key + "_ok"]
                tag = "-" if ok is None else ("OK " if ok else "MISS")
                return f"{tag} {evidence(r[key], expect)}"

            decoy_tag = "clean" if r["decoy_clean"] else "FP  "
            print(f"{row['class'][:52]:52} {mark('exact')[:34]:34} "
                  f"{mark('renamed')[:26]:26} "
                  f"{decoy_tag} {evidence(r['decoy'], expect)}"[:160])

    totals = data["totals"]
    print(f"\nTOTAL classes={data['classes']} routes={data['routes']} "
          f"exact {totals.get('exact_ok', 0)}/{totals.get('exact_total', 0)} "
          f"renamed {totals.get('renamed_ok', 0)}/{totals.get('renamed_total', 0)} "
          f"decoy {totals.get('decoy_clean', 0)}/{totals.get('decoy_total', 0)}")

    print("\n## exact misses (with what fired instead)")
    for row in rows:
        r = row["result"]
        if r["exact_ok"] is False:
            print(f"  {row['source']:18} {row['class'][:44]:44} "
                  f"expect={row['expect'][:2]} got={evidence(r['exact'], set(row['expect']))}")

    print("\n## renamed misses")
    for row in rows:
        r = row["result"]
        if r["exact_ok"] and r["renamed_ok"] is False:
            print(f"  {row['source']:18} {row['class'][:44]:44} "
                  f"expect={row['expect'][:2]} got={evidence(r['renamed'], set(row['expect']))}")

    print("\n## decoy false positives")
    wrong = Counter()
    for row in rows:
        r = row["result"]
        if not r["decoy_clean"]:
            for s in r["decoy"].get("evidence") or []:
                wrong[s.split(":", 1)[0]] += 1
            print(f"  {row['source']:18} {row['class'][:40]:40} "
                  f"fired={evidence(r['decoy'], set(row['expect']))} "
                  f"path={r['decoy']['path']}")
    print("\n## decoy FPs by playbook")
    for playbook, count in wrong.most_common():
        print(f"  {count:3}  {playbook}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
