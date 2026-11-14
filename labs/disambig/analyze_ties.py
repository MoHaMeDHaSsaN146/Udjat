"""How are the near-tie candidate sets composed?

The disambiguation layer can only act where two candidates are close enough
that the tier score does not separate them. This script measures that
population on a stored matrix run and, for every tie, asks the question that
decides whether the layer has anything to do:

    are the tied drafts two names for the SAME class (redundancy), or two
    genuinely DIFFERENT classes competing for one piece of evidence?

Same-class is measured by similarity of the draft's own text (indicator +
technique + keywords + body_formats). Two proxies are computed and the larger
wins:

  - token Jaccard: word overlap. Under-detects near-duplicates whose wording
    diverges ("phpinfo page exposed" vs "php-info page exposure check" scores
    0.29 while being one class).
  - character-trigram Jaccard: catches the hyphenation/spelling variants the
    token view misses, at the cost of over-crediting shared vocabulary.

Both numbers are printed for every tie so the split can be checked by eye
rather than trusted. A tie is called "same class" when the larger proxy is
>= 0.5. This is a heuristic, not ground truth.

    python labs/disambig/analyze_ties.py [--results PATH] [--delta 0.05]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402

STOP = {
    "the", "and", "for", "with", "from", "that", "this", "into", "when",
    "then", "your", "have", "will", "must", "should", "using", "against",
    "only", "never", "after", "before", "while", "where", "which", "also",
    "response", "request", "endpoint", "server", "page", "check", "verify",
    "contains", "confirm", "returns", "return", "same", "both", "each",
}


def tokens(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]{3,}", (text or "").lower())
            if w not in STOP}


def draft_text(pb) -> str:
    return " ".join(str(x or "") for x in (
        pb.trigger.indicator, pb.trigger.context, pb.technique,
        " ".join(pb.keywords or []), " ".join(pb.body_formats or [])))


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def trigrams(text: str) -> set[str]:
    text = re.sub(r"[^a-z0-9]+", "", (text or "").lower())
    return {text[i:i + 3] for i in range(len(text) - 2)} if len(text) >= 3 else set()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(
        ROOT / "labs/matrix-all/results-final187c.json"))
    ap.add_argument("--delta", type=float, default=0.05)
    args = ap.parse_args()

    data = json.loads(Path(args.results).read_text(encoding="utf-8"))
    books = {pb.id: pb for pb in pe.load_playbooks()}
    texts = {pid: tokens(draft_text(pb)) for pid, pb in books.items()}
    tri = {pid: trigrams(draft_text(pb)) for pid, pb in books.items()}

    same, cross, missing = [], [], []
    for row in data["rows"]:
        expect = set(row["expect"])
        for role in ("exact", "renamed", "decoy"):
            route = (row.get("routes") or {}).get(role) or {}
            sugs = sorted(route.get("suggestions") or [],
                          key=lambda s: -s["score"])
            if len(sugs) < 2:
                continue
            top = sugs[0]["score"]
            band = [s for s in sugs if top - s["score"] <= args.delta]
            if len(band) < 2:
                continue
            ids = [s["playbook"] for s in band]
            if not all(i in texts for i in ids):
                missing.append((row["class"], role, ids))
                continue
            # worst pairwise overlap inside the band: the tie is "same class"
            # only if every pair is close, not just one lucky pair.
            worst_tok = min(jaccard(texts[a], texts[b])
                            for i, a in enumerate(ids) for b in ids[i + 1:])
            worst_tri = min(jaccard(tri[a], tri[b])
                            for i, a in enumerate(ids) for b in ids[i + 1:])
            best = max(worst_tok, worst_tri)
            rec = {"class": row["class"], "role": role, "band": band,
                   "expect": sorted(expect), "worst_overlap": round(best, 3),
                   "tok": round(worst_tok, 3), "tri": round(worst_tri, 3)}
            (same if best >= 0.5 else cross).append(rec)

    def show(title, rows):
        print(f"\n=== {title} ({len(rows)}) ===")
        for r in rows:
            exp_hit = [p for p, _ in [(s["playbook"], s["score"])
                                      for s in r["band"]] if p in r["expect"]]
            print(f"  {r['class'][:34]:34} {r['role']:8} "
                  f"tok={r['tok']:.2f} tri={r['tri']:.2f} "
                  f"expect_in_band={'yes' if exp_hit else 'no ':3} "
                  + ", ".join(f"{s['playbook']}={s['score']:.3f}"
                              for s in r["band"]))

    show("same-class (redundant drafts)", same)
    show("cross-class (real disambiguation)", cross)
    if missing:
        show("band member not in library", missing)

    total = len(same) + len(cross)
    print(f"\nties measured        : {total}")
    print(f"same-class           : {len(same)}")
    print(f"cross-class          : {len(cross)}")
    if total:
        print(f"share cross-class    : {len(cross) / total:.2f}")
    exp_absent = sum(1 for r in cross if not any(
        s["playbook"] in r["expect"] for s in r["band"]))
    print(f"cross-class ties where the expected class is NOT in the band: "
          f"{exp_absent}/{len(cross)}")
    # The fixable set: expected class present in the band, but not ranked
    # first. This is the ONLY population where a re-ranker can score a win.
    fixable = [r for r in cross + same
               if any(s["playbook"] in r["expect"] for s in r["band"])
               and r["band"][0]["playbook"] not in r["expect"]]
    print(f"ties where expected is in the band but NOT top-1 (max fixable "
          f"set): {len(fixable)}")
    for r in fixable:
        print(f"  {r['class'][:34]:34} {r['role']:8} "
              f"top1={r['band'][0]['playbook']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
