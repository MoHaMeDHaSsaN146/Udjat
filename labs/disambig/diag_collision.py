"""Why did the layer pick the wrong class? Diagnose one collision, by name.

The brief for this round forbids editing before the diagnosis is written down.
This script produces that diagnosis for a specific (route, class A, class B)
triple:

  1. the exact text that was embedded for the finding (the layer never sees the
     response body — only what `finding_text` reconstructs from metadata)
  2. every feature the two corpus entries SHARE, ranked by the weight
     `lexical-v2` actually gives it
  3. every feature only one entry has — the material a discriminator would be
     built from — ranked the same way
  4. which of the finding's features land on each side

    python labs/disambig/diag_collision.py --role renamed --path /x/085/ \
        --a broad-vault-seal-status-anonymous --b elasticsearch-unauth-api
"""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs/matrix-all"))

from app import playbook_engine as pe  # noqa: E402
from app.disambiguation.embed import LexicalEmbedder  # noqa: E402
from app.disambiguation.rerank import finding_text  # noqa: E402
from app.disambiguation.schema import load_corpus  # noqa: E402

import lab_app  # noqa: E402
from measure_layer import by_route, load_project  # noqa: E402


def weighted(feats: list[tuple[str, float]]) -> dict[str, float]:
    """The same accumulation `LexicalEmbedder.embed` does, exposed per feature.

    `lexical-v2` adds `1 + log(1 + accumulated)` into one hashed slot, so this
    is the contribution of each feature to the vector it produces.
    """
    acc: dict[str, float] = {}
    for feat, weight in feats:
        acc[feat] = acc.get(feat, 0.0) + weight
    return {feat: 1.0 + math.log(1.0 + w) for feat, w in acc.items()}


def show(title: str, pairs: list[tuple[str, float, float]], limit: int = 18) -> None:
    print(f"\n  {title}")
    if not pairs:
        print("    (none)")
        return
    for feat, wa, wb in pairs[:limit]:
        print(f"    {feat:34} A={wa:5.2f}  B={wb:5.2f}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", default="renamed")
    ap.add_argument("--path", required=True)
    ap.add_argument("--a", required=True, help="class the layer moved away from")
    ap.add_argument("--b", required=True, help="class the layer moved to")
    ap.add_argument("--project-prefix", default="matrix-all")
    args = ap.parse_args()

    entries, errors = load_corpus(known_classes={pb.id for pb in pe.load_playbooks()})
    if errors:
        print("corpus errors:", errors[:3])
    by_class = {e.label: e for e in entries}
    ea, eb = by_class.get(args.a), by_class.get(args.b)
    if not ea or not eb:
        print(f"missing corpus entry: a={bool(ea)} b={bool(eb)}")
        return 2

    emb = LexicalEmbedder()
    fa, fb = weighted(emb._features(ea.evidence)), weighted(emb._features(eb.evidence))

    findings, playbooks, _ = load_project(f"{args.project_prefix}-{args.role}")
    base = pe.match_all(playbooks, findings)
    _, manifest = lab_app.build_routes((args.role,), include_regressions=False)
    routes = by_route(base, findings, {p: e for p, e in manifest.items()
                                       if e["role"] == args.role})
    group = routes.get(args.path) or []
    if not group:
        print(f"no suggestions for {args.path}")
        return 2
    finding = {f["id"]: f for f in findings}[group[0].finding_id]
    text = finding_text(finding)
    ff = weighted(emb._features(text))

    print(f"== {args.role} {args.path} ==")
    print(f"  A (moved away from): {args.a}")
    print(f"  B (moved to)       : {args.b}")
    print(f"  band: {[s.playbook_id for s in group]}")

    print("\n== finding text embedded for this route ==")
    print(f"  {text}")

    print("\n== A evidence ==")
    print(f"  {ea.evidence}")
    print("\n== B evidence ==")
    print(f"  {eb.evidence}")

    shared = [(f, fa[f], fb[f]) for f in set(fa) & set(fb)]
    shared.sort(key=lambda row: (-(row[1] + row[2]), row[0]))
    show(f"features shared by both entries ({len(shared)}) — ranked by lexical-v2 weight",
         shared)

    only_a = sorted(((f, fa[f], 0.0) for f in set(fa) - set(fb)),
                    key=lambda row: (-row[1], row[0]))
    only_b = sorted(((f, fb[f], 0.0) for f in set(fb) - set(fa)),
                    key=lambda row: (-row[1], row[0]))
    show(f"features only A has ({len(only_a)}) — the discriminators that exist",
         only_a, limit=14)
    show(f"features only B has ({len(only_b)})", only_b, limit=14)

    hit_a = sorted(((f, ff[f], fa[f]) for f in set(ff) & set(fa)),
                   key=lambda row: (-row[1], row[0]))
    hit_b = sorted(((f, ff[f], fb[f]) for f in set(ff) & set(fb)),
                   key=lambda row: (-row[1], row[0]))
    show(f"finding features found in A ({len(hit_a)}) — by finding weight", hit_a)
    show(f"finding features found in B ({len(hit_b)})", hit_b, limit=14)

    # The number the layer actually decides on.
    from app.disambiguation.embed import cosine
    va, vb, vt = emb.embed([ea.evidence, eb.evidence, text])
    print("\n== the decision ==")
    print(f"  cosine(A entry, B entry) = {cosine(va, vb):.4f}  "
          f"(how alike the two exemplars already are)")
    print(f"  cosine(finding, A)       = {cosine(vt, va):.4f}")
    print(f"  cosine(finding, B)       = {cosine(vt, vb):.4f}")
    print(f"  A-only features present in finding: "
          f"{sum(1 for f in set(fa) - set(fb) if f in ff)}/{len(set(fa) - set(fb))}")
    print(f"  B-only features present in finding: "
          f"{sum(1 for f in set(fb) - set(fa) if f in ff)}/{len(set(fb) - set(fa))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
