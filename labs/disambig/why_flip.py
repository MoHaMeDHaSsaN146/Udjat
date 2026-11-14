"""Why did one route's top-1 change between two configurations?

`measure_layer.py` reports the named moves; this prints the arithmetic behind a
single one — every band member's plain cosine, its discriminator hits, its
`negative_control` cosine and its JSON-key Jaccard, then the same four numbers
for the configuration under test. It exists because a reorder must always be
traceable to the one component that moved it, and because a *lost* improvement
(the case that makes a mechanism harmful) leaves no trace in the moves list at
all.

    python labs/disambig/why_flip.py --role exact --path /forgot-password \
        --neg-lambda 0.5
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs/matrix-all"))

from app import playbook_engine as pe  # noqa: E402
from app.disambiguation import rerank  # noqa: E402
from app.disambiguation.schema import load_corpus  # noqa: E402

import lab_app  # noqa: E402
from measure_layer import by_route, load_project  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", default="exact")
    ap.add_argument("--path", required=True)
    ap.add_argument("--project-prefix", default="matrix-all")
    ap.add_argument("--corpus", default=None)
    ap.add_argument("--no-discriminators", action="store_true")
    ap.add_argument("--gamma", type=float, default=None)
    ap.add_argument("--neg-lambda", type=float, default=None)
    ap.add_argument("--neg-threshold", type=float, default=None)
    ap.add_argument("--key-weight", type=float, default=None)
    args = ap.parse_args()

    entries, errors = load_corpus(path=args.corpus,
                                  known_classes={pb.id for pb in pe.load_playbooks()})
    for err in errors:
        print(f"corpus error: {err}")
    if args.no_discriminators:
        entries = [e.model_copy(update={"discriminators": []}) for e in entries]

    findings, playbooks, scan = load_project(f"{args.project_prefix}-{args.role}")
    base = pe.match_all(playbooks, findings)
    # `rerank_all` derives the field-name vocabulary from the findings it is
    # given, so a single-finding replay must do the same or the JSON-key feature
    # measures 0.000 everywhere and the dump lies about it.
    key_vocab: set[str] = set()
    for finding in findings:
        key_vocab |= rerank.finding_json_keys(finding)
    _, manifest = lab_app.build_routes((args.role,), include_regressions=False)
    # The renamed role's routes carry a long filler segment after the /x/NNN/
    # prefix, so a prefix match is what selects them; exact equality is kept for
    # the routes that have no filler.
    def matches(manifest_path: str) -> bool:
        clean = manifest_path.split("?")[0]
        return (clean == args.path.rstrip("/")
                or clean == args.path
                or clean.startswith(args.path))

    wanted = {p: e for p, e in manifest.items() if matches(p)}
    if not wanted:
        print(f"{args.path} is not a route in role {args.role}")
        return 2

    routes = by_route(base, findings, wanted)
    for path, suggestions in routes.items():
        finding = next(f for f in findings if f["id"] == suggestions[0].finding_id)
        print(f"== {path}  finding={finding['id']}  "
              f"expect={sorted(wanted[path].get('expect') or [])} "
              f"class={wanted[path].get('class')}")
        print(f"   rank order (match_all): "
              f"{[(s.playbook_id, s.score) for s in suggestions]}")
        layer = rerank.Disambiguator(
            None, entries,
            key_vocab=key_vocab,
            **{k: v for k, v in (("gamma", args.gamma),
                                 ("neg_lambda", args.neg_lambda),
                                 ("neg_threshold", args.neg_threshold),
                                 ("key_weight", args.key_weight)) if v is not None})
        from app.disambiguation.embed import from_env
        layer.embedder = from_env()
        layer.provider = getattr(layer.embedder, "name", "none")
        _, decision = layer.rerank(finding, suggestions)
        print(f"   reason={decision.reason}  band={decision.band}")
        print(f"   {'class':44} {'base':>6} {'hits':>6} {'neg':>6} {'keys':>6} "
              f"{'final':>6}")
        for pid in decision.band:
            print(f"   {pid[:44]:44} {decision.similarity.get(pid, 0):6.3f} "
                  f"{len(decision.discriminator_hits.get(pid) or []):6d} "
                  f"{decision.negative_similarity.get(pid, 0):6.3f} "
                  f"{decision.key_similarity.get(pid, 0):6.3f} "
                  f"{decision.final_similarity.get(pid, 0):6.3f}")
        print(f"   after: {decision.after}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
