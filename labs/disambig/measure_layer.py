"""Offline before/after for the disambiguation layer, on stored matrix findings.

This re-scores an existing matrix scan with and without the layer. It is the
controlled measurement: same findings, same playbooks, same matcher, only the
reordering differs, so any change is attributable to the layer alone.

Why an offline replay rather than a second 561-route scan: the layer is a pure
function of `(findings, match_all output)`. `run_matrix.py --disambiguate` calls
exactly `rerank_all(findings, match_all(...))` on the same findings, so replaying
those two calls over the persisted findings of the baseline scan computes the
same thing — with zero scan-to-scan variance (a second live scan of 187 routes
took 2 h 54 min on this machine, and re-scanning would also re-roll the
population-relative tier scores). The replay is validated against the recorded
run: `--results` cross-checks that the recomputed baseline ordering matches the
ordering the scan actually wrote.

Reported per role:
  - set identity: the layer must not add or remove a single suggestion
  - top-1: the highest-ranked suggestion for each route, before and after
  - named cases: every route whose top-1 moved, with the decision that moved it
  - decisions: how many ties it acted on, and why it declined

    python labs/disambig/measure_layer.py [--roles exact] [--results PATH]
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs/matrix-all"))

from app import db, playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.disambiguation import rerank_all  # noqa: E402
from app.disambiguation.schema import load_corpus  # noqa: E402

import lab_app  # noqa: E402


def route_key(path: str) -> list[str]:
    path = (path or "").split("?")[0]
    keys = [path]
    if path.endswith("/") and len(path) > 1:
        keys.append(path[:-1])
    else:
        keys.append(path + "/")
    return keys


def load_project(name: str, db_path: Path | None = None):
    path = db_path if db_path is not None else PROJECTS_DIR / name / "project.db"
    scans = db.list_scans(path, limit=1)
    if not scans:
        raise FileNotFoundError(f"no scan in {path}")
    scan = scans[0]
    if scan.get("finished_at") is None:
        raise RuntimeError(f"{name} scan still running (id={scan['id']}) — "
                           f"measuring it would read a half-written project")
    findings = db.get_scan_findings(path, scan["id"])
    playbooks = list(pe.load_playbooks())
    return findings, playbooks, scan


def by_route(suggestions, findings, manifest) -> dict[str, list]:
    """path -> suggestions, using the same mapping as run_matrix.analyse()."""
    out: dict[str, list] = defaultdict(list)
    lookup = {f["id"]: f for f in findings}
    for suggestion in suggestions:
        value = suggestion.finding_value or ""
        path = value.split("?")[0]
        for key in route_key(path):
            if key in manifest:
                out[key].append(suggestion)
                break
        else:
            finding = lookup.get(suggestion.finding_id)
            if finding:
                for key in route_key(finding.get("endpoint_path") or ""):
                    if key in manifest:
                        out[key].append(suggestion)
                        break
    return out


def make_embedder(kind: str):
    """Explicit provider for the ablation, or None to use the configured one.

    `--lexical` exists so the three configurations differ in exactly one thing
    and the report can name which one produced a number: `lexical-v2` (flat
    tf), `lexical-v3` (TF-IDF + char 4-grams), `lexical-v3-nochar` (TF-IDF
    only). Empty means `from_env()`, i.e. whatever production would use.
    """
    if not kind:
        return None
    from app.disambiguation.embed import LexicalEmbedder
    from app.disambiguation.lexical_v3 import TfidfLexicalEmbedder
    if kind == "lexical-v2":
        return LexicalEmbedder()
    if kind == "lexical-v3":
        return TfidfLexicalEmbedder()
    if kind == "lexical-v3-nochar":
        return TfidfLexicalEmbedder(use_char=False)
    raise SystemExit(f"unknown --lexical {kind!r}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--roles", default="exact,renamed,decoy")
    ap.add_argument("--results", default=None,
                    help="optional matrix results JSON to validate the replay against")
    ap.add_argument("--project-prefix", default="matrix-all")
    ap.add_argument("--lexical", default="",
                    help="lexical-v2 | lexical-v3 | lexical-v3-nochar")
    ap.add_argument("--gamma", type=float, default=None,
                    help="discriminator bonus weight (default: the layer's own)")
    ap.add_argument("--neg-lambda", type=float, default=None,
                    help="subtract lambda*cosine(finding, negative_control)")
    ap.add_argument("--neg-threshold", type=float, default=None,
                    help="disqualify a class whose negative control scores above this")
    ap.add_argument("--key-weight", type=float, default=None,
                    help="weight on the JSON-key Jaccard feature")
    ap.add_argument("--no-discriminators", action="store_true",
                    help="strip the hand-written discriminators (isolation)")
    ap.add_argument("--corpus", default=None,
                    help="corpus file to load instead of the shipped one "
                         "(e.g. labs/disambig/corpus-pre-exemplars.jsonl, the "
                         "44-entry snapshot, so an exemplar can be measured "
                         "against the corpus that did not yet have it)")
    ap.add_argument("--show-all", action="store_true",
                    help="list every band decision, not just the moves")
    ap.add_argument("--db", default=None,
                    help="measure one frozen snapshot instead of the live "
                         "projects (labs/matrix-all/snapshots/*.db); requires "
                         "exactly one --roles value, because a snapshot holds "
                         "one role. This is the stable baseline the brief "
                         "asks for: the file cannot change under you")
    args = ap.parse_args()

    embedder = make_embedder(args.lexical)
    layer_kwargs = {} if args.gamma is None else {"gamma": args.gamma}
    if args.neg_lambda is not None:
        layer_kwargs["neg_lambda"] = args.neg_lambda
    if args.neg_threshold is not None:
        layer_kwargs["neg_threshold"] = args.neg_threshold
    if args.key_weight is not None:
        layer_kwargs["key_weight"] = args.key_weight

    entries, corpus_errors = load_corpus(
        path=args.corpus,
        known_classes={pb.id for pb in pe.load_playbooks()})
    if corpus_errors:
        print(f"corpus errors: {corpus_errors}")
    if args.no_discriminators:
        entries = [e.model_copy(update={"discriminators": []}) for e in entries]
    n_disc = sum(1 for e in entries if e.discriminators)
    print(f"== provider: {getattr(embedder, 'name', 'from_env()')} "
          f"gamma={args.gamma if args.gamma is not None else 'default'} "
          f"neg_lambda={args.neg_lambda} neg_threshold={args.neg_threshold} "
          f"key_weight={args.key_weight} "
          f"corpus={Path(args.corpus).name if args.corpus else 'shipped'} "
          f"entries={len(entries)} with_discriminators={n_disc} ==")

    roles = [r.strip() for r in args.roles.split(",") if r.strip()]
    if args.db and len(roles) != 1:
        raise SystemExit("--db holds one role; pass a single --roles value")
    _, manifest = lab_app.build_routes(tuple(roles), include_regressions=False)

    recorded = {}
    if args.results:
        data = json.loads(Path(args.results).read_text(encoding="utf-8"))
        for row in data["rows"]:
            for role, route in (row.get("routes") or {}).items():
                recorded[(role, route.get("path"))] = route

    totals = collections.Counter()
    changes: list[dict] = []
    decline = collections.Counter()
    bands = collections.Counter()

    for role in roles:
        project = f"{args.project_prefix}-{role}"
        db_path = Path(args.db) if args.db else None
        try:
            findings, playbooks, scan = load_project(project, db_path=db_path)
        except (IndexError, FileNotFoundError, RuntimeError) as exc:
            print(f"[{role}] {project}: {exc} — skipped")
            continue

        base = pe.match_all(playbooks, findings)
        after, decisions = rerank_all(findings, base, embedder=embedder,
                                       entries=entries, **layer_kwargs)
        for decision in decisions:
            # Keep the whole reason for fallbacks (the specific cause is the
            # evidence that the layer declines instead of guessing) and only
            # the leading phrase for the routine outcomes.
            key = (decision.reason if decision.reason.startswith("fallback")
                   else decision.reason.split(":")[0])
            decline[key] += 1
            bands[len(decision.band)] += 1
            # Invariant 2: a candidate outside the tie band keeps its exact
            # position. This is what "never overrides the tier decision" means
            # operationally, so it is checked, not asserted.
            fixed = all(after_pid == before_pid
                        for before_pid, after_pid in zip(decision.before,
                                                         decision.after)
                        if before_pid not in decision.band)
            totals[f"{role}_nonband_fixed"] += int(fixed)
            totals[f"{role}_decisions"] += 1
            if len(decision.band) >= 2:
                totals[f"{role}_band_members"] += len(decision.band)
                totals[f"{role}_band_covered"] += len(decision.similarity)

        base_set = {(s.finding_id, s.playbook_id) for s in base}
        after_set = {(s.finding_id, s.playbook_id) for s in after}
        totals[f"{role}_findings"] = len(findings)
        totals[f"{role}_suggestions"] = len(base)
        totals[f"{role}_set_added"] = len(after_set - base_set)
        totals[f"{role}_set_removed"] = len(base_set - after_set)
        # Ordering identity: the multiset of (finding, playbook) is unchanged,
        # and the sequence must be a permutation of the baseline sequence.
        totals[f"{role}_order_preserved"] = int(
            collections.Counter((s.finding_id, s.playbook_id) for s in base)
            == collections.Counter((s.finding_id, s.playbook_id) for s in after))

        role_manifest = {p: e for p, e in manifest.items() if e["role"] == role}
        before_map = by_route(base, findings, role_manifest)
        after_map = by_route(after, findings, role_manifest)
        decision_by_finding = {d.finding_id: d for d in decisions}

        for path, entry in sorted(role_manifest.items()):
            # Two expectation sets, both reported:
            #   strict  = the classes the fixture declares (manifest `expect`)
            #   harness = strict + the fixture's own class, because
            #             run_matrix.verdict() treats the earned draft as an
            #             equally valid expectation.
            # A move between two harness-accepted classes is "sideways" there
            # but can still be a strict regression, so both are counted.
            strict = set(entry.get("expect") or [])
            expect = set(strict)
            if entry.get("class"):
                expect.add(entry["class"])
            before = before_map.get(path) or []
            after_r = after_map.get(path) or []
            if not before:
                totals[f"{role}_routes_without_suggestion"] += 1
                continue
            totals[f"{role}_routes"] += 1
            top_before = before[0].playbook_id
            top_after = after_r[0].playbook_id if after_r else None
            # Set-level metric: run_matrix's `*_ok` is "any accepted class is
            # in the suggestion set". A reorder-only layer cannot move this,
            # so before and after must be identical — that is the guard the
            # brief asks for ("136/153 must not change").
            if not entry.get("behavioral") and expect:
                plays_before = {s.playbook_id for s in before}
                plays_after = {s.playbook_id for s in after_r}
                totals[f"{role}_scorable"] += 1
                totals[f"{role}_fired_before"] += int(bool(plays_before & expect))
                totals[f"{role}_fired_after"] += int(bool(plays_after & expect))
            totals[f"{role}_top1_before"] += int(top_before in expect)
            totals[f"{role}_top1_after"] += int(top_after in expect)
            if strict:
                totals[f"{role}_strict_total"] += 1
                totals[f"{role}_strict_before"] += int(top_before in strict)
                totals[f"{role}_strict_after"] += int(top_after in strict)
            # Replay fidelity: does the recomputed baseline match the scan?
            rec = recorded.get((role, path))
            if rec is not None:
                totals[f"{role}_replay_checked"] += 1
                totals[f"{role}_replay_match"] += int(
                    [s["playbook"] for s in rec.get("suggestions") or []]
                    == [s.playbook_id for s in before])
            if top_before == top_after:
                continue
            decision = decision_by_finding.get(before[0].finding_id)
            changes.append({
                "role": role, "class": entry["class"], "path": path,
                "before": top_before, "after": top_after,
                "expect": sorted(expect), "strict": sorted(strict),
                "band": list(decision.band) if decision else [],
                "probabilities": ({k: round(v, 3) for k, v in
                                   decision.probabilities.items()} if decision else {}),
                "similarity": ({k: round(v, 3) for k, v in
                                decision.similarity.items()} if decision else {}),
                "final_similarity": ({k: round(v, 3) for k, v in
                                      decision.final_similarity.items()}
                                     if decision else {}),
                "discriminator_hits": (dict(decision.discriminator_hits)
                                       if decision else {}),
                "negative_similarity": ({k: round(v, 3) for k, v in
                                         decision.negative_similarity.items()}
                                        if decision else {}),
                "key_similarity": ({k: round(v, 3) for k, v in
                                    decision.key_similarity.items()}
                                   if decision else {}),
                "improved": top_after in expect and top_before not in expect,
                "regressed": top_before in expect and top_after not in expect,
                "improved_strict": bool(strict) and top_after in strict
                                   and top_before not in strict,
                "regressed_strict": bool(strict) and top_before in strict
                                    and top_after not in strict,
            })

    print("== set identity (must be 0/0) ==")
    for role in roles:
        if not totals[f"{role}_suggestions"]:
            continue
        print(f"  {role:8} findings={totals[f'{role}_findings']:4} "
              f"suggestions={totals[f'{role}_suggestions']:4} "
              f"added={totals[f'{role}_set_added']} "
              f"removed={totals[f'{role}_set_removed']} "
              f"permutation_ok={bool(totals[f'{role}_order_preserved'])} "
              f"nonband_fixed={totals[f'{role}_nonband_fixed']}"
              f"/{totals[f'{role}_decisions']}")
    if totals["exact_replay_checked"] or totals["renamed_replay_checked"]:
        print("\n== replay fidelity (recomputed baseline vs recorded scan) ==")
        for role in roles:
            n = totals[f"{role}_replay_checked"]
            if n:
                print(f"  {role:8} routes={n:3} identical={totals[f'{role}_replay_match']:3}")

    print("\n== set-level firing (must be identical) ==")
    for role in ("exact", "renamed"):
        n = totals[f"{role}_scorable"]
        if not n:
            continue
        print(f"  {role:8} scorable={n:3} before={totals[f'{role}_fired_before']:3} "
              f"after={totals[f'{role}_fired_after']:3} "
              f"changed={totals[f'{role}_fired_after'] - totals[f'{role}_fired_before']:+d}")

    print("\n== top-1 ==")
    for role in ("exact", "renamed"):
        n = totals[f"{role}_routes"]
        if not n:
            continue
        print(f"  {role:8} routes={n:3} harness-accepted before={totals[f'{role}_top1_before']:3} "
              f"after={totals[f'{role}_top1_after']:3} "
              f"delta={totals[f'{role}_top1_after'] - totals[f'{role}_top1_before']:+d}")
        sn = totals[f"{role}_strict_total"]
        if sn:
            print(f"  {role:8} strict            before={totals[f'{role}_strict_before']:3} "
                  f"after={totals[f'{role}_strict_after']:3} "
                  f"delta={totals[f'{role}_strict_after'] - totals[f'{role}_strict_before']:+d} "
                  f"(routes scored={sn})")

    print("\n== decisions ==")
    for reason, count in decline.most_common():
        print(f"  {reason:44} {count}")
    print("  band sizes: " + ", ".join(f"{k}->{v}" for k, v in sorted(bands.items())))
    for role in ("exact", "renamed"):
        n = totals[f"{role}_band_members"]
        if n:
            print(f"  {role:8} band members with corpus coverage: "
                  f"{totals[f'{role}_band_covered']}/{n}")

    print("\n== named top-1 moves ==")
    if not changes:
        print("  none")
    for change in changes:
        tag = ("IMPROVED" if change["improved"] else
               "REGRESSED" if change["regressed"] else "SIDEWAYS")
        if change["improved_strict"]:
            tag += "/STRICT-IMPROVED"
        elif change["regressed_strict"]:
            tag += "/STRICT-REGRESSED"
        print(f"  {tag:9} {change['role']:8} {change['class'][:36]:36} {change['path']}")
        print(f"            {change['before']} -> {change['after']}")
        print(f"            strict_expect={change['strict']}")
        print(f"            band={change['band']}")
        print(f"            p={change['probabilities']} sim={change['similarity']}")
        if change.get("final_similarity") and (
                change["final_similarity"] != change["similarity"]):
            print(f"            sim+discriminator={change['final_similarity']} "
                  f"hits={change['discriminator_hits']}")
        if change.get("negative_similarity"):
            print(f"            neg_cos={change['negative_similarity']}")
        if change.get("key_similarity"):
            print(f"            key_jaccard={change['key_similarity']}")
    improved = sum(1 for c in changes if c["improved"])
    regressed = sum(1 for c in changes if c["regressed"])
    print(f"\nimproved={improved} regressed={regressed} "
          f"sideways={len(changes) - improved - regressed}")
    print(f"strict: improved={sum(1 for c in changes if c['improved_strict'])} "
          f"regressed={sum(1 for c in changes if c['regressed_strict'])}")

    if args.show_all:
        print("\n== all band decisions ==")
        for role in roles:
            project = f"{args.project_prefix}-{role}"
            try:
                findings, playbooks, _ = load_project(project)
            except (IndexError, FileNotFoundError, RuntimeError):
                continue
            base = pe.match_all(playbooks, findings)
            _, decisions = rerank_all(findings, base, embedder=embedder,
                                      entries=entries, **layer_kwargs)
            for d in decisions:
                if len(d.band) >= 2:
                    print(f"  {role:8} f{d.finding_id:4} {d.reason:44} "
                          f"band={d.band}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
