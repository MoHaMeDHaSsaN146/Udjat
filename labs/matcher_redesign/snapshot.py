"""Score every (finding, playbook) pair in one scan and snapshot the result.

Run from the repo root:

    python labs/matcher_redesign/snapshot.py before.json
    python labs/matcher_redesign/snapshot.py after.json --corpus

`--corpus` builds the IDF/specificity model over the loaded library and passes
it to `_score_with` (the v2 path). Without it, the call is the legacy 7-arg
form, so `before.json` is a faithful image of the pre-redesign matcher.

The output is JSON: {"threshold": .., "pairs": {finding_id: [[pb, score, matched], ..]}}
plus derived sections used by the report (candidates recovered, negatives).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs" / "matcher_redesign"))

from app import db, playbook_engine as pe  # noqa: E402
from candidates import CANDIDATES, NEGATIVE_FINDING_IDS, PROJECT  # noqa: E402


def pair_scores(playbooks, findings, tech_map, model=None):
    """All pairs, no threshold, in the same shape match_all uses."""
    cache = []
    for pb in playbooks:
        ind = pe.keywords_of(pb.trigger.indicator)
        for tok in pb.keywords:
            if tok not in ind:
                ind.append(tok)
        ctx = pe.keywords_of(pb.trigger.context)
        cache.append((pb, ind, ctx))
    out: dict[int, list] = {}
    for f in findings:
        host = str(f.get("hostname", "")).lower()
        sid = f.get("service_id")
        lookup = f"service:{sid}" if sid is not None else host
        tech = tech_map.get(lookup, []) if tech_map is not None else None
        main = pe._main_tokens(f)
        jtok = set(pe._TOKEN_RE.findall(str(f.get("raw_json") or "").lower()))
        rows = []
        for pb, ind, ctx in cache:
            if pe._suppressed_tok(pb, str(f.get("kind", "")), tech, main):
                continue
            if model is None:
                score, matched = pe._score_with(
                    pb, str(f.get("kind", "")), tech, ind, ctx, main, jtok)
            else:
                score, matched = pe._score_with(
                    pb, str(f.get("kind", "")), tech, ind, ctx, main, jtok,
                    model=model, evidence=pe._finding_evidence(f))
            rows.append([pb.id, round(float(score), 4), matched])
        rows.sort(key=lambda r: -r[1])
        out[int(f["id"])] = rows
    return out


def main() -> int:
    out_path = Path(sys.argv[1] if len(sys.argv) > 1 else "snapshot.json")
    use_model = "--corpus" in sys.argv
    playbooks = pe.load_playbooks()
    db_path = ROOT / "projects" / PROJECT / "project.db"
    findings = db.get_scan_findings(db_path, 1)
    tech_map = pe.service_tech_map(db_path, findings)
    if use_model:
        model = pe.build_corpus_model(playbooks)
        model["finding_df"] = pe._finding_population_df(findings)
        model["finding_n"] = sum(1 for f in findings
                                 if str(f.get("kind") or "").lower()
                                 not in pe._LEAD_KINDS)
    else:
        model = None
    pairs = pair_scores(playbooks, findings, tech_map, model)
    thr = pe.SUGGEST_THRESHOLD
    by_id = {int(f["id"]): f for f in findings}

    def top(fid, n=6):
        return [r for r in pairs.get(fid, [])[:n]]

    doc = {
        "threshold": thr,
        "model": "corpus" if use_model else "legacy",
        "library_size": len(playbooks),
        "pairs": {str(k): v for k, v in pairs.items()},
        "candidates": [],
        "negatives": [],
    }
    for label, outcome, fids, expected in CANDIDATES:
        hits = {}
        for fid in fids:
            for pb, score, matched in pairs.get(fid, []):
                if pb in expected and score >= thr:
                    hits.setdefault(pb, []).append({"finding": fid,
                                                    "score": score,
                                                    "matched": matched})
        doc["candidates"].append({
            "label": label, "outcome": outcome, "findings": fids,
            "expected": expected,
            "recovered": sorted(hits),
            "top": {str(fid): top(fid) for fid in fids},
        })
    for fid in NEGATIVE_FINDING_IDS:
        above = [r for r in pairs.get(fid, []) if r[1] >= thr]
        doc["negatives"].append({
            "finding": fid,
            "value": str(by_id.get(fid, {}).get("value", ""))[:120],
            "above_threshold": above[:10],
        })
    out_path.write_text(json.dumps(doc, indent=1, ensure_ascii=False),
                        encoding="utf-8")

    c = [x for x in doc["candidates"] if x["outcome"] == "C"]
    rec = [x for x in c if x["recovered"]]
    fp = sum(1 for n in doc["negatives"] if n["above_threshold"])
    print(f"model={doc['model']} library={len(playbooks)} threshold={thr}")
    print(f"C candidates recovered: {len(rec)}/{len(c)}")
    for x in c:
        print(f"  {'OK ' if x['recovered'] else 'MISS'} {x['label']:<18} "
              f"{', '.join(x['recovered']) or '-'}")
    print(f"negative findings with >=1 suggestion: {fp}/{len(doc['negatives'])}")
    for n in doc["negatives"]:
        if n["above_threshold"]:
            print(f"  FP #{n['finding']} {n['value'][:70]!r} -> "
                  f"{[(r[0], r[1]) for r in n['above_threshold']]}")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
