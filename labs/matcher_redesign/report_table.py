"""Emit the before/after markdown tables used by the PROGRESS report."""
from __future__ import annotations
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs" / "matcher_redesign"))
from app import db, playbook_engine as pe  # noqa: E402
from candidates import CANDIDATES, NEGATIVE_FINDING_IDS, PROJECT  # noqa: E402

db_path = ROOT / "projects" / PROJECT / "project.db"
playbooks = pe.load_playbooks()
by_pb = {pb.id: pb for pb in playbooks}
findings = {int(f["id"]): f for f in db.get_scan_findings(db_path, 1)}
tech_map = pe.service_tech_map(db_path, list(findings.values()))
model = pe.build_corpus_model(playbooks)
model["finding_df"] = pe._finding_population_df(list(findings.values()))
model["finding_n"] = sum(1 for f in findings.values() if not pe._leading_kind(f))
thr = pe.SUGGEST_THRESHOLD


def legacy(pb, f):
    ind = pe.keywords_of(pb.trigger.indicator)
    for t in pb.keywords:
        if t not in ind:
            ind.append(t)
    ctx = pe.keywords_of(pb.trigger.context)
    tech = tech_map.get(f"service:{f['service_id']}" if f.get("service_id") is not None
                        else str(f.get("hostname", "")).lower(), [])
    return pe._score_with(pb, str(f.get("kind", "")), tech, ind, ctx,
                          pe._main_tokens(f),
                          set(pe._TOKEN_RE.findall(str(f.get("raw_json") or "").lower())))


def current(pb, f):
    tech = tech_map.get(f"service:{f['service_id']}" if f.get("service_id") is not None
                        else str(f.get("hostname", "")).lower(), [])
    ind = pe.keywords_of(pb.trigger.indicator)
    ctx = pe.keywords_of(pb.trigger.context)
    return pe._score_with(pb, str(f.get("kind", "")), tech, ind, ctx,
                          pe._main_tokens(f),
                          set(pe._TOKEN_RE.findall(str(f.get("raw_json") or "").lower())),
                          model=model, evidence=pe._finding_evidence(f))


rows, recovered = [], 0
for _num, label, outcome, fids, expected in CANDIDATES:
    best_b = best_a = 0.0
    for fid in fids:
        for pid in expected:
            if pid not in by_pb:
                continue
            best_b = max(best_b, legacy(by_pb[pid], findings[fid])[0])
            best_a = max(best_a, current(by_pb[pid], findings[fid])[0])
    ok = best_a >= thr
    recovered += bool(ok and outcome == "C")
    rows.append((label, outcome, best_b, best_a, ok))

print("| candidate | outcome | best expected score BEFORE | AFTER | suggested |")
print("|---|---|---|---|---|")
for label, outcome, b, a, ok in rows:
    print(f"| {label} | {outcome} | {b:.2f} | {a:.2f} | {'yes' if ok else 'no'} |")
print(f"\nC recovered: {recovered}/20 unique "
      f"({recovered + 1}/22 rows incl. the #30 duplicate)")

print("\n| negative finding | BEFORE max | AFTER max | above threshold AFTER |")
print("|---|---|---|---|")
neg_b = neg_a = 0
for fid in NEGATIVE_FINDING_IDS:
    f = findings[fid]
    b = max((legacy(pb, f)[0] for pb in playbooks), default=0)
    a = max((current(pb, f)[0] for pb in playbooks), default=0)
    neg_b += b >= thr
    neg_a += a >= thr
    if b >= thr or a >= thr:
        print(f"| #{fid} `{str(f.get('value'))[:60]}` | {b:.2f} | {a:.2f} | "
              f"{'YES' if a >= thr else 'no'} |")
print(f"\nnegative findings above threshold: BEFORE {neg_b}/{len(NEGATIVE_FINDING_IDS)}, "
      f"AFTER {neg_a}/{len(NEGATIVE_FINDING_IDS)}")

before_pairs = after_pairs = 0
for fid, f in findings.items():
    for pb in playbooks:
        if legacy(pb, f)[0] >= thr:
            before_pairs += 1
        if current(pb, f)[0] >= thr:
            after_pairs += 1
print(f"raw (finding,playbook) pairs above threshold: BEFORE {before_pairs}, AFTER {after_pairs}")
