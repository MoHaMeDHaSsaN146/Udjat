"""Before/after through `match_all` — the real suggestion pipeline.

`match_all` also carries the non-threshold paths (force-list, signal override,
fuzz-class bridge), so this is the only honest way to compare "what the
operator sees" rather than "what `_score_with` returns".

The BEFORE engine is `git show HEAD:app/playbook_engine.py`, written next to
this file and imported under a private module name.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs" / "matcher_redesign"))

from app import db, playbook_engine as pe  # noqa: E402
from candidates import (CANDIDATES, NEGATIVE_FINDING_IDS, PROJECT)  # noqa: E402

HEAD_PATH = Path(__file__).with_name("_head_engine.py")


def head_engine():
    if not HEAD_PATH.exists():
        src = subprocess.run(["git", "show", "HEAD:app/playbook_engine.py"],
                             cwd=ROOT, capture_output=True, text=True, check=True)
        HEAD_PATH.write_text(src.stdout, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("_head_engine", HEAD_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_head_engine"] = mod          # pydantic needs the module live
    spec.loader.exec_module(mod)
    mod.Playbook.model_rebuild(_types_namespace=vars(mod))
    return mod


def suggestions(engine, findings, tech_map):
    return engine.match_all(engine.load_playbooks(), findings, tech_map)


def by_row(sugg):
    out = {}
    for s in sugg:
        out.setdefault(int(s.finding_id), []).append(s)
    return out


def report(name, sugg):
    got = by_row(sugg)
    rows = []
    for num, label, outcome, fids, expected in CANDIDATES:
        hits = [s for fid in fids for s in got.get(fid, [])
                if s.playbook_id in expected]
        best = max(hits, key=lambda s: s.score) if hits else None
        rows.append((num, label, outcome, best))
    print(f"\n===== {name} =====")
    print(f"suggestions total: {len(sugg)}   findings with >=1: {len(got)}")
    for num, label, outcome, best in rows:
        tag = "SUGGESTED" if best else "-"
        sc = f"{best.score:.2f}" if best else "0.00"
        why = best.playbook_id[:38] if best else ""
        print(f"| {num:>2} | {label:<20} | {outcome:<4} | {sc:>5} | {tag:<9} {why}")
    cnt = {}
    for _, _, outcome, best in rows:
        cnt.setdefault(outcome, [0, 0])
        cnt[outcome][1] += 1
        cnt[outcome][0] += 1 if best else 0
    print("recovered:", {k: f"{v[0]}/{v[1]}" for k, v in sorted(cnt.items())})
    neg = [(fid, max(s.score for s in got[fid]), got[fid][0].playbook_id[:40])
           for fid in NEGATIVE_FINDING_IDS if fid in got]
    print(f"negative findings with a suggestion: {len(neg)}/{len(NEGATIVE_FINDING_IDS)}")
    for fid, sc, pid in sorted(neg):
        print(f"   NEG #{fid} {sc:.2f} {pid}")
    per = sorted(((len(v), k) for k, v in got.items()), reverse=True)[:5]
    print("busiest findings (suggestions):", per)
    return rows


def main():
    db_path = ROOT / "projects" / PROJECT / "project.db"
    findings = db.get_scan_findings(db_path, 1)
    tech_map = pe.service_tech_map(db_path, findings)
    before = report("BEFORE (HEAD)", suggestions(head_engine(), findings, tech_map))
    after = report("AFTER", suggestions(pe, findings, tech_map))
    print("\n===== DELTA (score before -> after) =====")
    for (n1, l1, o1, b1), (n2, l2, o2, b2) in zip(before, after):
        print(f"| {n1:>2} | {l1:<20} | {o1:<4} | "
              f"{(b1.score if b1 else 0):.2f} -> {(b2.score if b2 else 0):.2f} |")


if __name__ == "__main__":
    main()
