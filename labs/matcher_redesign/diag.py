"""Explain one (finding, expected playbook) score token by token."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs" / "matcher_redesign"))

from app import db, playbook_engine as pe  # noqa: E402
from candidates import CANDIDATES, PROJECT  # noqa: E402

pbs = {pb.id: pb for pb in pe.load_playbooks()}
db_path = ROOT / "projects" / PROJECT / "project.db"
findings = db.get_scan_findings(db_path, 1)
by_id = {int(f["id"]): f for f in findings}
tech_map = pe.service_tech_map(db_path, findings)
model = pe.build_corpus_model(list(pbs.values()))
model["finding_df"] = pe._finding_population_df(findings)
model["finding_n"] = sum(1 for f in findings
                         if str(f.get("kind") or "").lower() not in pe._LEAD_KINDS)

expected_by_fid = {}
for _num, label, outcome, fids, expected in CANDIDATES:
    for fid in fids:
        expected_by_fid.setdefault(fid, (label, outcome, expected))


def explain(fid, wanted=None):
    f = by_id[fid]
    label, outcome, expected = expected_by_fid.get(fid, ("?", "?", []))
    wanted = wanted or expected
    print("=" * 100)
    print(f"#{fid} [{label} / {outcome}] kind={f.get('kind')!r} path={f.get('endpoint_path')!r}")
    print(f"  value: {str(f.get('value'))[:200]}")
    ev = pe._finding_evidence(f)
    print(f"  evidence ({len(ev)}): {sorted(ev, key=lambda k: -ev[k])[:24]}")
    for pid in wanted:
        pb = pbs.get(pid)
        if pb is None:
            print(f"  -- {pid}: NOT IN LIBRARY"); continue
        score, matched = pe._score_with(pb, str(f.get("kind", "")), None, [], [],
                                        pe._main_tokens(f), set(), model=model, evidence=ev)
        inv = model["inventory"].get(pid, {})
        hit = {t: v for t, v in inv.items() if t in ev}
        miss = {t: v for t, v in inv.items() if t not in ev}
        print(f"  -- {pid}: score={score:.3f}  ({len(hit)}/{len(inv)} tokens hit)")
        for t, (fw, cls) in sorted(hit.items(), key=lambda kv: -ev[kv[0]]):
            sp = min(pe._specificity(model["df"], model["n"], t),
                     pe._population_specificity(model["finding_df"], model["finding_n"], t))
            eff = sp ** 1.5 if cls == "prose" else sp
            p = min(pe.EVIDENCE_MAX, pe.EVIDENCE_BASE * eff * fw
                    * pe.EVIDENCE_CLASS_MULTIPLIER.get(cls, 1.0) * ev[t])
            print(f"     HIT  {t:<26} cls={cls:<9} fw={fw:<3} ev={ev[t]:<4} spec={sp:.2f} -> p={p:.3f}")
        print(f"     missed: {sorted(miss)[:16]}")


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        if ":" in arg:
            fid_s, pid = arg.split(":", 1)
            explain(int(fid_s), [pid])
        else:
            explain(int(arg))
