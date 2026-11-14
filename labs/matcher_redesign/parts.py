"""Token-level parts for every pair, to test the corroboration rule."""
import sys, json
sys.path.insert(0,'.'); sys.path.insert(0,'labs/matcher_redesign')
from app import db, playbook_engine as pe
from candidates import CANDIDATES, PROJECT, NEGATIVE_FINDING_IDS

pbs = pe.load_playbooks()
findings = db.get_scan_findings(f"projects/{PROJECT}/project.db", 1)
by = {int(x["id"]): x for x in findings}
tech = pe.service_tech_map(f"projects/{PROJECT}/project.db", findings)
model = pe.build_corpus_model(pbs)
model["finding_df"] = pe._finding_population_df(findings)
model["finding_n"] = sum(1 for f in findings if str(f.get("kind") or "").lower() not in pe._LEAD_KINDS)

def parts(f, pb):
    ev = pe._finding_evidence(f)
    inv = model["inventory"].get(pb.id) or {}
    out=[]
    for t,(fw,cls) in inv.items():
        if t not in ev: continue
        sp=min(pe._specificity(model["df"],model["n"],t), pe._population_specificity(model["finding_df"],model["finding_n"],t))
        eff=sp**1.5 if cls=="prose" else sp
        p=min(pe.EVIDENCE_MAX, pe.EVIDENCE_BASE*eff*fw*pe.EVIDENCE_CLASS_MULTIPLIER.get(cls,1.0)*ev[t])
        if p>0: out.append((p,t,cls))
    out.sort(reverse=True)
    keep=1.0
    for p,_,_ in out: keep*=(1-p)
    return 1.0-keep, out

def techfor(f):
    sid=f.get("service_id")
    return tech.get(f"service:{sid}") if sid is not None else str(f.get("hostname","")).lower()

FL=0.08
def adm(sc, ps):
    if sc < pe.SUGGEST_THRESHOLD: return True, ""
    n=sum(1 for p,_,_ in ps if p>=FL)
    if any(c=="cve" for _,_,c in ps): return True, "cve-anchor"
    return n>=2, f"n={n}"

print(f"{'label':<18}{'out':<4}{'pb':<52}{'score':>6} {'n>=.08':>6} {'cve':>4}  admit")
for label, outcome, fids, expected in CANDIDATES:
    for fid in fids:
        f=by[fid]
        for pid in expected:
            pb=next((p for p in pbs if p.id==pid), None)
            if pb is None: continue
            sc, ps = parts(f,pb)
            ok, why = adm(sc, ps)
            n=sum(1 for p,_,_ in ps if p>=FL)
            cv=any(c=="cve" for _,_,c in ps)
            print(f"{label:<18}{outcome:<4}{pid[:50]:<52}{sc:6.2f} {n:^6} {str(cv):>4}  {'keep' if ok else 'BLOCK '+why}")
print()
for fid in NEGATIVE_FINDING_IDS:
    f=by.get(fid)
    if not f: continue
    best=[]
    for pb in pbs:
        sc,ps=parts(f,pb)
        if sc>=pe.SUGGEST_THRESHOLD: best.append((sc,pb.id,ps))
    if not best: continue
    best.sort(reverse=True)
    for sc,pid,ps in best[:3]:
        ok,why=adm(sc,ps); n=sum(1 for p,_,_ in ps if p>=FL)
        cv=any(c=="cve" for _,_,c in ps)
        print(f"NEG #{fid:<4} {pid[:46]:<48}{sc:6.2f} n={n} cve={cv} {'keep' if ok else 'BLOCK'}")
