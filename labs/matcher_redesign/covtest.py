"""Scratch: does trigger-coverage corroboration fix the single-token FPs?"""
import sys, math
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

def trigger_inv(pb):
    ev={}
    def add(t,w,c):
        cur=ev.get(t)
        if cur is None or w>cur[0]: ev[t]=(w,c)
    for text,w in ((pb.trigger.indicator,1.0),(pb.trigger.context,0.5)):
        for t in pe._prose_tokens(text): add(t,w,"prose")
        for t,c in pe.structural_tokens(text or "").items(): add(t,w,c)
    for t in pb.keywords: add(str(t).lower(),1.0,"prose")
    return ev

TRIG={pb.id: trigger_inv(pb) for pb in pbs}

def spec(t):
    return min(pe._specificity(model["df"],model["n"],t), pe._population_specificity(model["finding_df"],model["finding_n"],t))

def score(f, pb):
    ev=pe._finding_evidence(f); inv=model["inventory"].get(pb.id) or {}
    ps=[]
    for t,(fw,cls) in inv.items():
        if t not in ev: continue
        s=spec(t); eff=s**1.5 if cls=="prose" else s
        p=min(pe.EVIDENCE_MAX, pe.EVIDENCE_BASE*eff*fw*pe.EVIDENCE_CLASS_MULTIPLIER.get(cls,1.0)*ev[t])
        if p>0: ps.append((p,t,cls,s))
    if not ps: return 0.0, 0, 0.0
    keep=1.0
    for p,_,_,_ in ps: keep*=(1-p)
    mass=1.0-keep
    tinv=TRIG[pb.id]
    den=list(tinv.items())
    tot=sum(spec(t) for t,_ in den) or 1.0
    hit=sum(spec(t) for t in tinv if t in ev)
    return mass, len([1 for p,_,_,_ in ps if p>=0.08]), hit/tot

def need_lead(f):
    return str(f.get("kind") or "").lower() in pe._LEAD_KINDS

for label,outcome,fids,expected in CANDIDATES:
    for fid in fids:
        f=by[fid]
        if need_lead(f): continue
        for pid in expected:
            pb=next((p for p in pbs if p.id==pid),None)
            if not pb: continue
            m,n,c=score(f,pb)
            if m>=0.30 or outcome in "AB":
                print(f"{label:<18}{outcome} {pid[:44]:<46} mass={m:4.2f} n={n} cov={c:4.2f} "
                      f"m*c={m*c:5.2f} m*c^.5={m*(c**.5):5.2f}")
print("\n--- negatives (endpoints only, best playbook) ---")
for fid in NEGATIVE_FINDING_IDS:
    f=by.get(fid)
    if not f or need_lead(f): continue
    rows=sorted(((*score(f,pb)[:1], score(f,pb)[2], pb.id) for pb in pbs), reverse=True)
    m,c,pid=rows[0]
    if rows[0][0]>=0.30:
        print(f"NEG #{fid:<4} {pid[:44]:<46} mass={m:4.2f} cov={c:4.2f} m*c={m*c:5.2f} m*c^.5={m*(c**.5):5.2f}")
