"""For every recovered row, which tokens carry the score?"""
import sys
sys.path.insert(0,'.'); sys.path.insert(0,'labs/matcher_redesign')
from app import db, playbook_engine as pe
from candidates import CANDIDATES, PROJECT
d=f"projects/{PROJECT}/project.db"
findings=db.get_scan_findings(d,1)
tech=pe.service_tech_map(d,findings)
pbs={p.id:p for p in pe.load_playbooks()}
model=pe.build_corpus_model(list(pbs.values()))
model["finding_df"]=pe._finding_population_df(findings)
model["finding_n"]=sum(1 for f in findings if not pe._leading_kind(f))
sugg=pe.match_all(list(pbs.values()), findings, tech)
byf={}
for s in sugg: byf.setdefault(int(s.finding_id), []).append(s)
for num,label,outcome,fids,expected in CANDIDATES:
    hits=[s for fid in fids for s in byf.get(fid,[]) if s.playbook_id in expected]
    if not hits: continue
    s=max(hits,key=lambda s:s.score)
    f=[x for x in findings if int(x["id"])==int(s.finding_id)][0]
    ev=pe._finding_evidence(f); inv=model["inventory"][s.playbook_id]
    parts=[]
    for t,(fw,cls) in inv.items():
        if t not in ev: continue
        sp=min(pe._specificity(model["df"],model["n"],t), pe._population_specificity(model["finding_df"],model["finding_n"],t))
        eff=sp**1.5 if cls=="prose" else sp
        p=min(pe.EVIDENCE_MAX, pe.EVIDENCE_BASE*eff*fw*pe.EVIDENCE_CLASS_MULTIPLIER.get(cls,1.0)*ev[t])
        if p>0.02: parts.append((round(p,3),t,cls))
    parts.sort(reverse=True)
    print(f"{num:>2} {label:<20}{outcome} {s.score:4.2f}  {parts}")
