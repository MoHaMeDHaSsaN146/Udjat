import sys
sys.path.insert(0,'.'); sys.path.insert(0,'labs/matcher_redesign')
from app import db, playbook_engine as pe
from candidates import PROJECT, NEGATIVE_FINDING_IDS, CANDIDATES
pbs = pe.load_playbooks()
findings = db.get_scan_findings(f"projects/{PROJECT}/project.db", 1)
by = {int(x["id"]): x for x in findings}
tech = pe.service_tech_map(f"projects/{PROJECT}/project.db", findings)
model = pe.build_corpus_model(pbs)
model["finding_df"] = pe._finding_population_df(findings)
model["finding_n"] = sum(1 for f in findings if str(f.get("kind") or "").lower() not in pe._LEAD_KINDS)

def detail(fid, k=3):
    f = by[fid]; ev = pe._finding_evidence(f)
    lead = pe._leading_kind(f)
    rows=[]
    for pb in pbs:
        s,_ = pe._score_with(pb, str(f.get("kind","")), tech.get(f"service:{f.get('service_id')}") if f.get("service_id") is not None else str(f.get("hostname","")).lower(),
                             [*pe.keywords_of(pb.trigger.indicator), *pb.keywords], pe.keywords_of(pb.trigger.context),
                             pe._main_tokens(f), set(pe._TOKEN_RE.findall(str(f.get("raw_json") or "").lower())),
                             model=model, evidence=ev)
        rows.append((s,pb.id))
    rows.sort(reverse=True)
    print("="*95); print(fid, f.get("kind"), "|", str(f.get("value"))[:110], "| lead:", lead)
    for s,pid in rows[:k]:
        inv = model["inventory"][pid]
        parts=[]
        for t,(fw,cls) in inv.items():
            if t not in ev: continue
            sp=min(pe._specificity(model["df"],model["n"],t), pe._population_specificity(model["finding_df"],model["finding_n"],t))
            eff=sp**1.5 if cls=="prose" else sp
            p=min(pe.EVIDENCE_MAX, pe.EVIDENCE_BASE*eff*fw*pe.EVIDENCE_CLASS_MULTIPLIER.get(cls,1.0)*ev[t])
            parts.append((p,t,cls,round(sp,2)))
        parts.sort(reverse=True)
        print(f"  {s:.2f} {pid}")
        for p,t,cls,sp in parts: print(f"      {p:.3f} {t:<28} {cls:<6} spec={sp}")

for a in sys.argv[1:]:
    detail(int(a))
