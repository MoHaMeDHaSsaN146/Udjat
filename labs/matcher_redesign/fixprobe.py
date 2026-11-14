"""Probe three candidate general fixes before touching the engine.

A. a token that is also a technology name of the host is not evidence
B. a bare parameter-name alias keeps the weak `param` class weight
C. a path span with an embedded scheme (scrape artifact) yields no evidence
"""
import sys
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
MODE = {'A': False, 'B': False, 'C': False}

orig_add = pe._add_path_evidence
def add_path(out, span):
    if MODE['C'] and '://' in span[span.find('://')+1:]:
        return
    return orig_add(out, span)
pe._add_path_evidence = add_path

def tech_names(f):
    sid = f.get("service_id")
    key = f"service:{sid}" if sid is not None else str(f.get("hostname","")).lower()
    names = tech.get(key) or []
    toks=set()
    for n in names:
        toks.update(pe._TOKEN_RE.findall(str(n).lower()))
    return {t for t in toks if len(t) >= 3}

def evidence(f):
    value=str(f.get("value") or ""); path=str(f.get("endpoint_path") or ""); raw=str(f.get("raw_json") or "")
    out={}
    head, tail = pe._value_parts(value)
    for t in pe._finding_tokens(head): out[t]=1.0
    for t in pe.structural_tokens(tail): out[t]=1.0
    for t in pe._finding_tokens(path): out[t]=1.0
    for t in pe.structural_tokens(path): out[t]=1.0
    for t in pe._finding_tokens(raw): out.setdefault(t, pe.RAW_JSON_WEIGHT)
    for t in pe.structural_tokens(raw): out[t]=1.0
    for text in (raw if raw else value, value, path):
        for t,c in pe.structural_tokens(text).items():
            if c=="param":
                out.setdefault(t.partition(":")[2], 0.6 if MODE['B'] else 1.0)
    kind=str(f.get("kind") or "").lower()
    if kind in pe._KIND_WORDS:
        for part in pe._TOKEN_RE.findall(kind):
            if part not in pe._WEB_VOCAB: out[part]=1.0
    if MODE['A']:
        names=tech_names(f)
        for t in list(out):
            if t.partition(":")[2] in names or t in names:
                out[t]=min(out[t], 0.2)
    return out

def score(f, pb):
    return pe._score_with(pb, str(f.get("kind","")), None, [], [], pe._main_tokens(f), set(),
                          model=model, evidence=evidence(f))

def run(tag):
    print(f"\n##### {tag}  (A={MODE['A']} B={MODE['B']} C={MODE['C']})")
    recC=0; tot=0
    for label,outcome,fids,expected in CANDIDATES:
        if outcome!="C": continue
        tot+=1; best=0; bestpb=None
        for fid in fids:
            f=by[fid]; ev_cache=evidence(f)
            for pid in expected:
                pb=next((p for p in pbs if p.id==pid),None)
                if not pb: continue
                s,_=pe._score_with(pb,str(f.get("kind","")),None,[],[],pe._main_tokens(f),set(),model=model,evidence=ev_cache)
                if s>best: best,bestpb=s,pid
        ok = best>=pe.SUGGEST_THRESHOLD
        recC += ok
        print(f"  {'OK ' if ok else 'MISS'} {label:<18}{best:5.2f} {bestpb[:40] if bestpb else '-'}")
    print(f"  C recovered {recC}/{tot}")
    negs=[]
    for fid in NEGATIVE_FINDING_IDS:
        f=by.get(fid)
        if not f or str(f.get("kind")) in pe._LEAD_KINDS: continue
        m=max((score(f,pb)[0] for pb in pbs), default=0)
        if m>=pe.SUGGEST_THRESHOLD: negs.append((fid,round(m,2)))
    print(f"  negative endpoints above threshold: {negs}")

run("baseline")
for combo in ({'A':True,'B':True,'C':True},
              {'A':False,'B':True,'C':True},
              {'A':True,'B':False,'C':True}):
    MODE.update({'A':False,'B':False,'C':False}); MODE.update(combo)
    run("combo")
