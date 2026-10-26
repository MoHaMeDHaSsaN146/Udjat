"""Probe 2: the exact evidence each band member claims, plus the raw finding."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe

SNAP = Path("labs/matrix-all/snapshots/exact-208-stable.db")
scan = db.list_scans(SNAP, limit=1)[0]
findings = db.get_scan_findings(SNAP, scan["id"])
by_finding = {f["id"]: f for f in findings}

PATHS = {"/version", "/crossdomain.xml", "/graphql", "/saml/metadata",
         "/api/profile"}
pbs = list(pe.load_playbooks())
sugs = pe.match_all(pbs, findings)

for path in ("/version", "/crossdomain.xml", "/graphql", "/saml/metadata",
             "/api/profile"):
    f = next((x for x in findings
              if (x.get("endpoint_path") or "").split("?")[0] == path), None)
    if f is None:
        print(f"\n{path}: NO FINDING")
        continue
    print(f"\n=== {path}  finding id={f['id']} kind={f.get('kind')} "
          f"category={f.get('category')} value={f.get('value')!r}")
    raw = f.get("raw_json")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            pass
    if isinstance(raw, dict):
        resp = raw.get("response") or {}
        anon = resp.get("anon") if isinstance(resp, dict) else None
        if isinstance(anon, dict):
            print(f"    response status={anon.get('status')} "
                  f"ctype={anon.get('content_type')!r} "
                  f"len={anon.get('length')}")
            body = anon.get("body") or anon.get("body_excerpt") or ""
            print(f"    body[:300]={str(body)[:300]!r}")
            hdrs = anon.get("headers") or {}
            if hdrs:
                print(f"    headers={ {k: v for k, v in list(hdrs.items())[:8]} }")
        print(f"    raw keys={sorted(raw.keys())}")
    for s in sugs:
        if s.finding_id == f["id"]:
            print(f"    {s.score:.4f} {s.playbook_id}")
            print(f"           reason: {s.reason}")
            print(f"           matched: {s.matched}")
