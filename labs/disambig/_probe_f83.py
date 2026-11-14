"""Why does opencode4-graphql-suggestions fire on f83 (/c2/graphql) only after
the merge? Print the evidence for that finding under both libraries."""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe

SNAP = Path("labs/matrix-all/snapshots/exact-208-stable.db")
scan = db.list_scans(SNAP, limit=1)[0]
findings = db.get_scan_findings(SNAP, scan["id"])
f83 = next(f for f in findings if f["id"] == 83)

raw = f83.get("raw_json")
if isinstance(raw, str):
    raw = json.loads(raw)
anon = (raw.get("response") or {}).get("anon") or {}
print("f83 path:", f83.get("endpoint_path"), "kind:", f83.get("kind"))
print("  status:", anon.get("status"), "ctype:", anon.get("content_type"),
      "len:", anon.get("length"))
print("  headers:", anon.get("headers"))
body = anon.get("body") or anon.get("body_excerpt") or ""
print("  body:", repr(str(body)[:400]))

ev = pe._finding_evidence(f83)
print("\nevidence tokens:", sorted(ev))
for tok in sorted(ev):
    if "graphql" in tok or "type" in tok or "suggest" in tok:
        print(f"   graphql-ish token: {tok} = {ev[tok]}")

before = list(pe.load_playbooks())
after_dir = ROOT / "labs/disambig/merge-decisions/after"
after = []
for pb in before:
    if pb.id == "broad-graphql-field-suggestions":
        continue
    p = after_dir / f"{pb.id}.yaml"
    if p.exists():
        after.append(pe.Playbook.model_validate(
            yaml.safe_load(p.read_text(encoding="utf-8"))))
    else:
        after.append(pb)

for name, pbs in (("BEFORE", before), ("AFTER", after)):
    sugs = [s for s in pe.match_all(pbs, [f83])
            if s.playbook_id == "opencode4-graphql-suggestions"]
    print(f"\n{name}: {len(sugs)} suggestion(s) from opencode4-graphql-suggestions")
    for s in sugs:
        print(f"  score={s.score:.4f} matched={s.matched}")
        print(f"  reason={s.reason}")

# Which of the two added tokens is responsible?
pb = next(p for p in after if p.id == "opencode4-graphql-suggestions")
for variant, upd in (
        ("no typename", {"keywords": ["graphql", "suggestions", "schema"]}),
        ("no body_formats", {"body_formats": []}),
        ("neither", {"keywords": ["graphql", "suggestions", "schema"],
                     "body_formats": []}),
):
    trial = pb.model_copy(update=upd)
    lib = [trial if p.id == pb.id else p for p in after]
    sugs = [s for s in pe.match_all(lib, [f83])
            if s.playbook_id == pb.id]
    print(f"\nvariant {variant}: {[(round(s.score, 4), s.matched) for s in sugs]}")
