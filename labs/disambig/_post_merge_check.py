"""Post-merge integrity check: loader errors, corpus validity, band ids."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe
from app.disambiguation.schema import load_corpus

valid, bad = pe.load_playbooks_with_errors()
print(f"loaded={len(valid)} invalid={len(bad)}")
for name, err in bad:
    print(f"  INVALID {name}: {err[:120]}")

ids = {pb.id for pb in valid}
entries, problems = load_corpus(known_classes=ids)
print(f"\ncorpus entries={len(entries)} problems={problems or 'none'}")
labels = {e.label for e in entries}
print(f"corpus classes={len(labels)} orphans={sorted(labels - ids) or 'none'}")

for pid in ("cybergym-etcd-version-exposure",
            "crossdomain-wildcard-trust-observation",
            "opencode4-graphql-suggestions", "r3-saml-metadata-exposure",
            "cors-live-probe", "opencode3-cors-credentials"):
    pb = next((p for p in valid if p.id == pid), None)
    print(f"\n{pid}: {'PRESENT' if pb else 'MISSING'}")
    if pb:
        print(f"  category={pb.category} severity={pb.severity} "
              f"steps={len(pb.steps or [])} keywords={pb.keywords}")
        print(f"  body_formats={pb.body_formats} "
              f"required={pb.body_formats_required}")
