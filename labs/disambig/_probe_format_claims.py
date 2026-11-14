"""How many playbooks claim each band format, and how (declared vs inferred)."""
import collections
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe

FORMATS = ["body:etcd-version", "body:crossdomain-policy", "body:saml-metadata",
           "body:graphql-suggestions", "body:graphql-introspection"]
pbs = list(pe.load_playbooks())
print(f"library: {len(pbs)}")
for fmt in FORMATS:
    declared, inferred = [], []
    for pb in pbs:
        if fmt in pe._playbook_evidence(pb):
            (declared if fmt.replace("body:", "") in pb.body_formats else inferred).append(pb.id)
    print(f"\n{fmt}: {len(declared) + len(inferred)} claim(s)")
    print(f"  declared ({len(declared)}): {declared}")
    print(f"  inferred ({len(inferred)}): {inferred}")
