"""Why do four other GraphQL classes tie with the suggestions class?

Print each GraphQL-family playbook's evidence inventory and say which tokens it
claims that are observable at /graphql (body:graphql-suggestions, graphql).
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe

pbs = {p.id: p for p in pe.load_playbooks()}
family = [pid for pid in pbs if "graphql" in pid or "tamper" in pid]
print(f"graphql-ish playbooks: {len(family)}\n")
for pid in sorted(family):
    pb = pbs[pid]
    inv = pe._playbook_evidence(pb)
    obs = sorted(t for t in inv
                 if t in ("graphql", "body:graphql-suggestions",
                          "body:graphql-introspection"))
    declared = list(pb.body_formats)
    print(f"{pid}")
    print(f"  category={pb.category} severity={pb.severity} tier={pb.tier}")
    print(f"  declared body_formats={declared} required={pb.body_formats_required}")
    print(f"  observable claims={obs}")
    print(f"  keywords={pb.keywords}")
    print(f"  indicator={pb.trigger.indicator[:90]!r}")
