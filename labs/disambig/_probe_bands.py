"""Probe: what do the five fixture routes look like on the frozen snapshot?"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe

SNAP = Path("labs/matrix-all/snapshots/exact-208-stable.db")
scans = db.list_scans(SNAP, limit=1)
scan = scans[0]
print("scan:", scan["id"], scan.get("finished_at"))
findings = db.get_scan_findings(SNAP, scan["id"])
print("findings:", len(findings))
print("finding keys:", sorted(findings[0].keys()))
for f in findings[:3]:
    print("  sample:", {k: f.get(k) for k in ("id", "kind", "endpoint_path",
                                             "finding_value", "hostname")})

paths = {"/version", "/crossdomain.xml", "/graphql", "/saml/metadata",
         "/api/profile"}
hits = [f for f in findings if (f.get("endpoint_path") or "").split("?")[0] in paths]
print("\nfixture-route findings:", len(hits))
for f in hits:
    print("  ", f["id"], f.get("kind"), f.get("endpoint_path"),
          "| value=", str(f.get("finding_value"))[:60])

pbs = list(pe.load_playbooks())
print("\nlibrary:", len(pbs))
sugs = pe.match_all(pbs, findings)
print("suggestions:", len(sugs))
print("suggestion fields:", sorted(sugs[0].model_dump().keys()))

by_finding = {f["id"]: f for f in findings}
import collections
routes = collections.defaultdict(list)
for s in sugs:
    f = by_finding.get(s.finding_id, {})
    p = (f.get("endpoint_path") or "").split("?")[0]
    if p in paths:
        routes[p].append((s.playbook_id, round(s.score, 4)))
for p in sorted(paths):
    print(f"\n{p}:")
    for pid, sc in sorted(routes.get(p) or [], key=lambda t: -t[1]):
        print(f"   {sc:6} {pid}")
