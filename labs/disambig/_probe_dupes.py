"""Structural duplicate detector: playbooks the matcher cannot ever separate.

`_playbook_evidence` is the token inventory a playbook claims. Two playbooks
with the same inventory accumulate the same evidence on every finding, so they
tie at every route by construction — no exemplar, no weight, no discriminator
can separate them. This groups the whole library by inventory, so the answer to
"are these five pairs the whole problem or a sample of it" is measured instead
of assumed.

Also measures the double-count on the frozen snapshot: suggestions that are
exact ties (same finding, same score) with another suggestion.
"""

from __future__ import annotations

import collections
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe  # noqa: E402

SNAP = Path("labs/matrix-all/snapshots/exact-208-stable.db")
BAND_IDS = {
    "broad-etcd-version-anonymous", "cybergym-etcd-version-exposure",
    "broad-crossdomain-policy-wildcard",
    "crossdomain-wildcard-trust-observation",
    "broad-graphql-field-suggestions", "opencode4-graphql-suggestions",
    "broad-saml-metadata-public", "r3-saml-metadata-exposure",
    "cors-live-probe", "opencode3-cors-credentials",
}

playbooks = list(pe.load_playbooks())
print(f"library: {len(playbooks)} playbooks loaded")

inventory = {pb.id: pe._playbook_evidence(pb) for pb in playbooks}
by_inv = collections.defaultdict(list)
for pid, inv in inventory.items():
    by_inv[frozenset(inv)].append(pid)

groups = {k: sorted(v) for k, v in by_inv.items() if len(v) > 1}
print(f"\nidentical-inventory groups: {len(groups)} "
      f"covering {sum(len(v) for v in groups.values())} playbooks")

bands_in_groups = 0
for inv, ids in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[1])):
    mark = ""
    if set(ids) & BAND_IDS:
        mark = "  <== BAND"
        bands_in_groups += 1
    print(f"\n  {len(ids)} playbooks, {len(inv)} tokens{mark}")
    for pid in ids:
        pb = next(p for p in playbooks if p.id == pid)
        print(f"    {pid:46} cat={pb.category:8} tier={pb.tier}")
    print(f"    tokens: {sorted(inv)}")

print(f"\nband pairs found among identical-inventory groups: {bands_in_groups}")

# Pairwise: for each band, is the inventory identical, and what differs if not?
print("\n== per-band inventory comparison ==")
PAIRS = [
    ("etcd", "broad-etcd-version-anonymous", "cybergym-etcd-version-exposure"),
    ("crossdomain", "broad-crossdomain-policy-wildcard",
     "crossdomain-wildcard-trust-observation"),
    ("graphql", "broad-graphql-field-suggestions",
     "opencode4-graphql-suggestions"),
    ("saml", "broad-saml-metadata-public", "r3-saml-metadata-exposure"),
    ("cors", "cors-live-probe", "opencode3-cors-credentials"),
]
for band, a, b in PAIRS:
    ia, ib = inventory.get(a), inventory.get(b)
    if ia is None or ib is None:
        print(f"  {band:12} MISSING from library: "
              f"{[x for x in (a, b) if x not in inventory]}")
        continue
    same = set(ia) == set(ib)
    print(f"  {band:12} identical={same} n={len(ia)}/{len(ib)} "
          f"only_a={sorted(set(ia) - set(ib))} only_b={sorted(set(ib) - set(ia))}")

# Double-count on the snapshot.
scan = db.list_scans(SNAP, limit=1)[0]
findings = db.get_scan_findings(SNAP, scan["id"])
sugs = pe.match_all(playbooks, findings)
by_finding = collections.defaultdict(list)
for s in sugs:
    by_finding[s.finding_id].append(s)
ties = 0
tie_groups = 0
for fid, rows in by_finding.items():
    if len(rows) < 2:
        continue
    top = max(r.score for r in rows)
    at_top = [r for r in rows if abs(r.score - top) < 1e-9]
    if len(at_top) > 1:
        tie_groups += 1
        ties += len(at_top) - 1
print(f"\nsnapshot: {len(sugs)} suggestions over {len(findings)} findings")
print(f"  findings whose top score is shared by 2+ playbooks: {tie_groups}")
print(f"  redundant suggestions that exist only because of an exact tie: {ties}")

band_ties = collections.Counter()
for fid, rows in by_finding.items():
    if len(rows) < 2:
        continue
    top = max(r.score for r in rows)
    at_top = [r.playbook_id for r in rows if abs(r.score - top) < 1e-9]
    if len(at_top) > 1 and set(at_top) & BAND_IDS:
        for pid in at_top:
            if pid in BAND_IDS:
                band_ties[pid] += 1
print(f"  band members at the top of a tie: {dict(band_ties)}")
