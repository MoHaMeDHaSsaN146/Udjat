"""Double-count residue: exact top-score ties before and after the merges.

The four merges remove one suggestion each where two playbooks claimed the same
artifact. This script answers the next question with numbers, not with the hope
that the merge cleaned everything: how many redundant suggestions remain, and
which classes own them.

`before_library()` is imported from measure_merges.py, so both runs use the
same reconstruction (recorded before/ survivors + absorbed files) and the same
snapshot. Nothing here writes to the project.

    python labs/disambig/merge_ties.py
"""

from __future__ import annotations

import collections
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import db, playbook_engine as pe  # noqa: E402
from measure_merges import before_library, load  # noqa: E402

SNAP = ROOT / "labs/matrix-all/snapshots/exact-208-stable.db"
BAND_IDS = {
    "broad-etcd-version-anonymous", "cybergym-etcd-version-exposure",
    "broad-crossdomain-policy-wildcard",
    "crossdomain-wildcard-trust-observation",
    "broad-graphql-field-suggestions", "opencode4-graphql-suggestions",
    "broad-saml-metadata-public", "r3-saml-metadata-exposure",
    "cors-live-probe", "opencode3-cors-credentials",
}


def path_of(finding: dict) -> str:
    return (finding.get("endpoint_path") or "").split("?")[0]


def tie_stats(suggestions, findings):
    by_finding = {f["id"]: f for f in findings}
    grouped = collections.defaultdict(list)
    for s in suggestions:
        grouped[s.finding_id].append(s)
    groups = 0
    redundant = 0
    owners = collections.Counter()
    band_owners = collections.Counter()
    for fid, rows in grouped.items():
        if len(rows) < 2:
            continue
        top = max(r.score for r in rows)
        at_top = [r for r in rows if abs(r.score - top) < 1e-9]
        if len(at_top) < 2:
            continue
        groups += 1
        redundant += len(at_top) - 1
        for r in at_top[1:]:
            owners[r.playbook_id] += 1
            if r.playbook_id in BAND_IDS:
                band_owners[(path_of(by_finding[fid]), r.playbook_id)] += 1
    return groups, redundant, owners, band_owners


def main() -> int:
    findings, scan = load(SNAP)
    on_disk = list(pe.load_playbooks())
    before, restored = before_library(on_disk)

    print(f"snapshot={SNAP.name} scan={scan['id']} findings={len(findings)}")
    print(f"before library={len(before)} (restored={len(restored)})  "
          f"after library={len(on_disk)}")

    for name, lib in (("BEFORE", before), ("AFTER", on_disk)):
        sugs = pe.match_all(lib, findings)
        groups, redundant, owners, band_owners = tie_stats(sugs, findings)
        print(f"\n{name}: suggestions={len(sugs)}  "
              f"findings with a top-score tie={groups}  "
              f"redundant tie suggestions={redundant}")
        print("  most frequent tie owners:")
        for pid, n in owners.most_common(8):
            print(f"    {n:3} {pid}")
        if band_owners:
            print("  tie residue inside the five bands:")
            for (path, pid), n in sorted(band_owners.items()):
                print(f"    {n:3} {path:20} {pid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
