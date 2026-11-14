"""Does promoting the five dead CORS drafts change any DVWA suggestion?

Phase 1 of duo-round5 changes `category: CORS` -> `category: CONFIG` in five
drafts, which makes them load (311 -> 316). That is a change to the matcher's
corpus, not to DVWA, and `build_corpus_model` makes specificity
corpus-relative: `(1+ln(N/df))/(1+ln N)` with `N = len(playbooks)`. So N moves
311 -> 316 and df gains whatever tokens the five drafts name. Every score in
the library is therefore allowed to move a hair. This script measures that
instead of assuming it away.

The finding population is frozen (one project's scan), so the only variable is
the library. Run it before AND after the edit; it constructs both libraries
itself, so the numbers are comparable across the edit.

    python labs/duo-round5/agent-b/measure_corpus_add.py --project dvwa14-medium
"""
from __future__ import annotations

import argparse
import collections
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe  # noqa: E402

CORS_DRAFTS = [
    "opencode4-cors-expose-headers-wildcard",
    "opencode4-cors-http-origin",
    "opencode4-cors-methods-wildcard",
    "opencode4-cors-null-origin",
    "opencode4-cors-wildcard-credentials",
]
FIX_CATEGORY = "CONFIG"


def promote(loaded):
    """on-disk library + the five drafts forced to the target category."""
    have = {pb.id for pb in loaded}
    added, already = [], []
    for pid in CORS_DRAFTS:
        path = ROOT / "playbooks_drafts" / f"{pid}.yaml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        data["category"] = FIX_CATEGORY
        pb = pe.Playbook.model_validate(data)
        if pb.id in have:
            already.append(pid)
            continue
        added.append(pb)
    return list(loaded) + added, added, already


def index(suggestions):
    return {(s.finding_id, s.playbook_id): s for s in suggestions}


def path_of(finding):
    return (finding.get("endpoint_path") or "").split("?")[0]


def load(project):
    path = ROOT / "projects" / project / "findings.db"
    if not path.exists():
        cands = sorted((ROOT / "projects" / project).glob("*.db"))
        if not cands:
            raise SystemExit(f"no db in projects/{project}")
        path = cands[0]
    scans = db.list_scans(path, limit=1)
    if not scans:
        raise SystemExit(f"no scan in {path}")
    scan = scans[0]
    return path, db.get_scan_findings(path, scan["id"]), scan


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    a = ap.parse_args()

    dbp, findings, scan = load(a.project)
    loaded = list(pe.load_playbooks())
    full, added, already = promote(loaded)
    print(f"db={dbp.name} scan={scan['id']} finished={scan.get('finished_at')}")
    print(f"findings={len(findings)}")
    print(f"library loads now={len(loaded)}  promoted={len(added)}  "
          f"already-loaded={already}  after={len(full)}")
    if not added and not already:
        raise SystemExit("the five drafts could not be built at all")

    base = pe.match_all(loaded, findings)
    after = pe.match_all(full, findings)
    b, o = index(base), index(after)

    material_added = sorted(set(o) - set(b))
    material_removed = sorted(set(b) - set(o))
    drift = sorted(k for k in set(b) & set(o) if abs(b[k].score - o[k].score) > 1e-12)

    print(f"\nsuggestions before={len(base)} after={len(after)} "
          f"delta={len(after) - len(base):+d}")
    print(f"material: added={len(material_added)} removed={len(material_removed)}")
    for tag, rows in (("NEW", material_added), ("GONE", material_removed)):
        for fid, pid in rows:
            f = next((x for x in findings if x["id"] == fid), {})
            print(f"  {tag:5} f{fid:<5} {path_of(f):26} {pid:44} "
                  f"score={o.get((fid, pid), b.get((fid, pid))).score:.4f}")

    counts = collections.Counter(s.playbook_id for s in after)
    cors_rows = {pid: counts[pid] for pid in CORS_DRAFTS if counts.get(pid)}
    print(f"\nrows from the five promoted drafts: {cors_rows or 'none'}")

    print(f"\ndrift on pairs that stayed: {len(drift)}")
    if drift:
        worst = max(drift, key=lambda k: abs(o[k].score - b[k].score))
        print(f"  worst |delta| = {abs(o[worst].score - b[worst].score):.6f} "
              f"({worst[1]} on f{worst[0]})")
        moves = collections.Counter(
            (k[1], round(o[k].score - b[k].score, 6)) for k in drift)
        for (pid, delta), n in sorted(moves.items(), key=lambda kv: -abs(kv[0][1]))[:8]:
            print(f"  {pid:44} delta={delta:+.6f} x{n}")
        crossings = [k for k in drift
                     if (b[k].score >= pe.SUGGEST_THRESHOLD)
                     != (o[k].score >= pe.SUGGEST_THRESHOLD)]
        print(f"  pairs that crossed the {pe.SUGGEST_THRESHOLD} threshold: "
              f"{len(crossings)}")
        for k in crossings:
            print(f"    f{k[0]} {k[1]} {b[k].score:.4f} -> {o[k].score:.4f}")
    else:
        print("  none — every surviving score is bit-identical")

    print("\n== verdict ==")
    if material_added or material_removed:
        print("  material change: the promoted drafts moved what the operator is told")
        return 1
    print("  no material change on this population: the five drafts add no row")
    print(f"  N moved {len(loaded)} -> {len(full)}, so score drift is expected and bounded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
