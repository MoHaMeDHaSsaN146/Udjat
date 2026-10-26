"""Which indicator words actually matched? (TASK 2 diagnosis)

Recomputes only the Tier-A intersection — `keywords_of(indicator)` against the
finding's route tokens — which is the part that can be read off the playbook
YAML. No scoring internals, so the output is checkable by eye.

  python indicator_hits.py --project dvwa6-low --playbook dalfox-xss-probe
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db as dbmod  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default="dvwa6-low")
    ap.add_argument("--playbook", default=None)
    ap.add_argument("--path", default=None)
    a = ap.parse_args()

    db_path = PROJECTS_DIR / a.project / "project.db"
    findings = dbmod.get_scan_findings(db_path, 1)
    playbooks = {p.id: p for p in pe.load_playbooks()}

    targets = [a.playbook] if a.playbook else list(playbooks)
    for pid in targets:
        pb = playbooks.get(pid)
        if pb is None:
            print(f"{pid}: NOT LOADED")
            continue
        ind = pe.keywords_of(pb.trigger.indicator)
        ctx = pe.keywords_of(pb.trigger.context)
        print(f"\n=== {pid}")
        print(f"  indicator words : {sorted(ind)}")
        print(f"  context words   : {sorted(ctx)}")
        if pb.keywords:
            print(f"  declared keywords: {pb.keywords}")
        for f in findings:
            if f.get("kind") != "endpoint":
                continue
            value = str(f.get("value") or "").split("?")[0]
            path = value[value.find("/"):] if "/" in value else "/"
            if a.path and a.path not in path:
                continue
            toks = pe._main_tokens(f)
            hit_ind = sorted(set(ind) & toks)
            hit_ctx = sorted(set(ctx) & toks)
            if a.path or hit_ind:
                print(f"  {path[:44]:44s} ind={hit_ind} ctx={hit_ctx}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
