"""Phase 2 spot-check: sample production playbooks before/after the redesign.

Reports, per selected playbook, how many suggestions `match_all` emits on the
calibration corpus before (HEAD engine) and after, plus the top findings. The
goal is to confirm the scoring change did not silently widen existing
playbooks into unrelated assets.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs" / "matcher_redesign"))

from app import db, playbook_engine as pe  # noqa: E402
from candidates import PROJECT  # noqa: E402
from compare import head_engine  # noqa: E402

SAMPLE = [
    "authorization-matrix",
    "lfi-traversal-probe",
    "ssrf-oob-probe",
    "shellshock-cgi-probe",
    "transport-hygiene-check",
]


def per_playbook(sugg):
    out = {}
    for s in sugg:
        out.setdefault(s.playbook_id, []).append(s)
    return out


def main():
    db_path = ROOT / "projects" / PROJECT / "project.db"
    findings = db.get_scan_findings(db_path, 1)
    by_id = {int(f["id"]): f for f in findings}
    tech = pe.service_tech_map(db_path, findings)
    before = per_playbook(head_engine().match_all(
        head_engine().load_playbooks(), findings, tech))
    after = per_playbook(pe.match_all(pe.load_playbooks(), findings, tech))

    print(f"{'playbook':<34} {'before':>6} {'after':>6}   after findings")
    for pid in SAMPLE:
        b = before.get(pid, [])
        a = after.get(pid, [])
        rows = []
        for s in sorted(a, key=lambda s: -s.score)[:5]:
            f = by_id[int(s.finding_id)]
            rows.append(f"#{s.finding_id}:{s.score:.2f} {str(f.get('value'))[:38]}")
        print(f"{pid:<34} {len(b):>6} {len(a):>6}   {'; '.join(rows)}")


if __name__ == "__main__":
    main()
