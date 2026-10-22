"""Production-parity run: match_all over scan 1 with the real inputs."""
from __future__ import annotations
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs" / "matcher_redesign"))
from app import db, playbook_engine as pe  # noqa: E402
from candidates import CANDIDATES, PROJECT  # noqa: E402

db_path = ROOT / "projects" / PROJECT / "project.db"
playbooks = pe.load_playbooks()
findings = db.get_scan_findings(db_path, 1)
tech = pe.service_tech_map(db_path, findings)
stats = db.get_all_playbook_stats(db_path)
forced = db.approved_playbook_kinds(db_path)
boosts = {}
for host, names in tech.items():
    if not host.startswith("service:") and names:
        boosts[host] = pe.exploit_ordering_boost(PROJECT, names)
got = pe.match_all(playbooks, findings, tech, stats, boosts=boosts, forced=forced)
print(f"suggestions: {len(got)} for {len(findings)} findings x {len(playbooks)} playbooks")
by_fid = {s.finding_id: [] for s in got}
for s in got:
    by_fid.setdefault(s.finding_id, []).append(s)
for _num, label, outcome, fids, expected in CANDIDATES:
    for fid in fids:
        rows = by_fid.get(fid, [])
        hit = [s for s in rows if s.playbook_id in expected]
        if rows or outcome in ("A", "B"):
            print(f"[{outcome}] {label:<20} f{fid}: "
                  f"{[(s.playbook_id[:30], round(s.score,3)) for s in rows[:4]]}"
                  f"{'  <-- expected hit' if hit else ''}")
print("--- suggestions on lead findings (must be 0):",
      sum(1 for s in got if s.finding_id in range(26, 36)))
