"""Seed a disposable dashboard project for the drafts lab (UI inspection only).

The three drafts have no collector that emits their finding kinds, so a real
recon scan cannot produce the matches that lead to an approve page. This script
inserts the same rows a scan would (finding + match through
playbook_engine.match_all, exactly like app/scan.py) into a clearly-named test
project, so the approve page can be opened and exercised in the real UI.

    python labs/drafts/seed_ui_project.py

Writes projects/drafts-lab-ui/ (gitignored runtime data). No network.
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine, scope  # noqa: E402
from app.models import Project  # noqa: E402

HERE = Path(__file__).resolve().parent
TARGET_DIR = ROOT / "projects" / "drafts-lab-ui"


def main() -> int:
    truth = json.loads((HERE / "ground_truth.json").read_text(encoding="utf-8"))
    if TARGET_DIR.exists():
        assert TARGET_DIR.name == "drafts-lab-ui"
        shutil.rmtree(TARGET_DIR)
    TARGET_DIR.mkdir(parents=True)
    project = Project("drafts-lab-ui", "127.0.0.1", TARGET_DIR,
                      TARGET_DIR / "project.db", TARGET_DIR / ".scope")
    db.init_project_db(project.db_path)
    scope.write_scope(TARGET_DIR, ["127.0.0.1"])

    playbooks = playbook_engine.load_playbooks()
    sid = db.create_scan(project.db_path)
    created = []
    for fixture in truth["fixtures"]:
        spec = fixture["probe_finding"]
        hid = db.upsert_host(project.db_path, "127.0.0.1", "127.0.0.1", sid)
        fid = db.add_finding(project.db_path, sid, hid, None, spec["category"],
                             spec["kind"], spec["value"],
                             json.dumps({"endpoint_path": spec.get("endpoint_path", "/")}))
        finding = {"id": fid, "scan_id": sid,
                   "hostname": "127.0.0.1", "category": spec["category"],
                   "kind": spec["kind"], "value": spec["value"],
                   "endpoint_path": spec.get("endpoint_path", "/"), "raw_json": "{}"}
        for suggestion in playbook_engine.match_all(playbooks, [finding], tech_map={}):
            db.add_match(project.db_path, fid, suggestion.playbook_id, "suggested",
                         result=suggestion.reason)
            created.append((fixture["id"], suggestion.playbook_id))
    print(f"[*] project: {TARGET_DIR}")
    print(f"[*] matches: {len(created)}")
    for fixture_id, playbook_id in created:
        print(f"    {fixture_id:32} -> {playbook_id}")
    print("[*] open http://127.0.0.1:8000/projects/drafts-lab-ui/suggestions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
