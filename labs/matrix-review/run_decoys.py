"""Scan the ten neutral-route decoys and list every suggestion per page.

    python labs/matrix-review/run_decoys.py [--label decoys1]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from app import budget, cli, db, playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.scan import ensure_project  # noqa: E402

TARGET = "127.0.0.2"
PROJECT = "matrix-review-decoys"


def prepare() -> None:
    project_dir = PROJECTS_DIR / PROJECT
    if project_dir.exists():
        shutil.rmtree(project_dir)
    project = ensure_project(TARGET, PROJECT)
    (project.project_dir / ".scope").write_text(TARGET + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="decoys1")
    args = ap.parse_args()
    prepare()
    argv = ["--target", TARGET, "--project", PROJECT,
            "--collectors", "live_hosts,crawler,crawl_modes",
            "--perf-profile", "low"]
    with tempfile.TemporaryDirectory(prefix="udjat-review-budget-") as tmp, \
            patch.object(budget, "store_path",
                         return_value=Path(tmp) / "b.sqlite3"):
        rc = cli.main(argv)
    if rc != 0:
        print(f"scan failed rc={rc}", file=sys.stderr)
        return rc
    db_path = PROJECTS_DIR / PROJECT / "project.db"
    scan = db.list_scans(db_path, limit=1)[0]
    findings = db.get_scan_findings(db_path, scan["id"])
    suggestions = pe.match_all(list(pe.load_playbooks()), findings)
    pages: dict[str, list] = {}
    for s in suggestions:
        path = (s.finding_value or "").split("?")[0]
        path = "/" + path.split("/", 1)[1] if path.startswith(TARGET) else path
        pages.setdefault(path, []).append(s)
    print(f"scan_id={scan['id']} findings={len(findings)} suggestions={len(suggestions)}")
    hits = 0
    for path in sorted(set(pages) | {"/page/11"}):
        rows = pages.get(path) or []
        if not path.startswith(("/page/", "/article/", "/p/", "/api/", "/docs/")):
            continue
        print(f"\n{path}  ({len(rows)} suggestions)")
        for s in rows:
            hits += 1
            print(f"   {s.playbook_id:52} {s.score:.3f}  {'; '.join(s.matched)[:100]}")
    payload = {path: [(s.playbook_id, s.score, list(s.matched)) for s in pages.get(path, [])]
               for path in sorted(pages)
               if path.startswith(("/page/", "/article/", "/p/", "/api/", "/docs/"))}
    (HERE / f"results-{args.label}.json").write_text(json.dumps(payload, indent=1), "utf-8")
    print(f"\nTOTAL suggestions on decoy pages: {hits}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
