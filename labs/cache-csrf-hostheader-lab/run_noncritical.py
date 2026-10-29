"""Run only the non-critical transport-hygiene check against the lab project.

This proves the executable check path end to end. Critical checks from the
2026-10-20 directive are not run: see README.md and ground_truth.json.
"""

from __future__ import annotations

import json
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app import checks, db  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.models import Project  # noqa: E402

PROJECT = "lab-cache-csrf-clean"
PLAYBOOK = "transport-hygiene-check"


def main() -> int:
    root = PROJECTS_DIR / PROJECT
    project = Project(PROJECT, "127.0.0.1", root, root / "project.db",
                      root / ".scope")
    with closing(db.get_conn(project.db_path)) as con:
        row = con.execute(
            "SELECT m.id, m.finding_id, h.hostname, f.category, f.kind, "
            "f.value, f.raw_json, f.service_id, f.scan_id "
            "FROM playbook_matches m JOIN findings f ON f.id = m.finding_id "
            "JOIN hosts h ON h.id = f.host_id "
            "WHERE m.playbook_id = ? ORDER BY m.id DESC LIMIT 1",
            (PLAYBOOK,)).fetchone()
    if row is None:
        print(f"no {PLAYBOOK} match found")
        return 1
    finding = {"id": row["finding_id"], "hostname": row["hostname"],
               "category": row["category"], "kind": row["kind"],
               "value": row["value"], "raw_json": row["raw_json"],
               "service_id": row["service_id"], "scan_id": row["scan_id"],
               "endpoint_path": "/"}
    with tempfile.TemporaryDirectory(prefix="udjat-lab-budget-") as tmp:
        with patch("app.budget.store_path", return_value=Path(tmp) / "budget.sqlite3"):
            result = checks.run_check(project, row["id"], PLAYBOOK, finding,
                                      {}, "lab-operator")
    print(json.dumps({
        "playbook": PLAYBOOK,
        "verdict": result.verdict,
        "summary": result.summary,
        "evidence": result.evidence,
        "request_line": result.request_line,
        "response_excerpt": result.response_excerpt[:500],
    }, indent=2))
    return 0 if result.verdict == "confirmed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
