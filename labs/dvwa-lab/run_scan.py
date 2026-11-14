"""Run Udjat against the local DVWA lab with an authenticated operator session.

The session cookie is read from the environment so it never lands in a file:
``DVWA_SESSION="PHPSESSID=...; security=medium"``. Scope is the loopback lab only.

    python labs/dvwa-lab/run_scan.py --session-name dvwa-admin \
        --collectors live_hosts,crawler,crawl_modes,tech_fingerprint

Prints the raw numbers the operator cares about: routes reached, dual-mode
classification, findings and evidence-backed suggestions.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from app import crawl_modes, db, playbook_engine as pe, scan, scope, sessions  # noqa: E402
from app.models import Project  # noqa: E402

TARGET = "127.0.0.1"
PORT = 8099


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default="dvwa-lab")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--session-name", default="dvwa-admin")
    ap.add_argument("--security", default="medium")
    ap.add_argument("--collectors",
                    default="live_hosts,crawler,crawl_modes,tech_fingerprint")
    ap.add_argument("--perf-profile", default="low")
    args = ap.parse_args()

    cookie = os.environ.get("DVWA_SESSION", "").strip()
    if not cookie:
        raise SystemExit("set DVWA_SESSION='PHPSESSID=...; security=<level>'")
    project_dir = ROOT / "projects" / args.project
    project_dir.mkdir(parents=True, exist_ok=True)
    project = Project(args.project, TARGET, project_dir,
                      project_dir / "project.db", project_dir / ".scope")
    db.init_project_db(project.db_path)
    host = f"{TARGET}:{args.port}"
    # PHP's built-in server happily serves the DVWA *source tree* (READMEs,
    # docs/, config dist, compose.yml). A real Apache deployment does not, so
    # those are denied explicitly — otherwise the scan reports a source
    # disclosure that belongs to the lab runner, not to the application.
    scope.write_scope(project_dir, [
        TARGET, f"http://{host}/*",
        f"!http://{host}/README", f"!http://{host}/docs/*",
        f"!http://{host}/config/*", f"!http://{host}/compose.yml",
        f"!http://{host}/CHANGELOG", f"!http://{host}/.github/*",
        f"!http://{host}/database/*", f"!http://{host}/tests/*",
        f"!http://{host}/extras/*", f"!http://{host}/Dockerfile",
    ])
    sessions.save_session(project, args.session_name, "administrator", host,
                          cookie)
    collectors = [name.strip() for name in args.collectors.split(",") if name.strip()]
    with tempfile.TemporaryDirectory(prefix="udjat-dvwa-budget-") as tmp, \
            patch("app.budget.store_path", return_value=Path(tmp) / "budget.sqlite3"):
        scan_id = scan.run_scan(project, collectors, session=args.session_name,
                                max_workers=2)
    findings = db.get_scan_findings(project.db_path, scan_id)
    rows = db.list_crawl_modes(project.db_path, scan_id)
    suggestions = pe.match_all(pe.load_playbooks(), findings)
    print(json.dumps({
        "scan_id": scan_id,
        "findings": len(findings),
        "routes_observed": len(rows),
        "crawl_modes": crawl_modes.summary(rows)["by_class"],
        "suggestions": len(suggestions),
        "evidence_backed": sum(1 for s in suggestions
                               if any("[Tier B]" in m for m in s.matched)),
    }, indent=2))
    print("\nroute comparison:")
    for row in sorted(rows, key=lambda r: (r["classification"], r["path"])):
        print(f"  {row['classification']:<12} {row['path']:<38} "
              f"anon={(row['anon'] or {}).get('status')} "
              f"auth={(row['auth'] or {}).get('status')}")
    print("\nsuggestions:")
    for suggestion in suggestions:
        print(f"  {suggestion.playbook_id:<42} {suggestion.finding_value:<40} "
              f"{suggestion.score:.3f} {'; '.join(suggestion.matched[:3])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
