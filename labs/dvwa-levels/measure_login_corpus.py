"""Apply the login bridge to every STORED project: the rule's real-target control.

DVWA cannot tell you whether a rule is safe — it only tells you whether it
fires. This walks every project in `projects/` that has an endpoint inventory,
runs the production `scan._login_forms` over it, and prints one line per form
the rule would queue. Fires on non-DVWA projects are the false-positive
evidence; a fire on a path that is not a login surface is a wrong playbook.

  python measure_login_corpus.py                 # all projects
  python measure_login_corpus.py --skip dvwa     # exclude DVWA runs
  python measure_login_corpus.py --only dvwa10   # one tag
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, scan  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402


def password_fields(row: dict) -> list[str]:
    out = []
    for form in row.get("forms") or ():
        for field in form.get("fields") or ():
            if str(field.get("type") or "").lower() == "password":
                out.append(str(field.get("name") or ""))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip", default="", help="substring of project names to skip")
    ap.add_argument("--only", default="", help="substring of project names to keep")
    a = ap.parse_args()

    projects = 0
    fires = 0
    by_project: dict[str, int] = {}
    for proj in sorted(PROJECTS_DIR.iterdir()):
        if not (proj / "project.db").exists():
            continue
        if a.skip and a.skip in proj.name:
            continue
        if a.only and a.only not in proj.name:
            continue
        try:
            rows = db.list_endpoint_inventory(proj / "project.db")
        except Exception as exc:                      # noqa: BLE001
            print(f"{proj.name:34s} -- inventory unreadable: {exc}")
            continue
        projects += 1
        for row in rows:
            for login in scan._login_forms(row):
                fires += 1
                by_project[proj.name] = by_project.get(proj.name, 0) + 1
                print(f"{proj.name:34s} {str(row.get('path'))[:38]:38s} "
                      f"{login['method'].upper():5s} "
                      f"id={login['field']:10s} pw={password_fields(row)}")

    print(f"\nprojects={projects}  login fires={fires}")
    if by_project:
        worst = sorted(by_project.items(), key=lambda kv: -kv[1])[:5]
        print("busiest: " + ", ".join(f"{k}={v}" for k, v in worst))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
