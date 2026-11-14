"""Run the header-route-override check against one host (read-only, 5 GETs).

    python labs/real-world/probe_route_override_live.py --host ginandjuice.shop
    python labs/real-world/probe_route_override_live.py --host 192.168.1.15 \
        --project dvwa-route-override

Always set UDJAT_BUDGET_DB to a per-run file: the shared store can be
corrupt and then every request is refused before it is sent.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import checks, runtime  # noqa: E402
from app.scan import ensure_project  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--project")
    ap.add_argument("--url", default="")
    a = ap.parse_args()
    project = ensure_project(a.host, a.project or f"route-override-{a.host}".replace(":", "-"))
    if "UDJAT_BUDGET_DB" not in os.environ:
        os.environ["UDJAT_BUDGET_DB"] = str(
            REPO / "projects" / ".budget" / f"{project.name}.sqlite3")
    with runtime.run_context(project):
        verdict, summary, evidence, line, excerpt = checks.route_override_probe(
            project, a.host, a.url)
    print(f"verdict={verdict}")
    print(f"summary={summary}")
    print(f"evidence={evidence}")
    print(f"request={line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
