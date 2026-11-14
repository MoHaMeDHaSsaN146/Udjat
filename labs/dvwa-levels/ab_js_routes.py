"""Control A/B for the JS route-hint crawler change, on a non-DVWA target.

The change adds `JS_ROUTE_RE` to the crawler's link extraction, so a route
that only exists as a JS string (`popUp('session-input.php')`,
`fetch('/api/x')`) is now followed. The DVWA gain is measured; what a crawler
change can also do is pull in junk and inflate the crawl, which the DVWA
matrix cannot show. This runs the crawler alone against a local target twice:
once with the pattern live, once with it replaced by a never-matching regex.
Nothing else differs.

Usage:
  ab_js_routes.py --target 127.0.0.1:8081 --tag ctl-jsr
"""
from __future__ import annotations

import argparse
import os
import re
import sqlite3
import sys
from pathlib import Path

for _v in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
           "all_proxy", "ALL_PROXY"):
    os.environ.pop(_v, None)

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import scan  # noqa: E402
from app.collectors import crawler  # noqa: E402

NEVER = re.compile(r"(?!x)x")


def run(target: str, name: str) -> tuple[int, set[str]]:
    project = scan.ensure_project(target, name)
    # `live_hosts` is the seed: the crawler alone has no root URL to start from.
    # The scope line carries the scheme and port — `parse_target_input` keeps
    # only the host in root_target, so a target on :8081 would otherwise be
    # probed on :80 and come back dead (measured 2026-10-27).
    scan_id = scan.run_scan(project, ["live_hosts", "crawler"],
                            scope_lines=[target])
    db = project.db_path
    conn = sqlite3.connect(db)
    try:
        n = conn.execute("select count(*) from endpoints").fetchone()[0]
        paths = {str(r[0]) for r in conn.execute("select distinct path from endpoints")}
        cap = conn.execute(
            "select count(*) from endpoint_captures").fetchone()[0]
        scan_n = scan_id
    finally:
        conn.close()
    print(f"  {name}: scan={scan_n} endpoints={n} captures={cap}")
    return n, paths


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="127.0.0.1:8081")
    ap.add_argument("--tag", default="ctl-jsr")
    args = ap.parse_args()

    # The machine-wide default budget store gets corrupted by back-to-back
    # scans (documented in run_all_levels.sh, and reproduced here: "database
    # disk image is malformed" aborted the control with 0 endpoints). Each run
    # gets its own store.
    budget_dir = REPO / "projects" / ".budget"
    budget_dir.mkdir(parents=True, exist_ok=True)

    original = crawler.JS_ROUTE_RE
    print("== A: JS route hints ON")
    os.environ["UDJAT_BUDGET_DB"] = str(budget_dir / f"{args.tag}-on.sqlite3")
    n_on, paths_on = run(args.target, f"{args.tag}-on")

    print("== B: JS route hints OFF")
    os.environ["UDJAT_BUDGET_DB"] = str(budget_dir / f"{args.tag}-off.sqlite3")
    crawler.JS_ROUTE_RE = NEVER
    try:
        n_off, paths_off = run(args.target, f"{args.tag}-off")
    finally:
        crawler.JS_ROUTE_RE = original

    added = sorted(paths_on - paths_off)
    lost = sorted(paths_off - paths_on)
    print(f"\nendpoints: {n_off} (off) -> {n_on} (on)  "
          f"delta={n_on - n_off:+d}")
    print(f"paths added by the JS hints ({len(added)}):")
    for p in added:
        print(f"  + {p}")
    print(f"paths lost ({len(lost)}):")
    for p in lost:
        print(f"  - {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
