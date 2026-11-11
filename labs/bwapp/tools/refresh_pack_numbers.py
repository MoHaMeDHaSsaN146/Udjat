"""Re-derive the official bWAPP numbers from the live project database.

The named tables in `bug-status.md` are evidence, not a report: they say which
route carries which verdict. This script only recounts what the database holds,
so the three numbers a final report quotes cannot drift from the data:

* confirmed pairs   — distinct (playbook_id, finding value) with `verdict=confirmed`
* confirmed routes  — distinct routes parsed out of those finding values
* status summary    — how many *routes* the coverage pack records per status

Usage (on Kali, inside the repo):
    python labs/bwapp/tools/refresh_pack_numbers.py [--json]
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import urllib.parse
from pathlib import Path

DB = Path.home() / ".local" / "share" / "udjat" / "projects" / "bwapp-r4" / "project.db"
PACK = Path(__file__).resolve().parents[1] / "coverage.json"

PATH_RE = re.compile(r"(/[A-Za-z0-9_./-]+\.php|/admin/?(?:index\.php)?|/[A-Za-z0-9_.-]+\.xml|/)")


def route_of(value: str) -> str:
    """The route a finding value points at, whichever shape it came in."""
    text = str(value or "")
    if " on " in text and text.startswith("no "):
        text = text.rsplit(" on ", 1)[-1]
    if text.startswith("http"):
        text = urllib.parse.urlsplit(text).path or "/"
    elif text.startswith("127.0.0.1"):
        text = text.split("127.0.0.1", 1)[1]
    text = text.split(" ?", 1)[0].strip()
    match = PATH_RE.search(text)
    return match.group(0) if match else text or "/"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    con = sqlite3.connect(DB)
    rows = con.execute(
        """SELECT m.playbook_id, f.value, m.result
             FROM playbook_matches m JOIN findings f ON f.id = m.finding_id
            WHERE m.status = 'executed'
              AND lower(coalesce(m.result, '')) LIKE '%verdict=confirmed%'
            GROUP BY m.playbook_id, f.value""").fetchall()
    pairs = sorted({(p, v) for p, v, _r in rows})
    routes = sorted({route_of(v) for _p, v in pairs})
    pack = json.loads(PACK.read_text(encoding="utf-8"))
    status = {}
    for entry in pack.get("routes", []):
        status[entry.get("status")] = status.get(entry.get("status"), 0) + 1
    payload = {
        "db": str(DB),
        "confirmed_pairs": len(pairs),
        "confirmed_routes": len(routes),
        "routes": routes,
        "pack_status": status,
        "pack_summary": pack.get("summary", {}),
        "scan": con.execute("SELECT MAX(id) FROM scans").fetchone()[0],
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    print(f"scan {payload['scan']}: {len(pairs)} confirmed pairs on {len(routes)} routes")
    print("pack status:", json.dumps(status, ensure_ascii=False))
    for route in routes:
        print(" ", route)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
