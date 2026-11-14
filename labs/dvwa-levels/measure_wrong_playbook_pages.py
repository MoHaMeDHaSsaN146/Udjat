"""What do the DVWA csp / javascript / cryptography pages actually send?

Round 4, item 5.  The matrix shows `--` on these modules: a suggestion fired,
but not the expected playbook.  Two very different questions hide behind one
dash:

  (a) could the *expected* playbook fire at all on this page?   (recall)
  (b) is the suggestion that did fire a real false positive?    (precision)

This prints the captured response headers, the body length, and whether the
markers the expected playbooks look for are present, so (a) and (b) can be
answered from data instead of from a guess.

Usage:
  measure_wrong_playbook_pages.py --prefix dvwa11-
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app.scan import csp_relaxations  # noqa: E402

TARGETS = [
    "/vulnerabilities/csp",
    "/vulnerabilities/javascript",
    "/vulnerabilities/cryptography",
]
LEVELS = ["low", "medium", "high", "impossible"]

CSP_HDR = re.compile(r"content-security", re.I)
INTERESTING = [
    ("unsafe-inline", re.compile(r"unsafe-inline", re.I)),
    ("unsafe-eval", re.compile(r"unsafe-eval", re.I)),
    ("report-only", re.compile(r"report-only", re.I)),
    ("nonce", re.compile(r"'nonce-", re.I)),
]


def load(blob):
    if not blob:
        return {}
    try:
        return json.loads(blob)
    except Exception:
        return {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="dvwa11-")
    args = ap.parse_args()

    for level in LEVELS:
        db = REPO / "projects" / f"{args.prefix}{level}" / "project.db"
        if not db.exists():
            print(f"=== {level}: no project")
            continue
        print(f"\n=== {level} ===")
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        for target in TARGETS:
            rows = conn.execute(
                "select path, url, anon_json, auth_json, classification "
                "from endpoint_captures where path like ? order by rowid",
                (target + "%",),
            ).fetchall()
            print(f"  -- {target}: {len(rows)} capture(s)")
            for r in rows:
                for label, blob in (("anon", r["anon_json"]), ("auth", r["auth_json"])):
                    d = load(blob)
                    if not d:
                        continue
                    hdrs = d.get("headers") or {}
                    status = d.get("status")
                    body_len = d.get("body_len") or d.get("length")
                    csp = {k: v for k, v in hdrs.items() if CSP_HDR.search(k)}
                    print(f"     {r['path']} [{label}] status={status} "
                          f"body_len={body_len} hdr={sorted(hdrs)}")
                    if not csp:
                        print("       CSP: (none captured)")
                    for k, v in csp.items():
                        print(f"       CSP {k}: {v}")
                        for name, rx in INTERESTING:
                            if rx.search(v):
                                print(f"         -> contains {name}")
                        verdict = csp_relaxations(str(v))
                        print(f"         csp_relaxations -> "
                              f"{verdict or 'tight (no suggestion)'}")
                    if r["classification"]:
                        print(f"       classification={r['classification']}")
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
