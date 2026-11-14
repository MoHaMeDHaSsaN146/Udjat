"""Which playbook actually fires on a DVWA module that the benchmark expects
to be silent, or to be answered by a *different* playbook?

Round 4, item 5.  `csp`, `javascript` and `cryptography` show `--` in the
matrix (a suggestion fired, but not the expected playbook).  Before any fix
is proposed we need the exact playbook id, the finding it landed on, and the
endpoint, because the fix must not touch the shared indicator that the
`xss_*` modules depend on.

This uses the *same* attribution rule as analyze.py so the two cannot
disagree: a match belongs to a module when the finding's endpoint path starts
with the module path, or when the finding value's path part does.

Usage:
  wrong_playbook.py --prefix dvwa11- --modules csp,javascript,cryptography
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

MODULE_PATH = {
    "brute": "/vulnerabilities/brute",
    "exec": "/vulnerabilities/exec",
    "csrf": "/vulnerabilities/csrf",
    "fi": "/vulnerabilities/fi",
    "upload": "/vulnerabilities/upload",
    "captcha": "/vulnerabilities/captcha",
    "sqli": "/vulnerabilities/sqli",
    "sqli_blind": "/vulnerabilities/sqli_blind",
    "weak_id": "/vulnerabilities/weak_id",
    "xss_d": "/vulnerabilities/xss_d",
    "xss_r": "/vulnerabilities/xss_r",
    "xss_s": "/vulnerabilities/xss_s",
    "csp": "/vulnerabilities/csp",
    "javascript": "/vulnerabilities/javascript",
    "authbypass": "/vulnerabilities/authbypass",
    "open_redirect": "/vulnerabilities/open_redirect",
    "cryptography": "/vulnerabilities/cryptography",
}

LEVELS = ["low", "medium", "high", "impossible"]


def playbook_meta(pid: str) -> tuple[str, str]:
    """(category, indicator) from the yaml, without a yaml dependency."""
    for d in (REPO / "playbooks", REPO / "playbooks_drafts"):
        p = d / f"{pid}.yaml"
        if not p.exists():
            continue
        cat, ind = "?", ""
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("category:") and cat == "?":
                cat = line.split(":", 1)[1].strip()
            elif line.startswith("indicator:") and not ind:
                ind = line.split(":", 1)[1].strip()
        return cat, ind
    return "?", "(not found on disk)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", required=True, help="e.g. dvwa11-")
    ap.add_argument("--modules", default="csp,javascript,cryptography")
    args = ap.parse_args()
    modules = [m.strip() for m in args.modules.split(",") if m.strip()]

    for module in modules:
        prefix = MODULE_PATH[module]
        print(f"\n=== {module}  ({prefix}) ===")
        for level in LEVELS:
            db = REPO / "projects" / f"{args.prefix}{level}" / "project.db"
            if not db.exists():
                print(f"  {level:<10} (no project)")
                continue
            conn = sqlite3.connect(db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "select m.playbook_id as pb, m.status as status, "
                "f.kind as kind, f.value as value, "
                "e.path as epath, e.query as equery "
                "from playbook_matches m join findings f on f.id = m.finding_id "
                "left join endpoints e on e.id = f.endpoint_id "
                "order by m.id"
            ).fetchall()
            conn.close()
            hits = [
                r for r in rows
                if str(r["epath"] or "").startswith(prefix)
                or str(r["value"] or "").split("?")[0].startswith(prefix)
            ]
            if not hits:
                print(f"  {level:<10} none")
                continue
            seen = set()
            for r in hits:
                key = (r["pb"], r["kind"], r["epath"])
                if key in seen:
                    continue
                seen.add(key)
                cat, ind = playbook_meta(r["pb"])
                val = str(r["value"] or "")
                if len(val) > 60:
                    val = val[:57] + "..."
                print(
                    f"  {level:<10} pb={r['pb']}\n"
                    f"             cat={cat} status={r['status']}\n"
                    f"             indicator={ind!r}\n"
                    f"             finding kind={r['kind']} value={val!r}\n"
                    f"             endpoint={r['epath']}"
                    f"{'?' + r['equery'] if r['equery'] else ''}"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
