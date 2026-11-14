"""Phase 2 control: does cookie evidence suggest anything on a non-DVWA target?

Every stored non-DVWA project in `projects/` has zero cookie facts in its
captures (they predate the whitelist change), so measuring against them would be
a trivially-zero control that proves nothing. This runs a fresh scan of the
local PilotLab instead — it sets `sid` without HttpOnly/Secure (README item 27)
and models a cookie-only state change on POST /profile/email (item 3), which is
exactly the evidence shape the new token promotes.

Expected: zero new suggestions that name a cookie token, because the csrf
playbook still needs its own Tier-A word ("csrf") and PilotLab has no such
route. If something appears, it must be justified by its reason string.

    UDJAT_BUDGET_DB=projects/.budget/pilot-cookie-ctl.sqlite3 \
      python labs/duo-round5/agent-b/run_control_pilot.py
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

for _v in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
           "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"):
    os.environ.pop(_v, None)

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app.scan import COLLECTORS, ensure_project, run_scan  # noqa: E402

HOST = "127.0.0.1:8081"
PROJECT = "pilot-cookie-ctl4"
# Two scope lines are needed, and both for different jobs:
#   `127.0.0.1`              authorizes collectors, which call check_or_raise with
#                            the BARE host (a scheme+port rule does not match it);
#   `http://127.0.0.1:8081`  seeds the crawl start URL with the port, otherwise
#                            live_hosts probes :80 and the scan finds nothing.
# Each alone failed (measured twice: 0 endpoints both times), so the file
# carries both and run_scan is left to read it.
SCOPE = ["127.0.0.1", "http://127.0.0.1:8081"]
COLLECTORS_USED = ["live_hosts", "tech_fingerprint", "crawler", "crawl_modes",
                   "param_discovery", "broken_links_check", "favicon_cms"]


def main() -> int:
    unknown = [c for c in COLLECTORS_USED if c not in COLLECTORS]
    if unknown:
        raise SystemExit(f"unknown collectors: {unknown}")
    project = ensure_project(HOST, PROJECT)
    project.scope_path.write_text("\n".join(SCOPE) + "\n", encoding="utf-8")
    t0 = time.time()
    scan_id = run_scan(project, COLLECTORS_USED, max_workers=4)
    print(f"scan {scan_id} finished in {time.time() - t0:.0f}s")

    conn = db.get_conn(project.db_path)
    try:
        rows = conn.execute(
            "select m.playbook_id, m.result, f.kind, f.value, e.path "
            "from playbook_matches m join findings f on f.id = m.finding_id "
            "left join endpoints e on e.id = f.endpoint_id "
            "order by m.playbook_id").fetchall()
        caps = conn.execute(
            "select count(*) from endpoint_captures").fetchone()[0]
        withc = conn.execute(
            "select count(*) from endpoint_captures where "
            "anon_json like '%\"cookies\"%' or auth_json like '%\"cookies\"%'"
        ).fetchone()[0]
    finally:
        conn.close()

    print(f"captures={caps} with_cookie_facts={withc} suggestions={len(rows)}")
    cookie_anchored = []
    for r in rows:
        reason = str(r["result"] or "")
        mark = " <-- cookie token" if "(cookie)" in reason else ""
        if mark:
            cookie_anchored.append(dict(r))
        print(f"  {r['playbook_id']:56} {str(r['path'] or r['value'])[:34]:34}{mark}")
    out = Path(__file__).parent / "control-pilot.json"
    out.write_text(json.dumps({"suggestions": [dict(r) for r in rows],
                               "cookie_anchored": cookie_anchored,
                               "captures": caps,
                               "captures_with_cookies": withc},
                              indent=2, default=str), encoding="utf-8")
    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
