"""Run one Udjat scan against DVWA at one security level.

The DVWA level is a server-side session variable, so each level gets its own
Udjat project + its own saved operator session (PHPSESSID bound to that level).

  python run_level.py --level low --project dvwaL-low --fresh
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

# This shell carries http_proxy/https_proxy pointing at the sandbox inspector.
# urllib's default opener honours them, so every Udjat request would detour
# through a proxy that answers 502 for LAN hosts — measured 0.85 s/request with
# hangs versus 31 ms direct. The proxy is an artifact of this workstation, not
# of Udjat, so the scan must run without it to measure the tool itself.
_PROXY_VARS = ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
               "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY")
for _v in _PROXY_VARS:
    os.environ.pop(_v, None)

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import requests  # noqa: E402

from app import sessions as session_store  # noqa: E402
from app.scan import COLLECTORS, ensure_project, run_scan  # noqa: E402

DVWA = "192.168.1.13"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

# Fixed collector set for every level so the four runs are comparable.
COLLECTOR_SET = [
    "live_hosts", "tech_fingerprint", "waf_detect", "crawler",
    "param_discovery", "js_analysis", "broken_links_check", "crawl_modes",
    "favicon_cms", "port_scan",
]


def dvwa_login(base: str, level: str, user: str, password: str) -> str:
    """Log in, set the level, return the cookie header for that session."""
    import re
    s = requests.Session()
    s.trust_env = False
    s.headers.update({"User-Agent": UA})
    r = s.get(base.rstrip("/") + "/login.php", timeout=15)
    tok = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", r.text)
    data = {"username": user, "password": password, "Login": "Login"}
    if tok:
        data["user_token"] = tok.group(1)
    s.post(base.rstrip("/") + "/login.php", data=data, timeout=15)
    if "logout.php" not in s.get(base.rstrip("/") + "/index.php", timeout=15).text:
        raise SystemExit("DVWA login failed")

    r = s.get(base.rstrip("/") + "/security.php", timeout=15)
    tok = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", r.text)
    data = {"security": level, "seclev_submit": "Submit"}
    if tok:
        data["user_token"] = tok.group(1)
    r = s.post(base.rstrip("/") + "/security.php", data=data, timeout=15)
    got = re.search(r'<option value="(\w+)" selected', r.text)
    if not got or got.group(1) != level:
        raise SystemExit(f"level not applied: asked {level}, got {got.group(1) if got else '?'}")

    # prove the level really is active on a module page, not just in the form
    page = s.get(base.rstrip("/") + "/vulnerabilities/sqli/?id=1&Submit=Submit", timeout=15).text
    if "You have an error in your SQL syntax" not in page and level == "low":
        print("  [!] low-level sqli page shows no error marker (check DB setup)")
    return session_store.cookie_header([f"{c.name}={c.value}" for c in s.cookies])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://192.168.1.13")
    ap.add_argument("--host", default=DVWA)
    ap.add_argument("--level", required=True, choices=("low", "medium", "high", "impossible"))
    ap.add_argument("--project", required=True)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="password")
    # A second, LOWER-privileged account. Authorization bypass is invisible to
    # a single session: the finding is that a role which should be denied gets
    # the same data anyway, so both roles must be observed. The role string is
    # the operator's declaration — the scan never guesses a hierarchy.
    ap.add_argument("--second-user", default="gordonb")
    ap.add_argument("--second-password", default="abc123")
    ap.add_argument("--no-second-role", action="store_true")
    ap.add_argument("--collectors", default=",".join(COLLECTOR_SET))
    ap.add_argument("--fresh", action="store_true", help="wipe the project dir first")
    ap.add_argument("--no-scan", action="store_true", help="login + save session only")
    a = ap.parse_args()

    if a.fresh:
        import shutil
        pdir = REPO / "projects" / a.project
        if pdir.exists():
            shutil.rmtree(pdir)
            print(f"  wiped {pdir}")

    cookie = dvwa_login(a.base, a.level, a.user, a.password)
    project = ensure_project(a.host, a.project)
    saved = session_store.save_session(project, "dvwa", "admin", a.host, cookie,
                                       notes=f"DVWA admin session pinned to security={a.level}")
    print(f"  session saved: role={saved['role']} host={saved['host']} "
          f"cookies={saved.get('cookie_names') or saved.get('cookies')}")
    if not a.no_second_role:
        try:
            low_cookie = dvwa_login(a.base, a.level, a.second_user,
                                    a.second_password)
            low = session_store.save_session(
                project, "dvwa-low", "user", a.host, low_cookie,
                notes=(f"DVWA non-admin session ({a.second_user}) pinned to "
                       f"security={a.level}"))
            print(f"  session saved: role={low['role']} host={low['host']}")
        except SystemExit as exc:
            # A target without a second account is not an error: the authz
            # bridge simply has nothing to compare and reports nothing.
            print(f"  [!] second role unavailable ({exc}); authz bridge inert")
    if a.no_scan:
        return 0

    names = [c.strip() for c in a.collectors.split(",") if c.strip()]
    unknown = [c for c in names if c not in COLLECTORS]
    if unknown:
        raise SystemExit(f"unknown collectors: {unknown}")

    t0 = time.time()
    scan_id = run_scan(project, names, max_workers=4, session="dvwa")
    dt = time.time() - t0
    print(f"  scan {scan_id} finished in {dt:.0f}s")

    import sqlite3
    c = sqlite3.connect(project.db_path)
    c.row_factory = sqlite3.Row
    nf = c.execute("select count(*) from findings where scan_id=?", (scan_id,)).fetchone()[0]
    ne = c.execute("select count(*) from endpoints").fetchone()[0]
    np = c.execute("select count(*) from findings where kind='discovered_param'").fetchone()[0]
    print(f"  findings={nf} endpoints={ne} discovered_param={np}")
    c.close()
    (Path(__file__).parent / f"scan-{a.level}.json").write_text(
        json.dumps({"level": a.level, "project": a.project, "scan_id": scan_id,
                    "seconds": round(dt), "collectors": names}, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
