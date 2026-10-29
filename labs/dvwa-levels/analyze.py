"""Per-module detection matrix for one DVWA level project.

Reads the PERSISTED matches (matcher + form/param bridge), because the bridge
writes `playbook_matches` rows directly — replaying `match_all` alone would
under-report every suggestion that came from a parsed form.

  python analyze.py --project dvwal-low --label low [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.config import PROJECTS_DIR  # noqa: E402
from app import db  # noqa: E402

# DVWA module -> the playbook ids that would be "the right answer".
EXPECT = {
    "brute": ["login-throttle-probe", "password-spray-check", "timing-attack-user-enum"],
    "exec": ["command-injection-probe"],
    "csrf": ["csrf-detection-methodology-state-changing-endpoint-with-no-a",
             "opencode4-csrf-token-missing", "opencode4-csrf-token-invalid"],
    "fi": ["lfi-traversal-probe", "lfi-canary-probe"],
    "upload": ["file-upload-probe"],
    # BENCHMARK CORRECTION 2026-10-27 — this module has no playbook to match.
    # `grep -il captcha playbooks/ playbooks_drafts/` returns nothing, so the
    # library cannot express a captcha bypass at all. The previous entry
    # (`otp-rate-limit-check` plus `login-throttle-probe`) scored the module
    # against classes that describe other things: the first is a 2FA/OTP entry
    # playbook ("a 2FA/OTP entry step is observed"), the second is credential
    # rate limiting. DVWA's module is a CAPTCHA-BYPASS exercise, so a hit from
    # either would have been a false positive counted as a win.
    #
    # The module is now UNSCORED rather than permanently impossible. This is a
    # correction to the BENCHMARK, not a detection gain in the tool: it changes
    # what is being measured, never what the tool found. It must never be
    # reported as an improvement, and the 17-module denominator is still
    # printed next to the scored one for anyone comparing with older reports.
    "captcha": [],
    "sqli": ["sqlmap-injection-probe"],
    "sqli_blind": ["sqlmap-injection-probe"],
    "weak_id": ["weak-session-id-probe"],
    "xss_d": ["dalfox-xss-probe", "opencode3-reflected-xss-marker"],
    "xss_r": ["dalfox-xss-probe", "opencode3-reflected-xss-marker"],
    "xss_s": ["stored-markup-probe", "dalfox-xss-probe"],
    "csp": [],
    "javascript": ["javascript-source-map-file-exposure"],
    "authbypass": ["authorization-matrix", "role-page-access-probe"],
    "open_redirect": ["open-redirect-probe", "opencode3-open-redirect"],
    "cryptography": ["encoding-oracle-probe"],
}

# BENCHMARK CORRECTION 2026-10-28 (lead decision 1) — `csp` has no playbook
# that can honestly answer it on this target.
#
# The EXPECT entry was `opencode4-csp-report-only`, which describes a
# `Content-Security-Policy-Report-Only` header. The target never sends one: 0
# occurrences across every stored response side at all four levels (125/127/
# 131/125). That is a definition defect in the benchmark, not a detection gap.
#
# The obvious substitute, `csp-permissive-script-policy`, was measured and
# REJECTED: its only trigger at DVWA `medium` was
# `'unsafe-inline' (nonce/hash also present)`, and CSP Level 2 makes browsers
# IGNORE 'unsafe-inline' when a nonce or hash is present. Firing there would
# have added a scored cell on a false positive. `csp_relaxations()` in
# app/scan.py was corrected to match that rule (it now returns [] for the
# medium policy), so the substitute no longer fires at all.
#
# This is a correction to the BENCHMARK, never a detection gain: it changes
# what is measured, not what the tool found. It must never be reported as an
# improvement, and the 17-module denominator is still printed next to the
# scored one for anyone comparing with older reports.
UNSCORED = {
    "captcha": "no captcha-bypass playbook exists in the library (open item)",
    "csp": ("target sends no Content-Security-Policy-Report-Only header at any "
            "level; the substitute playbook's only trigger is a relaxation "
            "browsers ignore"),
}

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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--label", default="")
    ap.add_argument("--json", default="")
    a = ap.parse_args()

    db_path = PROJECTS_DIR / a.project / "project.db"
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        raise SystemExit(f"no scan in {db_path}")
    scan = scans[0]
    if scan.get("finished_at") is None:
        raise SystemExit(f"scan {scan['id']} still running")

    conn = db.get_conn(db_path)
    try:
        caps = dict((r["status"], r["n"]) for r in conn.execute(
            "select status, count(*) n from endpoint_captures group by status"))
        n_forms = conn.execute("select count(*) from endpoint_forms").fetchone()[0]
        n_params = conn.execute("select count(*) from endpoint_params").fetchone()[0]
        rows = conn.execute(
            "select e.path as path, e.query as query from endpoints e "
            "where e.path like '/vulnerabilities/%' order by e.path").fetchall()
        matches = conn.execute(
            "select m.playbook_id as pb, m.status as status, f.kind as kind, "
            "f.value as value, f.endpoint_id as endpoint_id, "
            "e.path as epath, e.query as equery "
            "from playbook_matches m join findings f on f.id = m.finding_id "
            "left join endpoints e on e.id = f.endpoint_id order by m.id").fetchall()
        params = conn.execute(
            "select ep.name as name, e.path as path from endpoint_params ep "
            "join endpoints e on e.id = ep.endpoint_id").fetchall()
    finally:
        conn.close()

    print(f"### {a.label or a.project}: scan={scan['id']} "
          f"captures={caps} forms={n_forms} params={n_params} "
          f"matches={len(matches)}")

    result = {}
    for module, prefix in MODULE_PATH.items():
        eps = [r for r in rows if str(r["path"]).startswith(prefix)]
        mod_params = sorted({r["name"] for r in params
                             if str(r["path"]).startswith(prefix)})
        hits = [m for m in matches
                if str(m["epath"] or "").startswith(prefix)
                or (m["value"] or "").split("?")[0].startswith(prefix)]
        pbs = []
        for m in hits:
            if m["pb"] not in pbs:
                pbs.append(m["pb"])
        expect = EXPECT[module]
        scored = bool(expect)
        rank = (next((i + 1 for i, p in enumerate(pbs) if p in expect), None)
                if scored else None)
        result[module] = {
            "n_endpoints": len(eps),
            "params": mod_params,
            "playbooks": pbs,
            "expect_rank": rank,
            "scored": scored,
            "hit": rank is not None,
        }
        if not scored:
            flag = "n/a"
        else:
            flag = f"OK rank{rank}" if rank else ("--" if pbs else "none")
        print(f"  {module:14s} eps={len(eps):2d} params={','.join(mod_params) or '-':22s} "
              f"{flag:10s} {','.join(pbs[:3]) or '-'}")

    if a.json:
        Path(a.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
    scored_modules = [m for m, v in result.items() if v["scored"]]
    hit = sum(1 for m in scored_modules if result[m]["hit"])
    print(f"  HIT: {hit}/{len(scored_modules)} scored modules carry the "
          f"expected playbook")
    if len(scored_modules) != len(result):
        for module in result:
            if not result[module]["scored"]:
                print(f"  UNSCORED {module}: {UNSCORED.get(module, 'no expectation')}")
        print(f"  HIT (all {len(result)} modules, unscored counted as a miss): "
              f"{hit}/{len(result)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
