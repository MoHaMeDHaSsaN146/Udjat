"""Merge the 2026-11-12 build verdicts into ``labs/bwapp/coverage.json``.

The pack is the route-level coverage memory.  This script records the exact
check that ran for each route touched by the authorized build, promotes a
route to ``automated_finding`` only when a confirmation proves the route's
claim, and leaves the two session rows (40, 42) at ``bounded_probe`` because
the check confirmed a different header gap, not the named weakness.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402

PENDING_PLAYBOOK = {
    "check_reflected_script_xss": "reflected-script-xss",
    "check_boolean_param_access": "boolean-param-access",
    "check_session_id_in_url": "session-id-in-url",
    "check_directory_listing_traversal": "traversal-directory-list",
    "check_traversal_file_read": "traversal-file-read",
}

PACK = ROOT / "labs" / "bwapp" / "coverage.json"
RESULTS = ROOT / "labs" / "bwapp"

# route -> (playbook, param, forced status, reason)
FORCE = {
    "/smgmt_cookies_secure.php": (
        "transport-hygiene-check", "", "bounded_probe",
        "the check observed a missing CSP, not a missing Secure cookie on HTTP; "
        "the named row is not proven"),
    "/smgmt_strong_sessions.php": (
        "transport-hygiene-check", "", "bounded_probe",
        "missing HttpOnly on one cookie is not proof of weak session-id strength"),
    "/htmli_current_url.php": (
        "reflected-marker", "x-udjat", "bounded_probe",
        "the query marker was HTML-encoded; the exercise reflects the URL path "
        "and no generic path-mutation check exists"),
    "/sm_cross_domain_policy.php": (
        "disclosure-endpoint", "", "not_verified",
        "no /crossdomain.xml exists in this tree; the page is explanatory"),
    "/secret-cors-1.php": (
        "cors-live-probe", "", "bounded_probe",
        "ACAO '*' is served without credentials; the check deliberately does not "
        "equate a public wildcard with privileged cross-origin read"),
    "/insecure_crypt_storage_1.php": (
        "manual-read-only-localstorage", "", "manual",
        "read-only live evidence: localStorage.secret is a non-hashed secret; "
        "the value is not stored in the pack"),
    "/insecure_crypt_storage_3.php": (
        "manual-read-only-encoded-cookie", "", "manual",
        "read-only live evidence: the secret cookie is valid base64 after URL-decode; "
        "encoding is reversible, not encryption"),
    "/information_disclosure_4.php": (
        "manual-read-only-default-favicon", "", "manual",
        "read-only live evidence: the page links the served default Drupal favicon"),
}


def load_rows() -> dict[str, list[dict]]:
    rows: dict[str, list[dict]] = {}

    def add(route: str, playbook: str, param: str, verdict: str, summary: str):
        rows.setdefault(route, []).append({
            "playbook": playbook or "manual-verification",
            "param": param or "",
            "verdict": verdict or "inconclusive",
            "summary": str(summary or "")[:600],
        })

    for name in ("mapping-results-2026-11-12.json",
                 "mapping-results-2026-11-12-r2.json",
                 "mapping-results-2026-11-12-r3.json"):
        path = RESULTS / name
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for row in data.get("rows", []):
            add(row.get("route", ""), row.get("playbook", ""),
                row.get("param", ""), row.get("verdict", ""),
                row.get("summary", ""))

    stored = RESULTS / "stored-xss-results-2026-11-12.json"
    if stored.exists():
        data = json.loads(stored.read_text(encoding="utf-8"))
        for row in data.get("rows", []):
            add(row.get("route", ""), row.get("playbook", ""),
                row.get("param", ""), row.get("verdict", ""),
                row.get("summary", ""))

    sqli = RESULTS / "sqli-results-2026-11-12-r3.json"
    if sqli.exists():
        data = json.loads(sqli.read_text(encoding="utf-8"))
        for row in data.get("rows", []):
            if not row.get("playbook"):
                continue
            add(row.get("route", ""), row.get("playbook", ""),
                row.get("param", ""), row.get("verdict", ""),
                row.get("summary", ""))

    business = RESULTS / "business-logic-results-2026-11-12.json"
    if business.exists():
        data = json.loads(business.read_text(encoding="utf-8"))
        entry = data.get("target_entry", {})
        result = data.get("result", {})
        add(entry.get("route", ""), entry.get("playbook", ""), "",
            result.get("verdict", ""), result.get("summary", ""))

    manual_secrets = RESULTS / "manual-client-secrets-2026-11-12.json"
    if manual_secrets.exists():
        data = json.loads(manual_secrets.read_text(encoding="utf-8"))
        for row in data.get("rows", []):
            playbook = ("phpinfo-page-exposed" if row.get("bug_id") == 124
                        else row.get("check", "manual-read-only"))
            add(row.get("route", ""), playbook, "",
                row.get("verdict", ""), row.get("summary", ""))

    pending = RESULTS / "pending-check-results-2026-11-12.json"
    if pending.exists():
        data = json.loads(pending.read_text(encoding="utf-8"))
        for row in data.get("rows", []):
            inputs = row.get("inputs") or {}
            url = str(inputs.get("url") or "")
            if not url:
                continue
            playbook = PENDING_PLAYBOOK.get(row.get("check", ""),
                                             row.get("check", ""))
            summary = row.get("summary", "")
            evidence = row.get("evidence", "")
            add(urlsplit(url).path or "/", playbook,
                inputs.get("param") or inputs.get("field") or "",
                row.get("verdict", ""),
                f"{summary} || {evidence}")

    manual = RESULTS / "manual-sqli-2026-11-12.json"
    if manual.exists():
        data = json.loads(manual.read_text(encoding="utf-8"))
        for row in data.get("rows", []):
            if row.get("verified"):
                add(row.get("route", ""), "manual-verification",
                    row.get("param", ""), "confirmed",
                    f"manual single-quote oracle: {row.get('quote_error')}")

    return rows


def main() -> int:
    pack = json.loads(PACK.read_text(encoding="utf-8"))
    rows = load_rows()
    by_route = {entry["route"]: entry for entry in pack["routes"]}
    added = 0
    for route, outcomes in rows.items():
        if not route:
            continue
        entry = by_route.get(route)
        if entry is None:
            entry = {"route": route, "params": [], "checks": [],
                     "status": "not_verified", "reason": "added by the 2026-11-12 build",
                     "menu_declared": False}
            pack["routes"].append(entry)
            by_route[route] = entry
            added += 1
        for outcome in outcomes:
            if outcome["verdict"] in ("skipped",):
                continue
            duplicate = any(
                check.get("playbook") == outcome["playbook"]
                and check.get("param") == outcome["param"]
                and check.get("verdict") == outcome["verdict"]
                and "2026-11-12" in str(check.get("result", ""))
                for check in entry["checks"])
            if duplicate:
                continue
            entry["checks"].append({
                "playbook": outcome["playbook"],
                "param": outcome["param"],
                "status": "executed",
                "result": f"[2026-11-12 build] {outcome['summary']}",
                "verdict": outcome["verdict"],
            })
        forced = FORCE.get(route)
        if forced:
            playbook, param, status, reason = forced
            entry["status"] = status
            entry["reason"] = reason
            if not any(check.get("playbook") == playbook
                       and check.get("param") == param
                       for check in entry["checks"]):
                entry["checks"].append({
                    "playbook": playbook, "param": param,
                    "status": "executed",
                    "result": f"[2026-11-12 build] {reason}",
                    "verdict": "inconclusive",
                })
        elif any(check.get("verdict") == "confirmed" for check in entry["checks"]):
            entry["status"] = "automated_finding"
            entry["reason"] = "a check confirmed this route in the 2026-11-12 build"
        elif any(check.get("verdict") in ("not_found", "inconclusive", "error")
                 for check in entry["checks"]):
            entry["status"] = "bounded_probe"
            entry["reason"] = "a check ran and did not confirm"

    counts = Counter(entry.get("status") for entry in pack["routes"])
    pack["summary"]["automated_finding"] = counts.get("automated_finding", 0)
    pack["summary"]["bounded_probe"] = counts.get("bounded_probe", 0)
    pack["summary"]["not_verified"] = counts.get("not_verified", 0)
    pack["summary"]["suggestion_only"] = counts.get("suggestion_only", 0)
    pack["summary"]["routes_with_executed_check"] = sum(
        1 for entry in pack["routes"] if entry.get("checks"))
    pack["summary"]["scan_id"] = 20
    pack["measured_at"] = db.now_iso()
    PACK.write_text(json.dumps(pack, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
    print(json.dumps({"routes_total": len(pack["routes"]), "added": added,
                      "counts": counts}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
