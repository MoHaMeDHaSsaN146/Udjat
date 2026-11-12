"""Triage the bWAPP 133-row table against the effective 119-row denominator.

Reads the human table in ``bug-status.md`` (the row ids are the bugs.txt ids),
keeps the 14 RCE/DoS exclusions out, and classifies every remaining row by
status and by the root cause that blocks a verdict.  Writes
``triage-2026-11-12.json``; no network.
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

TABLE = ROOT / "labs" / "bwapp" / "bug-status.md"
OUT = ROOT / "labs" / "bwapp" / "triage-2026-11-12.json"
EXCLUDED = {8, 9, 10, 11, 69, 70, 71, 72, 80, 104, 105, 108, 111, 113}
ROW = re.compile(r"^\|\s*(\d+)\s*\|(.*?)\|(.*?)\|(.*?)\|(.*?)\|\s*$")


def classify(name: str, route: str, status: str) -> str:
    low = f"{name} {route}".lower()
    if "rce" in status or "excluded" in status:
        return "excluded_safety"
    if status == "confirmed":
        return "confirmed"
    if "sqlite" in low or "sqlitemanager" in low:
        return "blocked_component"
    if "captcha" in low or "manual intervention" in low:
        return "blocked_human"
    if "phpmyadmin" in low:
        return "blocked_component"
    if any(word in low for word in ("samba", "ftp ", "snmp", "webdav", "heartbleed",
                                    "poodle", "beast", "ssl 2.0", "smtp", "mitm")):
        return "not_applicable_infra"
    if "dos" in low or "denial" in low or "chunk" in low or "xml bomb" in low:
        return "excluded_safety"
    if "backup" in low or "unreferenced" in low:
        return "excluded_safety"
    if any(word in low for word in ("xss", "html injection", "iframe")):
        return "xss"
    if "sql injection" in low:
        return "sqli"
    if any(word in low for word in ("ldap", "xpath", "xml external", "xxe",
                                    "ssi", "server-side includes", "mail header",
                                    "http response splitting", "http verb",
                                    "parameter pollution", "ssrf", "file upload")):
        return "injection_other"
    if any(word in low for word in ("direct object", "idor", "restrict",
                                    "functional level", "authorization")):
        return "access_control"
    if any(word in low for word in ("session", "cookie", "password", "auth",
                                    "captcha", "csrf", "logout", "login")):
        return "auth_session"
    if any(word in low for word in ("crypt", "base64", "web storage", "secret",
                                    "heartbleed", "transport", "ssl", "tls")):
        return "crypto_disclosure"
    if any(word in low for word in ("robots", "information disclosure", "wsdl",
                                    "host header", "cross-domain", "cors", "xst",
                                    "clickjacking", "phpinfo", "debug")):
        return "config_disclosure"
    return "other"


def main() -> int:
    text = TABLE.read_text(encoding="utf-8").splitlines()
    rows = []
    for line in text:
        match = ROW.match(line)
        if not match:
            continue
        bug_id = int(match.group(1))
        name = match.group(2).strip()
        route = match.group(3).strip().strip("`")
        status = match.group(4).strip()
        evidence = match.group(5).strip()
        if not bug_id or bug_id > 133:
            continue
        rows.append({
            "bug_id": bug_id, "name": name, "route": route,
            "status": status, "evidence": evidence,
            "excluded": bug_id in EXCLUDED,
            "class": classify(name, route, status),
        })

    # de-duplicate if a line is matched twice
    seen = {}
    for row in rows:
        seen[row["bug_id"]] = row
    rows = [seen[key] for key in sorted(seen)]
    effective = [row for row in rows if not row["excluded"]]
    confirmed = [row for row in effective if row["status"] == "فايند مؤكّد"]
    pending = [row for row in effective if row["status"] != "فايند مؤكّد"]

    by_status = Counter(row["status"] for row in effective)
    by_class = defaultdict(lambda: {"total": 0, "confirmed": 0, "pending": 0})
    for row in effective:
        entry = by_class[row["class"]]
        entry["total"] += 1
        entry["confirmed" if row["status"] == "فايند مؤكّد" else "pending"] += 1

    payload = {
        "total_rows": len(rows),
        "excluded": sorted(EXCLUDED),
        "effective_total": len(effective),
        "effective_confirmed": len(confirmed),
        "effective_pending": len(pending),
        "by_status": dict(by_status),
        "by_class": dict(by_class),
        "pending": pending,
    }
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(json.dumps({key: payload[key] for key in (
        "total_rows", "effective_total", "effective_confirmed",
        "effective_pending", "by_status", "by_class")},
        ensure_ascii=False, indent=2))
    print(f"written: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
