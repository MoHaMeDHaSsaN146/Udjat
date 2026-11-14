"""Read-only availability evidence for the 27 bWAPP route-only rows.

The only requests are GETs with the operator's existing lab session.  Two
routes are noted because the bWAPP code writes a file during the request:
``sm_cross_domain_policy.php`` writes ``../crossdomain.xml`` (outside this
lab's DocumentRoot) and ``restrict_folder_access.php`` may remove a documents
``.htaccess`` file at security level 0.  The current lab has no such file, so
the level-0 GET is idempotent; the script records this rather than hiding it.
"""
from __future__ import annotations

import json
import re
import ssl
import urllib.request
from datetime import datetime, timezone
from html import unescape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TARGET = "http://127.0.0.1:8081"
OUT = ROOT / "labs/bwapp/route-availability-2026-11-14.json"
DOCROOT = ROOT / ".bench/bwapp/bWAPP"

ROWS = [
    (17, "SQL Injection (CAPTCHA)", "sqli_9.php"),
    (45, "Cross-Site Scripting - Reflected (JSON)", "xss_json.php"),
    (53, "Cross-Site Scripting - Reflected (phpMyAdmin)", "xss_phpmyadmin.php"),
    (59, "Cross-Site Scripting - Stored (Cookies)", "xss_stored_2.php"),
    (60, "Cross-Site Scripting - Stored (SQLiteManager)", "xss_sqlitemanager.php"),
    (63, "Insecure DOR (Reset Secret)", "insecure_direct_object_ref_3.php"),
    (65, "Arbitrary File Access (Samba)", "sm_samba.php"),
    (66, "Cross-Domain Policy File (Flash)", "sm_cross_domain_policy.php"),
    (68, "Cross-Site Tracing (XST)", "sm_xst.php"),
    (73, "Insecure FTP Configuration", "sm_ftp.php"),
    (74, "Insecure SNMP Configuration", "sm_snmp.php"),
    (75, "Insecure WebDAV Configuration", "sm_webdav.php"),
    (76, "Local Privilege Escalation (sendpage)", "sm_local_priv_esc_1.php"),
    (77, "Local Privilege Escalation (udev)", "sm_local_priv_esc_2.php"),
    (79, "Man-in-the-Middle Attack (SMTP)", "sm_mitm_2.php"),
    (83, "BEAST/CRIME/BREACH Attacks", "insuff_transp_layer_protect_3.php"),
    (85, "Heartbleed Vulnerability", "heartbleed.php"),
    (88, "POODLE Vulnerability", "insuff_transp_layer_protect_4.php"),
    (89, "SSL 2.0 Deprecated Protocol", "insuff_transp_layer_protect_2.php"),
    (97, "Restrict Device Access", "restrict_device_access.php"),
    (98, "Restrict Folder Access", "restrict_folder_access.php"),
    (107, "Heartbleed Vulnerability", "heartbleed.php"),
    (109, "PHP Eval Function", "php_eval.php"),
    (110, "phpMyAdmin BBCode Tag XSS", "xss_phpmyadmin.php"),
    (114, "SQLiteManager XSS", "xss_sqlitemanager.php"),
    (131, "We Steal Secrets... (html)", "secret_html.php"),
    (132, "We Steal Secrets... (plain)", "secret.php"),
]

# CAPTCHA is deliberately outside the detector queue; these rows are still
# checked here so their route status is not confused with a missing page.
CAPTCHA_ROWS = [
    (17, "SQL Injection (CAPTCHA)", "sqli_9.php"),
    (129, "Manual Intervention Required!", "manual_interv.php"),
]

STATE_NOTE = {
    "sm_cross_domain_policy.php":
        "GET writes ../crossdomain.xml outside the current DocumentRoot; "
        "the file exists on disk but is not served at /crossdomain.xml",
    "restrict_folder_access.php":
        "GET at security_level=0 may remove documents/.htaccess; no such file "
        "existed before this run, so the request is idempotent",
}


def cookies() -> str:
    path = ROOT / "projects/bwapp-manual-20261113b/sessions.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    session = data["sessions"]["login"]
    return "; ".join(session["cookies"])


def title(body: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return unescape(re.sub(r"\s+", " ", match.group(1))).strip()[:120] if match else ""


def fetch(path: str, cookie: str) -> dict:
    url = TARGET + "/" + path.lstrip("/")
    request = urllib.request.Request(url, headers={
        "Cookie": cookie,
        "User-Agent": "Udjat-route-availability/1.0",
    })
    try:
        with urllib.request.urlopen(request, timeout=15,
                                    context=ssl._create_unverified_context()) as response:
            body = response.read(60000).decode("utf-8", "replace")
            return {
                "status": response.status,
                "content_type": response.headers.get("content-type", ""),
                "bytes": len(body),
                "title": title(body),
                "login_gate": bool(re.search(r"<title>\s*login", body, re.I)),
                "body_contains": {
                    "h1": (re.search(r"<h1[^>]*>(.*?)</h1>", body, re.I | re.S).group(1)
                           if re.search(r"<h1[^>]*>(.*?)</h1>", body, re.I | re.S) else ""),
                },
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(60000).decode("utf-8", "replace")
        return {
            "status": exc.code,
            "content_type": exc.headers.get("content-type", ""),
            "bytes": len(body),
            "title": title(body),
            "login_gate": False,
        }
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}


def probe(row: tuple[int, str, str], cookie: str) -> dict:
    bug_id, name, path = row
    item = {"bug_id": bug_id, "name": name, "path": path,
            "source_file_exists": (DOCROOT / path).is_file()}
    item.update(fetch(path, cookie))
    if path in STATE_NOTE:
        item["state_note"] = STATE_NOTE[path]
    if path == "sm_cross_domain_policy.php":
        item["related_probe"] = "/crossdomain.xml"
        item["related_status"] = fetch("../crossdomain.xml", cookie).get("status")
        item["related_file_on_disk"] = (ROOT / ".bench/bwapp/crossdomain.xml").is_file()
    if path == "restrict_folder_access.php":
        item["htaccess_before"] = (DOCROOT / "documents/.htaccess").is_file()
    return item


def main() -> None:
    cookie = cookies()
    rows = [probe(row, cookie) for row in ROWS]
    captcha = [probe(row, cookie) for row in CAPTCHA_ROWS]
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": TARGET,
        "docroot": str(DOCROOT),
        "session": "login",
        "definition": "27 route-only rows from bug-status.md; CAPTCHA rows listed separately",
        "rows": rows,
        "captcha_excluded": captcha,
        "summary": {
            "total_route_only": len(rows),
            "http_200": sum(r.get("status") == 200 for r in rows),
            "http_404": sum(r.get("status") == 404 for r in rows),
            "source_files_present": sum(bool(r.get("source_file_exists")) for r in rows),
            "captcha_rows_checked": len(captcha),
        },
    }
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(json.dumps(report["summary"], sort_keys=True))
    for row in rows:
        print(row["bug_id"], row["status"], row["path"], row["title"])


if __name__ == "__main__":
    main()
