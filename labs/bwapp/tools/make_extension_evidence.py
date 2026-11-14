"""Build the extension-retest evidence summary without re-sending requests."""

import hashlib
import json
import re
import subprocess
from pathlib import Path

E = Path("labs/bwapp/evidence/extension-retest-2026-11-14")


def body(name):
    return (E / name).read_text(encoding="utf-8", errors="replace")


def td(name):
    return body(name).count("<td>")


def hit(name, pattern):
    found = re.findall(pattern, body(name), flags=re.S)
    return [re.sub(r"<[^>]+>", "", value).strip() for value in found]


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def db(sql):
    return subprocess.check_output([
        "mysql", "-h127.0.0.1", "-ubwapp", "-pbwapp", "-D", "bWAPP",
        "-N", "-B", "-e", sql,
    ], text=True).strip()


pre = (E / "row63-pre-secret.txt").read_text(encoding="utf-8").rstrip("\n")
current = db("SELECT secret FROM users WHERE login='A.I.M.'")
bee = db("SELECT secret FROM users WHERE login='bee'")

payload = {
    "generated_at": "2026-11-14",
    "target": {
        "url": "http://127.0.0.1:8082",
        "host": "kali @ 192.168.8.84",
        "note": (
            "bWAPP is bound to loopback only; 8081 is the original PHP "
            "8.4.21 server, 8082 is the extension-enabled PHP 8.4.27 mirror "
            "of the same source tree"
        ),
        "php_version": "8.4.27",
        "extensions": ["simplexml", "pdo_sqlite", "sqlite3"],
    },
    "rows": {
        "20": {
            "path": "sqli_11.php",
            "status": "confirmed",
            "kind": "boolean-based SQLite injection",
            "baseline": {
                "body_bytes": len(body("sqli11-Iron.html")),
                "td_count": td("sqli11-Iron.html"),
            },
            "true": {
                "payload": "Iron' OR 1=1-- ",
                "body_bytes": len(body("sqli11-IronOR11--.html")),
                "td_count": td("sqli11-IronOR11--.html"),
            },
            "false": {
                "payload": "Iron' AND 1=2-- ",
                "body_bytes": len(body("sqli11-IronAND12--.html")),
                "td_count": td("sqli11-IronAND12--.html"),
                "marker": "No movies were found",
            },
            "evidence": "raw HTML files under labs/bwapp/evidence/extension-retest-2026-11-14/",
        },
        "28": {
            "path": "sqli_14.php",
            "status": "confirmed",
            "kind": "boolean-based blind SQLite injection",
            "baseline": {
                "payload": "Iron Man",
                "marker": hit(
                    "sqli14-IronMan.html",
                    r"The movie (?:exists|does not exist) in our database",
                ),
            },
            "true": {
                "payload": "Iron Man' AND '1'='1",
                "marker": hit(
                    "sqli14-IronManAND11.html",
                    r"The movie (?:exists|does not exist) in our database",
                ),
            },
            "false": {
                "payload": "Iron Man' AND '1'='2",
                "marker": hit(
                    "sqli14-IronManAND12.html",
                    r"The movie (?:exists|does not exist) in our database",
                ),
            },
            "control": {
                "payload": "NoSuchMovie",
                "marker": hit(
                    "sqli14-NoSuchMovie.html",
                    r"The movie (?:exists|does not exist) in our database",
                ),
            },
            "evidence": "raw HTML files under labs/bwapp/evidence/extension-retest-2026-11-14/",
        },
        "30": {
            "path": "xmli_1.php",
            "status": "confirmed",
            "kind": "XPath injection in login form",
            "baseline": {
                "payload": "neo / wrong",
                "marker": hit("xmli-neo-wrong.html", r"Invalid credentials"),
            },
            "true": {
                "payload": "neo / ' or '1'='1",
                "marker": hit(
                    "xmli-neo-or11.html",
                    r"Welcome <b>[^<]+|Your secret: <b>[^<]*",
                ),
            },
            "control": {
                "payload": "nobody / wrong",
                "marker": hit("xmli-nobody-wrong.html", r"Invalid credentials"),
            },
            "evidence": "raw HTML files under labs/bwapp/evidence/extension-retest-2026-11-14/",
        },
        "63": {
            "path": "insecure_direct_object_ref_3.php -> xxe-2.php",
            "status": "confirmed",
            "kind": "insecure direct object reference: reset another user's secret",
            "target_user": "A.I.M.",
            "request_login": "bee",
            "pre_secret_sha256": digest(pre),
            "pre_secret_length": len(pre),
            "changed_marker": "udjat-dor-2026-11-14",
            "change_response": body("row63-change.body").strip(),
            "restore_response": body("row63-restore.body").strip(),
            "post_secret_sha256": digest(current),
            "restored_equal": current == pre,
            "other_user_unchanged": bee == "benign",
            "evidence": (
                "row63-pre-secret.txt, row63-request.xml, row63-change.*, "
                "row63-restore.*"
            ),
        },
    },
}

Path("labs/bwapp/extension-retest-2026-11-14.json").write_text(
    json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(payload["rows"], ensure_ascii=False, indent=2))
print("RESTORED_EQUAL", current == pre, "BEE_UNCHANGED", bee == "benign")
