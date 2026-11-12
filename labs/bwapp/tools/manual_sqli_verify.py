"""Manual verification for the SQLi pages sqlmap capped at 300s.

Read-only comparison of a benign value and a single-quote value.  A database
error signature on the quote response (and not on the benign one) is the
manual oracle; it is written to ``manual-sqli-2026-11-12.json`` as operator
evidence, not as an automated detector.  No data is extracted.
"""
from __future__ import annotations

import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import db, sessions  # noqa: E402
from app.scheduler import resolve_project  # noqa: E402

BASE = "http://127.0.0.1:8081"
OUT = ROOT / "labs" / "bwapp" / "manual-sqli-2026-11-12.json"
SIGNATURES = (
    "you have an error in your sql syntax",
    "sql syntax",
    "warning: mysqli",
    "warning: mysql",
    "mysql_fetch",
    "fatal error",
    "unclosed quotation mark",
    "quoted string not properly terminated",
)


def _request(method: str, url: str, cookie: str, body: bytes | None = None,
             headers: dict | None = None):
    all_headers = {"Cookie": cookie} if cookie else {}
    if headers:
        all_headers.update(headers)
    if body is not None:
        all_headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(url, data=body, headers=all_headers,
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return (response.status,
                    response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except Exception as exc:                       # noqa: BLE001 - probe
        return None, str(exc)


def _sig(body: str) -> str:
    low = body.lower()
    for signature in SIGNATURES:
        if signature in low:
            return signature
    return ""


def main() -> int:
    project = resolve_project("bwapp-r4")
    cookie = sessions.jar_for(project, "login", "127.0.0.1:8081") or ""
    rows = []
    get_pages = [
        {"bug_id": 29, "route": "/sqli_5.php", "param": "title"},
        {"bug_id": 16, "route": "/sqli_10-1.php", "param": "title"},
        {"bug_id": 27, "route": "/sqli_15.php", "param": "title"},
    ]
    for page in get_pages:
        base_url = f"{BASE}{page['route']}?{page['param']}=1"
        quote_url = f"{BASE}{page['route']}?{page['param']}=" + urllib.parse.quote("1'")
        bcode, bbody = _request("GET", base_url, cookie)
        tcode, tbody = _request("GET", quote_url, cookie)
        rows.append({
            "bug_id": page["bug_id"], "route": page["route"],
            "method": "GET", "param": page["param"],
            "baseline_status": bcode, "baseline_bytes": len(bbody),
            "quote_status": tcode, "quote_bytes": len(tbody),
            "quote_error": _sig(tbody),
            "baseline_error": _sig(bbody),
            "verified": bool(_sig(tbody) and not _sig(bbody)),
        })

    post_pages = [
        {"bug_id": 18, "route": "/sqli_3.php"},
        {"bug_id": 19, "route": "/sqli_16.php"},
    ]
    for page in post_pages:
        url = BASE + page["route"]
        bbody = urllib.parse.urlencode({"login": "test", "password": "test"}).encode()
        tbody = urllib.parse.urlencode({"login": "test'", "password": "test"}).encode()
        bcode, btext = _request("POST", url, cookie, bbody)
        tcode, ttext = _request("POST", url, cookie, tbody)
        rows.append({
            "bug_id": page["bug_id"], "route": page["route"],
            "method": "POST", "param": "login",
            "baseline_status": bcode, "baseline_bytes": len(btext),
            "quote_status": tcode, "quote_bytes": len(ttext),
            "quote_error": _sig(ttext),
            "baseline_error": _sig(btext),
            "verified": bool(_sig(ttext) and not _sig(btext)),
        })

    # Stored (User-Agent) page: the quote goes into the INSERT that logs the
    # visit; a database error on that request is the manual oracle.
    url = BASE + "/sqli_17.php"
    bcode, btext = _request("GET", url, cookie,
                            headers={"User-Agent": "Mozilla/5.0 udjat-manual"})
    tcode, ttext = _request("GET", url, cookie,
                            headers={"User-Agent": "Mozilla/5.0' udjat-manual"})
    rows.append({
        "bug_id": 24, "route": "/sqli_17.php", "method": "GET",
        "param": "User-Agent", "baseline_status": bcode,
        "baseline_bytes": len(btext), "quote_status": tcode,
        "quote_bytes": len(ttext), "quote_error": _sig(ttext),
        "baseline_error": _sig(btext),
        "verified": bool(_sig(ttext) and not _sig(btext)),
    })

    payload = {"generated_at": db.now_iso(), "target": BASE,
               "note": "manual single-quote oracle; sqlmap had capped these pages "
                       "at 300s; no data extracted",
               "rows": rows,
               "verified": sum(1 for row in rows if row["verified"])}
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    for row in rows:
        print(json.dumps(row, ensure_ascii=False))
    print(f"verified={payload['verified']} written={OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
