"""SQLi matrix: the 16 SQLi pages that are not already confirmed.

Each runnable page is staged as a ``sqlmap-injection-probe`` suggestion and
executed through ``auto_checks`` with the page's real parameter, method and
carrier.  Pages whose module cannot run on this deployment (no pdo_sqlite, a
rendered CAPTCHA, an XML-only body, a static page) are recorded with the exact
blocker instead of being sent a meaningless request.

Usage (on Kali, inside the repo):
    nohup python3 labs/bwapp/tools/run_sqli_matrix.py > /tmp/sqli-matrix.log 2>&1 &
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import auto_checks, db  # noqa: E402
from labs.bwapp.tools import _build_common as common  # noqa: E402

OUT = ROOT / "labs" / "bwapp" / "sqli-results-2026-11-12.json"

PAGES = [
    {"bug_id": 18, "route": "/sqli_3.php", "param": "login", "method": "POST",
     "data": "login=test&password=test"},
    {"bug_id": 26, "route": "/sqli_4.php", "param": "title", "method": "GET",
     "query": "title=1"},
    {"bug_id": 29, "route": "/sqli_5.php", "param": "title", "method": "GET",
     "query": "title=1"},
    {"bug_id": 14, "route": "/sqli_6.php", "param": "title", "method": "POST",
     "data": "title=1"},
    {"bug_id": 22, "route": "/sqli_7.php", "param": "entry", "method": "POST",
     "data": "entry=udjat&blog=submit"},
    {"bug_id": 25, "route": "/sqli_8-1.php", "status": "blocked_input",
     "reason": "XML body assembled by page JavaScript; no static form/body to test"},
    {"bug_id": 17, "route": "/sqli_9.php", "status": "blocked_human",
     "reason": "a rendered CAPTCHA must be read by a human before the SQLi form"},
    {"bug_id": 16, "route": "/sqli_10-1.php", "param": "title", "method": "GET",
     "query": "title=1"},
    {"bug_id": 20, "route": "/sqli_11.php", "status": "blocked_environment",
     "reason": "PHP has no pdo_sqlite extension on this host; the module returns 500"},
    {"bug_id": 23, "route": "/sqli_12.php", "status": "blocked_environment",
     "reason": "PHP has no pdo_sqlite extension on this host; the module returns 500"},
    {"bug_id": 15, "route": "/sqli_13.php", "param": "movie", "method": "POST",
     "data": "movie=1"},
    {"bug_id": 28, "route": "/sqli_14.php", "status": "blocked_environment",
     "reason": "PHP has no pdo_sqlite extension on this host; the module returns 500"},
    {"bug_id": 27, "route": "/sqli_15.php", "param": "title", "method": "GET",
     "query": "title=1"},
    {"bug_id": 19, "route": "/sqli_16.php", "param": "login", "method": "POST",
     "data": "login=test&password=test"},
    {"bug_id": 24, "route": "/sqli_17.php", "param": "User-Agent", "method": "GET",
     "headers": "{\"User-Agent\": \"Mozilla/5.0 (udjat sqli header)\"}"},
    {"bug_id": 21, "route": "/sqli_drupal.php", "status": "blocked_input",
     "reason": "static explanatory page; no parameter reaches a query"},
]


def _run(project, scan: int, page: dict) -> dict:
    url = common.BASE + page["route"]
    if page.get("query"):
        url += "?" + page["query"]
    inputs = {"url": url, "param": page["param"],
              "method": page.get("method", "GET"), "confirm": "on",
              "level": "3", "risk": "2", "deep": "on",
              "cookie": common.cookie_for(project, page["route"])}
    if page.get("data"):
        inputs["data"] = page["data"]
    if page.get("headers"):
        inputs["headers"] = page["headers"]
    match_id, status = common.stage(
        project, scan, page["route"], "sqlmap-injection-probe",
        f"SQLi matrix bug {page['bug_id']} param {page['param']}")
    if status != "suggested":
        return {"bug_id": page["bug_id"], "route": page["route"],
                "verdict": "skipped", "summary": f"match is already {status}"}
    result = common.execute(project, scan, match_id, inputs)
    match = db.get_match(project.db_path, match_id) or {}
    text = str(match.get("result") or "")
    log = re.search(r"(tool_logs/[\w.\-]+)", text)
    return {"bug_id": page["bug_id"], "route": page["route"],
            "param": page["param"], "match_id": match_id,
            "verdict": result.get("verdict"),
            "summary": str(result.get("summary") or "")[:500],
            "tool_log": log.group(1) if log else "",
            "result": text[:1200]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generation", default="",
                    help="finding generation suffix (re-runs need a new one)")
    args = ap.parse_args()
    if args.generation:
        common.KIND = f"sqli-2026-11-12-{args.generation}"
    project = common.project()
    scan = common.scan_id(project)
    previous = auto_checks.configured(project)
    rows: list[dict] = []
    try:
        auto_checks.save(project, ["sqlmap-injection-probe"])
        for page in PAGES:
            if page.get("status"):
                rows.append({"bug_id": page["bug_id"], "route": page["route"],
                             "verdict": page["status"], "summary": page["reason"]})
                print(json.dumps(rows[-1], ensure_ascii=False), flush=True)
                continue
            row = _run(project, scan, page)
            rows.append(row)
            print(json.dumps({k: row.get(k) for k in
                              ("bug_id", "route", "param", "verdict", "summary",
                               "tool_log")}, ensure_ascii=False), flush=True)
    finally:
        auto_checks.save(project, previous)

    out = (OUT.with_name(f"sqli-results-2026-11-12-{args.generation}.json")
           if args.generation else OUT)
    payload = {"generated_at": db.now_iso(), "scan": scan, "target": common.BASE,
               "generation": args.generation or "r1",
               "pages": len(PAGES), "rows": rows,
               "counts": common.summary(rows)}
    common.write_json(out, payload)
    print(json.dumps(payload["counts"], ensure_ascii=False))
    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
