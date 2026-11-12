"""Run the new pending-row checks against the live bWAPP lab.

Direct check invocation (not the approval queue): each call still uses the real
HTTP client, scope guard, mutation gate, bound session and budget.  Results are
saved so bug-status can cite an actual response rather than a hand-written
claim.
"""
from __future__ import annotations

import json
import sys
import traceback
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import checks, db  # noqa: E402
from app.runtime import run_context  # noqa: E402
from app.scheduler import resolve_project  # noqa: E402

OUT = ROOT / "labs" / "bwapp" / "pending-check-results-2026-11-12.json"
FINDING = {"hostname": "127.0.0.1:8081"}


def main() -> int:
    project = resolve_project("bwapp-r4")
    rows = []

    def run(name, bug_id, func, inputs):
        row = {"name": name, "bug_id": bug_id,
               "check": getattr(func, "__name__", str(func)),
               "inputs": {k: v for k, v in inputs.items() if k != "cookie"}}
        try:
            result = func(FINDING, inputs, project)
            row.update({"verdict": result.verdict,
                        "summary": result.summary,
                        "evidence": result.evidence,
                        "request_line": (result.request_line or "")[:400],
                        "response_excerpt": (result.response_excerpt or "")[:800]})
        except Exception as exc:  # noqa: BLE001 - a check crash is a result too
            row.update({"verdict": "error", "summary": f"{type(exc).__name__}: {exc}",
                        "trace": traceback.format_exc()[-1200:]})
        rows.append(row)
        print(json.dumps({k: row.get(k) for k in
                          ("name", "bug_id", "verdict", "summary")},
                         ensure_ascii=False))

    with run_context(project, session="login"):
        run("xss_get_script", 43, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/xss_get.php?lastname=x",
             "param": "firstname", "source": "query", "payload": "script"})
        run("xss_post_script", 44, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/xss_post.php", "param": "firstname",
             "source": "form", "field": "firstname",
             "extra": '{"lastname": "x", "form": "submit"}', "payload": "script"})
        run("htmli_get_script", 1, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/htmli_get.php?lastname=x",
             "param": "firstname", "source": "query", "payload": "script"})
        run("htmli_post_script", 2, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/htmli_post.php", "param": "firstname",
             "source": "form", "field": "firstname",
             "extra": '{"lastname": "x", "form": "submit"}', "payload": "script"})
        run("custom_header_script", 49, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/xss_custom_header.php", "param": "bWAPP",
             "source": "header", "field": "bWAPP", "payload": "script"})
        run("href_named_row", 51, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/xss_href-1.php?name=x", "param": "name",
             "source": "query", "payload": "breakout"})
        run("href_breakout_outside_list", None, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/xss_href-2.php?name=x", "param": "name",
             "source": "query", "payload": "breakout"})
        run("iframe_breakout", 5, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/iframei.php?ParamWidth=250&ParamHeight=250",
             "param": "ParamUrl", "source": "query", "payload": "breakout"})
        run("xss_login_script", 52, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/xss_login.php", "param": "login",
             "source": "form", "field": "login",
             "extra": '{"password": "x", "form": "submit"}', "payload": "script"})
        run("php_self_path_script", 54, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/xss_php_self.php",
             "source": "path", "param": "path", "payload": "script"})
        run("current_url_path_script", 3, checks.check_reflected_script_xss,
            {"url": "http://127.0.0.1:8081/htmli_current_url.php",
             "source": "path", "param": "path", "payload": "script"})
        run("admin_portal_boolean", 38, checks.check_boolean_param_access,
            {"url": "http://127.0.0.1:8081/smgmt_admin_portal.php", "param": "admin"})
        run("session_id_url", 41, checks.check_session_id_in_url,
            {"url": "http://127.0.0.1:8081/smgmt_sessionid_url.php"})
        run("traversal_dir_list", 91, checks.check_directory_listing_traversal,
            {"url": "http://127.0.0.1:8081/directory_traversal_2.php",
             "param": "directory", "target": "etc"})
        run("traversal_file_read", 92, checks.check_traversal_file_read,
            {"url": "http://127.0.0.1:8081/directory_traversal_1.php",
             "param": "page"})
    OUT.write_text(json.dumps({"generated_at": db.now_iso(), "rows": rows},
                              ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(f"written: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
