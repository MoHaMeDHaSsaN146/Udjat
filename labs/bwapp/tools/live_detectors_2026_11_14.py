"""Run the new read-only detectors against the current bWAPP lab."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from app import checks
from app.models import Project
from app.runtime import run_context

ROOT = Path("/mnt/hgfs/Udjat")
PROJECT_DIR = ROOT / "projects/bwapp-manual-20261113b"
RUNTIME_DB = Path("/home/kali/.local/share/udjat/projects/bwapp-manual-20261113b/project.db")
PROJECT = Project("bwapp-manual-20261113b", "http://127.0.0.1:8081",
                  PROJECT_DIR, RUNTIME_DB, PROJECT_DIR / ".scope")
FINDING = {"hostname": "127.0.0.1", "kind": "endpoint", "category": "INFO",
           "value": "live detector probe", "endpoint_path": "/",
           "raw_json": "{}"}
BASE = "http://127.0.0.1:8081"


def run(name, func, **inputs):
    result = func(FINDING, inputs, PROJECT)
    payload = asdict(result)
    print(json.dumps({"name": name, **payload}, ensure_ascii=False), flush=True)
    return {"name": name, **payload}


def main() -> None:
    with run_context(PROJECT, session="login"):
        rows = [
            run("xst", checks.check_http_methods_xst, url=BASE + "/"),
            run("json-sink", checks.check_reflected_json_marker,
                url=BASE + "/xss_json.php?title=Iron", param="title"),
            run("folder", checks.check_direct_file_access,
                url=BASE + "/restrict_folder_access.php",
                file_url=BASE + "/documents/Iron_Man.pdf"),
            run("device", checks.check_user_agent_access,
                url=BASE + "/restrict_device_access.php"),
            run("cookie-sink", checks.check_cookie_markup_sink,
                url=BASE + "/xss_stored_2.php", param="genre",
                cookie_name="movie_genre"),
            run("crossdomain", checks.check_disclosure_endpoint,
                kind="crossdomain", url=BASE + "/"),
        ]
    out = ROOT / "labs/bwapp/live-detectors-2026-11-14.json"
    out.write_text(json.dumps({"target": BASE, "results": rows}, indent=2,
                              ensure_ascii=False) + "\n", encoding="utf-8")
    print("WROTE", out)


if __name__ == "__main__":
    main()
