"""Reproduce a collector failure with its traceback visible.

`_run_scan` logs collector exceptions with `log.exception`, but that call runs
AFTER `run_context` has been reset, so the run-log handler's context filter
drops the record — the failure is invisible in runs/<ts>/run.log (that is why
three DVWA runs showed `crawler failed` with no reason). This script patches
Logger.exception to also write to stderr, then runs the real `run_scan` path so
the thread-pool context matches production exactly.

  python repro_collector.py --collector crawler --project dvwa-repro
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import traceback
from pathlib import Path

for _v in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
           "all_proxy", "ALL_PROXY"):
    os.environ.pop(_v, None)

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

_orig = logging.Logger.exception


def _loud(self, msg, *args, **kwargs):  # noqa: ANN001
    sys.stderr.write("\n=== COLLECTOR EXCEPTION ===\n")
    sys.stderr.write((msg % args if args else msg) + "\n")
    traceback.print_exc(file=sys.stderr)
    sys.stderr.write("=== END ===\n\n")
    return _orig(self, msg, *args, **kwargs)


logging.Logger.exception = _loud


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--collector", default="crawler")
    ap.add_argument("--project", default="dvwa-repro")
    ap.add_argument("--level", default="low")
    a = ap.parse_args()

    from app import sessions
    from app.scan import ensure_project, run_scan

    # Reuse an existing project's session so the run is authenticated.
    src = REPO / "projects" / "dvwa4-low" / "sessions.json"
    project = ensure_project("192.168.1.13", a.project)
    if src.exists():
        import shutil
        shutil.copyfile(src, project.project_dir / "sessions.json")

    try:
        sid = run_scan(project, [a.collector], max_workers=1, session="dvwa")
        print("scan", sid, "completed")
    except Exception:
        traceback.print_exc()
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
