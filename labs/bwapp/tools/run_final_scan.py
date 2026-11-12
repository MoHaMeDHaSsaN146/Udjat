"""Authorized final scan for the 2026-11-12 bWAPP build.

Runs only the read-only ``config_surface`` collector with the bound ``login``
session.  ``run_scan`` serializes the project and exports its DB mirror; the
mutation policy is already set to allow for this isolated lab by the caller.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app.scheduler import resolve_project  # noqa: E402
from app.scan import run_scan  # noqa: E402


def main() -> int:
    project = resolve_project("bwapp-r4")
    result = run_scan(project, collector_names=["config_surface"], session="login")
    print(json.dumps({"generated_at": db.now_iso(), "result": result},
                     ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
