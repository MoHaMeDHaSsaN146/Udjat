"""Run the Udjat CLI against the exposure lab with an isolated budget DB.

The dashboard keeps projects/.request-budget.sqlite3 open, so a concurrent
CLI scan can report collectors as degraded. This wrapper points the budget
store at a temporary file for the duration of the scan only.

Usage:
    python labs/exposure-library-lab/run_scan.py
    python labs/exposure-library-lab/run_scan.py --target 192.168.1.2 \
        --project exposure-library-lab \
        --collectors live_hosts,crawler,tech_fingerprint,waf_detect
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import cli  # noqa: E402

# The lab's own `app.py` must never shadow the package: load the ground truth
# by file path instead of adding this directory to sys.path.
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "exposure_ground_truth", Path(__file__).with_name("ground_truth.py"))
_gt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gt)
PROJECT, TARGET = _gt.PROJECT, _gt.TARGET


def main() -> int:
    argv = sys.argv[1:]
    if not argv:
        argv = [
            "--target", TARGET,
            "--project", PROJECT,
            "--collectors", "live_hosts,crawler,tech_fingerprint,waf_detect",
            "--perf-profile", "low",
        ]
    with tempfile.TemporaryDirectory(prefix="udjat-exposure-budget-") as tmp:
        with patch("app.budget.store_path",
                   return_value=Path(tmp) / "budget.sqlite3"):
            return cli.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
