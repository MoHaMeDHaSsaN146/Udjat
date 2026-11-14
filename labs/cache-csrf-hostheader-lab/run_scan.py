"""Run the Udjat CLI with an isolated request-budget DB.

The dashboard keeps projects/.request-budget.sqlite3 open, which can make a
concurrent CLI scan report every collector as degraded. This wrapper points
budget.store_path at a temp file for the duration of the scan only.

Usage:
    python labs/cache-csrf-hostheader-lab/run_scan.py --target 127.0.0.1 \
        --project lab-cache-csrf-clean --collectors ... --perf-profile low
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app import cli  # noqa: E402


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="udjat-lab-budget-") as tmp:
        with patch("app.budget.store_path", return_value=Path(tmp) / "budget.sqlite3"):
            return cli.main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
