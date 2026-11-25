"""Run a capability detector against every level of the local fixture.

The question this answers is not "does the detector fire on its own lab" but
"does it still fire when the route, the parameter and the location of the
signal change".  Each case is one weakness served four times by
``tests/lab_app/detector_levels.py``: exact, renamed, structural and a
hardened control.  A ``control`` that is anything but ``negative`` means the
detector is reading a name, not a behaviour.

Usage (from the repository root, with ``tests/`` on ``PYTHONPATH``)::

    python scripts/detector_levels.py
    python scripts/detector_levels.py --only lfi_wrapper_probe --json
    python scripts/detector_levels.py --levels L1 control

Exit code is 0 only when every level reaches its expected verdict, so the same
command works as a gate before and after a detector change: run it in a
worktree of the previous commit, then in the new tree, and diff the tables.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for entry in (REPO_ROOT, REPO_ROOT / "tests"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from lab_app.detector_levels import LEVELS, run_all, serve  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", action="append", default=[],
                        help="case id to run (repeatable); default: all")
    parser.add_argument("--levels", nargs="+", default=list(LEVELS),
                        choices=list(LEVELS))
    parser.add_argument("--json", action="store_true",
                        help="machine-readable rows instead of a table")
    args = parser.parse_args(argv)

    server, base = serve()
    try:
        requested = tuple(dict.fromkeys(args.only))
        rows = [row for row in run_all(base, only=requested)
                if row["level"] in args.levels]
    finally:
        server.shutdown()
        server.server_close()

    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        header = f"{'detector':32} | " + " | ".join(
            f"{level:9}" for level in args.levels)
        print(header)
        print("-" * len(header))
        grouped: dict[str, dict[str, str]] = {}
        for row in rows:
            grouped.setdefault(row["id"], {})[row["level"]] = row["verdict"]
        for case_id, by_level in grouped.items():
            cells = " | ".join(f"{by_level.get(level, '-'):9}"
                              for level in args.levels)
            print(f"{case_id:32} | {cells}")
        print()
        for row in rows:
            flag = "ok" if row["ok"] else "MISMATCH"
            print(f"{row['id']:34} {row['level']:8} {row['verdict']:12} "
                  f"want {row['expected']:11} {flag}  "
                  f"requests={row['requests']}")
            if not row["ok"]:
                print(f"    evidence: {row['evidence'][:240]}")

    failed = [row for row in rows if not row["ok"]]
    if failed:
        print(f"\n{len(failed)} of {len(rows)} levels did not reach their "
              f"expected verdict", file=sys.stderr)
        return 1
    print(f"\n{len(rows)} levels reached their expected verdict")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
