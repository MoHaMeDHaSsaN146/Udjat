#!/usr/bin/env python3
"""Fast gate for a change: focused tests and generated docs.

Run this on Kali (the authorized execution host), never on Windows::

    $PY scripts/gate.py              # ~1 minute
    $PY scripts/gate.py --full       # the whole suite (slow lane)
    $PY scripts/gate.py --skip-tests # docs only

Steps:

1. focused tests — the capability, active_web and gate modules;
2. ``scripts/update_docs.py --check`` — generated docs must be current.

The level 0-3 lab matrix that used to be step 3 lived under ``labs/levels3``;
that pack is not part of the distributed program, so the gate no longer depends
on it.

Exit codes: 0 pass, 1 a step failed.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FOCUSED_PATTERNS = (
    "test_capability_*.py",
    "test_active_web*.py",
    "test_gate_script.py",
)


def child_env() -> dict:
    env = dict(os.environ)
    paths = [str(ROOT), str(ROOT / "tests")]
    if env.get("PYTHONPATH"):
        paths.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(paths)
    return env


def run(label: str, command: list[str], timeout: int = 1800) -> dict:
    started = time.monotonic()
    try:
        proc = subprocess.run(command, cwd=str(ROOT), env=child_env(),
                              capture_output=True, text=True, timeout=timeout)
        output = (proc.stdout or "") + (proc.stderr or "")
        ok = proc.returncode == 0
        code = proc.returncode
    except subprocess.TimeoutExpired as exc:
        output = f"timed out after {timeout}s: {exc}"
        ok = False
        code = 124
    return {"label": label, "ok": ok, "code": code,
            "seconds": round(time.monotonic() - started, 1),
            "output": output}


def print_result(result: dict) -> None:
    state = "ok" if result["ok"] else "FAIL"
    print(f"[{state}] {result['label']} ({result['seconds']}s)")
    if not result["ok"]:
        tail = "\n".join(result["output"].strip().splitlines()[-30:])
        print(tail)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--full", action="store_true",
                        help="run the whole suite instead of the focused set")
    parser.add_argument("--skip-tests", action="store_true")
    args = parser.parse_args(argv)

    results: list[dict] = []
    if not args.skip_tests:
        if args.full:
            results.append(run("full suite",
                               [sys.executable, "-m", "unittest", "discover",
                                "-s", "tests", "-q"]))
        else:
            for pattern in FOCUSED_PATTERNS:
                results.append(run(
                    f"focused tests {pattern}",
                    [sys.executable, "-m", "unittest", "discover",
                     "-s", "tests", "-p", pattern, "-q"]))
    results.append(run("generated docs",
                       [sys.executable, "scripts/update_docs.py", "--check"]))

    for result in results:
        print_result(result)

    failed = [item for item in results if not item["ok"]]
    if failed:
        print(f"gate: FAILED ({len(failed)} step(s))")
        return 1
    print("gate: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
