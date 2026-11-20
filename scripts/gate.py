#!/usr/bin/env python3
"""Fast gate for a change: focused tests, generated docs, negative control.

Run this on Kali (the authorized execution host), never on Windows::

    $PY scripts/gate.py              # ~1-2 minutes
    $PY scripts/gate.py --full       # the whole suite (slow lane)
    $PY scripts/gate.py --run-matrix # re-measure levels 0-3 first

Steps:

1. focused tests — the capability, active_web, levels3 and gate modules;
2. ``scripts/update_docs.py --check`` — generated docs must be current;
3. negative control — ``results/matrix.json`` must contain a level 0 section
   with no ``confirmed``/``candidate``/``failed`` row.  A missing level 0 is a
   failure, not a silent pass: specificity has to be measured, not assumed.

Exit codes: 0 pass, 1 a step failed, 2 the negative control failed.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "labs" / "levels3" / "results" / "matrix.json"
FOCUSED_PATTERNS = (
    "test_capability_*.py",
    "test_active_web*.py",
    "test_levels3_*.py",
    "test_gate_script.py",
)
UNSAFE = ("confirmed", "candidate", "failed")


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


def specificity_failures(payload: dict) -> list[dict]:
    """Rows on level 0 that prove a detector is not specific.

    An absent level 0 section is itself a failure: the control exists to be
    measured, and a gate that passes on no data is worse than no gate.
    """
    rows = ((payload.get("levels") or {}).get("0") or {}).get("rows") or {}
    if not rows:
        return [{"family": "level0", "label": "Level 0 negative control",
                 "verdict": "missing",
                 "detail": f"{MATRIX} has no level 0 rows; run run_matrix.py"}]
    bad = []
    for name, row in rows.items():
        verdict = str((row or {}).get("verdict") or "failed")
        if verdict in UNSAFE:
            bad.append({"family": name,
                        "label": (row or {}).get("label", name),
                        "verdict": verdict,
                        "detail": str((row or {}).get("detail") or "")})
    return bad


def load_matrix() -> tuple[dict, str]:
    if not MATRIX.exists():
        return {}, f"{MATRIX} is missing"
    try:
        return json.loads(MATRIX.read_text(encoding="utf-8")), ""
    except (OSError, ValueError) as exc:
        return {}, f"{MATRIX} is unreadable: {exc}"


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
    parser.add_argument("--no-matrix", action="store_true",
                        help="skip the negative-control check")
    parser.add_argument("--run-matrix", action="store_true",
                        help="re-measure levels 0-3 before checking them")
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

    control_failed = False
    if not args.no_matrix:
        if args.run_matrix:
            results.append(run("levels 0-3 matrix",
                               [sys.executable, "labs/levels3/run_matrix.py"]))
        payload, problem = load_matrix()
        if problem:
            results.append({"label": "negative control", "ok": False,
                            "code": 1, "seconds": 0.0, "output": problem})
            control_failed = True
        else:
            failures = specificity_failures(payload)
            rows = len(((payload.get("levels") or {}).get("0") or {})
                       .get("rows") or {})
            if failures:
                control_failed = True
                detail = "\n".join(
                    f"  - {item['label']}: {item['verdict']} — "
                    f"{item['detail'][:120]}" for item in failures)
                results.append({"label": "negative control", "ok": False,
                                "code": 2, "seconds": 0.0,
                                "output": detail})
            else:
                results.append({"label": f"negative control ({rows} rows)",
                                "ok": True, "code": 0, "seconds": 0.0,
                                "output": ""})

    for result in results:
        print_result(result)

    failed = [item for item in results if not item["ok"]]
    if control_failed:
        print("gate: FAILED — the level 0 negative control is not clean")
        return 2
    if failed:
        print(f"gate: FAILED ({len(failed)} step(s))")
        return 1
    print("gate: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
