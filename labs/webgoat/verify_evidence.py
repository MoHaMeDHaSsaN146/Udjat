"""Audit one WebGoat evidence file: where does each pass get its oracle?

A row is only a pass if the *assignment endpoint* said so. Two shapes are
legitimate and one is not:

* ``last``      — ``lessonCompleted: true`` on the final request. 79 of 84.
* ``cleanup``   — true on the completing request, then a deliberate restore
                  request that returns false. The pass happened; the last
                  request is housekeeping.
* ``evidence``  — no assignment oracle at all (a render or a flag with no
                  AssignmentResult). Counted as evidence-only, never as a
                  confirmed completion.
* anything else — a pass with no oracle anywhere, or a middle-only true that
                  is neither of the above. That is the defect this file exists
                  to catch.

Run:

    python labs/webgoat/verify_evidence.py [evidence.json] [--strict]

``--strict`` also fails on the evidence-only rows (for a build gate); without
it they are reported and accepted, because the report counts them separately.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

#: Rows whose completing request is followed by a deliberate cleanup that
#: returns ``lessonCompleted: false``. The oracle is the completing request;
#: the last one restores the lab.
CLEANUP_ROWS = {
    "sql-injection-3": "department restored through attack3",
    "sql-injection-4": "department restored through attack3",
    "sql-injection-9": "salary restored through attack3",
    "sql-injection-5-grant": "temporary GRANT revoked",
}

#: Rows with no assignment oracle by design (render/flag only).
EVIDENCE_ONLY = {
    "idor-own-profile": "profile render; the endpoint has no lessonCompleted",
}


def _flags(row: dict) -> list[bool]:
    out = []
    for req in row.get("requests") or []:
        payload = req.get("response_json")
        out.append(bool(payload.get("lessonCompleted"))
                   if isinstance(payload, dict) else False)
    return out


def classify(row: dict) -> str:
    flags = _flags(row)
    if not row.get("requests"):
        return "no-request"
    if flags[-1]:
        return "last"
    if any(flags):
        return "middle"
    return "none"


def audit(path: Path, strict: bool = False) -> int:
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data.get("results") or []
    passed = [r for r in rows if r.get("status") == "passed"]

    print(f"evidence: {path}")
    print(f"rows: {len(rows)} | passed {len(passed)} | skipped "
          f"{sum(1 for r in rows if r.get('status') == 'skipped')} | failed "
          f"{sum(1 for r in rows if r.get('status') == 'failed')} | errors "
          f"{sum(1 for r in rows if r.get('status') == 'error')}")

    no_request = [r for r in passed if not (r.get("requests") or [])]
    last = [r for r in passed if classify(r) == "last"]
    middle = [r for r in passed if classify(r) == "middle"]
    none = [r for r in passed if classify(r) == "none"]

    print(f"passed with a recorded request: {len(passed) - len(no_request)}/{len(passed)}")
    print(f"oracle on the LAST request: {len(last)}/{len(passed)}")
    print(f"oracle only on an earlier request: {len(middle)}/{len(passed)}")

    problems: list[str] = []
    for row in middle:
        name = row["name"]
        flags = _flags(row)
        positions = [i for i, f in enumerate(flags, 1) if f]
        if name in CLEANUP_ROWS:
            if not (flags[0] and not flags[-1]):
                problems.append(f"{name}: declared cleanup but flags={flags}")
            print(f"  {name:<26} completing request {positions[0]}/{len(flags)}; "
                  f"last is a cleanup ({CLEANUP_ROWS[name]})")
        elif name in EVIDENCE_ONLY:
            print(f"  {name:<26} evidence-only: {EVIDENCE_ONLY[name]}")
        else:
            problems.append(f"{name}: oracle only at {positions}, last={flags[-1]} "
                            "— not a declared cleanup and not evidence-only")

    print(f"no oracle anywhere: {len(none)}/{len(passed)}")
    for row in none:
        problems.append(f"{row['name']}: passed with no lessonCompleted in any request")

    for row in no_request:
        problems.append(f"{row['name']}: passed with zero recorded requests")

    if strict:
        for row in middle:
            if row["name"] in EVIDENCE_ONLY:
                problems.append(f"{row['name']}: evidence-only row in --strict mode")

    if problems:
        print("\nRESULT: FAIL")
        for problem in problems:
            print("  -", problem)
        return 1

    print(f"\nRESULT: PASS — {len(last)} last-request + "
          f"{len(middle) - sum(1 for r in middle if r['name'] in EVIDENCE_ONLY)} "
          f"completion-then-cleanup + "
          f"{sum(1 for r in middle if r['name'] in EVIDENCE_ONLY)} evidence-only "
          f"= {len(passed)} passed rows")
    return 0


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    strict = "--strict" in argv[1:]
    if args:
        path = Path(args[0])
    else:
        candidates = sorted((Path(__file__).parent / "evidence").glob("solve-*.json"))
        if not candidates:
            print("no evidence file found under labs/webgoat/evidence/")
            return 2
        path = candidates[-1]
    return audit(path, strict=strict)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
