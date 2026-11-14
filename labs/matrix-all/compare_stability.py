"""Compare the stability runs: is the matrix deterministic, and if not, where?

Reads `results-stab*.json` written by `stability.sh` and answers the three
questions the brief asks, in order:

1. Did every run see the same population? (findings, endpoints, captures)
2. Do the runs agree route by route, not just in total?
3. Which routes are the ones that move, and does the moving route always
   coincide with an endpoint that has no usable capture?

Usage: python labs/matrix-all/compare_stability.py [--prefix stab]
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(prefix: str) -> list[dict]:
    out = []
    for path in sorted(glob.glob(str(HERE / f"results-{prefix}*.json"))):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        data["_file"] = Path(path).name
        out.append(data)
    return out


def scan_of(data: dict) -> dict:
    scans = data.get("scans") or []
    return scans[-1] if scans else {}


def route_fingerprint(data: dict, role: str = "exact") -> dict[str, tuple]:
    """class -> (top1, tuple of (playbook, score)) for one role."""
    out = {}
    for row in data["rows"]:
        route = (row.get("routes") or {}).get(role)
        if not route:
            continue
        out[row["class"]] = (
            route.get("top1"),
            tuple((s["playbook"], s["score"]) for s in route.get("suggestions") or []),
        )
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="stab")
    ap.add_argument("--role", default="exact")
    args = ap.parse_args()

    runs = load(args.prefix)
    if not runs:
        print("no results files", file=sys.stderr)
        return 1

    print("== 1. population per run ==")
    header = (f"{'file':22} {'findings':>8} {'endpoints':>9} {'captured':>8} "
              f"{'pending':>7} {'error':>5} {'suggest':>7} {'drain':>6} "
              f"{'exact_ok':>8}")
    print(header)
    print("-" * len(header))
    for data in runs:
        scan = scan_of(data)
        report = scan.get("capture_report") or {}
        counts = report.get("captures") or {}
        totals = data.get("totals") or {}
        drain = scan.get("drain_wait") or {}
        print(f"{data['_file']:22} {scan.get('findings_count', 0):8} "
              f"{report.get('endpoints', 0):9} {counts.get('captured', 0):8} "
              f"{len(report.get('pending') or []):7} "
              f"{len(report.get('failed') or []):5} "
              f"{totals.get('exact_total', 0) and '' or ''}"
              f"{sum(1 for r in data['rows'] if (r.get('routes') or {}).get(args.role, {}).get('suggestions')):7} "
              f"{drain.get('waited', 0):6.0f} "
              f"{totals.get('exact_ok', 0):8}")

    print("\n== 2. per-route agreement ==")
    base = runs[0]
    base_fp = route_fingerprint(base, args.role)
    for data in runs[1:]:
        fp = route_fingerprint(data, args.role)
        shared = sorted(set(base_fp) & set(fp))
        same = [k for k in shared if base_fp[k] == fp[k]]
        diff = [k for k in shared if base_fp[k] != fp[k]]
        only_base = sorted(set(base_fp) - set(fp))
        only_run = sorted(set(fp) - set(base_fp))
        print(f"{data['_file']:22} shared={len(shared):3} identical={len(same):3} "
              f"differ={len(diff):3} missing={len(only_base)} extra={len(only_run)}")
        for key in diff:
            a, b = base_fp[key], fp[key]
            print(f"    {key[:60]:60} top1 {a[0]} -> {b[0]}  "
                  f"n={len(a[1])} -> {len(b[1])}")
        for key in only_base[:5]:
            print(f"    {key[:60]:60} only in {base['_file']}")
        for key in only_run[:5]:
            print(f"    {key[:60]:60} only in {data['_file']}")

    print("\n== 3. capture gaps per run ==")
    for data in runs:
        report = scan_of(data).get("capture_report") or {}
        gaps = list(report.get("pending") or []) + [p for p, _ in report.get("failed") or []]
        print(f"{data['_file']:22} {len(gaps):3} route(s) without a usable capture"
              + (f": {', '.join(gaps[:8])}" if gaps else ""))
        services = report.get("services") or []
        if len(services) > 1:
            print(f"{'':22} service origins: {services}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
