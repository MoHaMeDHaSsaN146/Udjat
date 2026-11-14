"""Error-evidence batch runner: real scan, real matcher, before/after capable.

1. start the INVENTED lab (lab_app.py) on 127.0.0.2:80;
2. run the REAL Udjat CLI scan (live_hosts, crawler, crawl_modes,
   tech_fingerprint), budget-isolated and project-isolated;
3. read the findings the collectors actually stored;
4. run the production matcher;
5. score every ground-truth case on its own route and every decoy.

A body-format change is captured at crawl time, so `--reuse` is only valid for
matcher/library-only changes; adding a detector needs a fresh run.

Usage:
    python labs/error-evidence-lab/run_batch.py --label before
    python labs/error-evidence-lab/run_batch.py --label after
    python labs/error-evidence-lab/run_batch.py --reuse --label after-matcher
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import budget, cli, db  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("error_gt", HERE / "ground_truth.py")
_gt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gt)


def _wait_ready(host: str, port: int, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=1) as r:
                if r.status == 200:
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("lab did not become ready")


def _port_free(host: str, port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex((host, port)) != 0


def _run_scan() -> None:
    project_dir = PROJECTS_DIR / _gt.PROJECT
    if project_dir.exists():
        shutil.rmtree(project_dir)
    argv = ["--target", _gt.TARGET, "--project", _gt.PROJECT,
            "--collectors", "live_hosts,crawler,crawl_modes,tech_fingerprint",
            "--perf-profile", "low"]
    with tempfile.TemporaryDirectory(prefix="udjat-error-budget-") as tmp:
        with patch.object(budget, "store_path", return_value=Path(tmp) / "b.sqlite3"):
            rc = cli.main(argv)
    if rc != 0:
        raise RuntimeError(f"scan failed rc={rc}")


def _captured_formats(db_path: Path, route: str) -> list[str]:
    conn = db.get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT ec.anon_json FROM endpoint_captures ec "
            "JOIN endpoints e ON e.id=ec.endpoint_id WHERE e.path=?",
            (route,)).fetchall()
    finally:
        conn.close()
    out: list[str] = []
    for row in rows:
        try:
            entry = json.loads(row["anon_json"] or "null") or {}
        except (TypeError, ValueError):
            continue
        for name in entry.get("formats") or ():
            if name not in out:
                out.append(name)
    return out


def _on_route(suggestions, playbook_id: str, route: str):
    for s in suggestions:
        if s.playbook_id == playbook_id and route in (s.finding_value or ""):
            return s
    return None


def _queued_on_route(queued, playbook_id: str, route: str):
    """A bridge-created suggestion (scan-time) for this playbook+route."""
    for m in queued:
        if m["playbook_id"] == playbook_id and route in (m["finding_value"] or ""):
            return m
    return None


def _analyse(label: str) -> int:
    db_path = PROJECTS_DIR / _gt.PROJECT / "project.db"
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        print("no scan rows", file=sys.stderr)
        return 1
    scan_id = scans[0]["id"]
    findings = db.get_scan_findings(db_path, scan_id)
    pbs = pe.load_playbooks()
    suggestions = pe.match_all(pbs, findings)
    # The form/param bridge runs at scan time and writes status='suggested'
    # rows directly; they are part of the operator's queue even when the
    # keyword matcher would not have produced them. Count both surfaces.
    queued = db.list_matches(db_path, status="suggested")

    rows, fired = [], 0
    for case in _gt.CASES:
        s = _on_route(suggestions, case["playbook"], case["route"])
        q = _queued_on_route(queued, case["playbook"], case["route"])
        formats = _captured_formats(db_path, case["route"])
        detected = case["format"] is None or case["format"] in formats
        ok = s is not None or q is not None
        if ok:
            fired += 1
        rows.append({
            "kind": case["kind"], "route": case["route"],
            "playbook": case["playbook"], "expected_format": case["format"],
            "captured_formats": formats, "format_detected": detected,
            "fired": ok,
            "source": ("matcher" if s is not None else
                       "bridge" if q is not None else None),
            "score": round(s.score, 3) if s else None,
            "matched": s.matched if s else (
                [q["result"][:160]] if q else []),
            "off_route": sorted({
                str(x.finding_value or "") for x in suggestions
                if x.playbook_id == case["playbook"]
                and case["route"] not in (x.finding_value or "")}),
        })

    decoys, fp = [], 0
    for decoy in _gt.DECOYS:
        hit = sorted({
            s.playbook_id for s in suggestions
            if s.playbook_id in decoy["forbidden"]
            and decoy["route"] in (s.finding_value or "")}
            | {m["playbook_id"] for m in queued
               if m["playbook_id"] in decoy["forbidden"]
               and decoy["route"] in (m["finding_value"] or "")})
        if hit:
            fp += 1
        decoys.append({
            "route": decoy["route"], "fired": hit, "why": decoy["why"],
            "all_on_route": sorted({
                s.playbook_id for s in suggestions
                if decoy["route"] in (s.finding_value or "")}
                | {m["playbook_id"] for m in queued
                   if decoy["route"] in (m["finding_value"] or "")}),
        })

    counts = {
        "cases": len(_gt.CASES), "fired": fired,
        "missed": len(_gt.CASES) - fired,
        "format_cases": sum(1 for c in _gt.CASES if c["kind"] == "format"),
        "formats_detected": sum(1 for r in rows if r["format_detected"]),
        "probe_cases": sum(1 for c in _gt.CASES if c["kind"] == "probe"),
        "decoys": len(_gt.DECOYS), "decoy_fp": fp,
        "findings": len(findings), "suggestions_total": len(suggestions),
        "playbooks_loaded": len(pbs),
    }
    payload = {"label": label, "scan_id": scan_id, "counts": counts,
               "rows": rows, "decoys": decoys}
    (HERE / f"results-{label}.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8")

    print(json.dumps(counts, indent=2))
    for r in rows:
        mark = "HIT " if r["fired"] else "MISS"
        ev = "; ".join(r["matched"]) if r["matched"] else (
            f"formats={r['captured_formats']}")
        print(f"{mark} {r['kind']:<6} {r['route']:<20} {r['playbook']:<45} {ev[:110]}")
    for d in decoys:
        mark = "FP  " if d["fired"] else "ok  "
        print(f"{mark} decoy {d['route']:<18} fired={d['fired']} "
              f"on_route={d['all_on_route']}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="run")
    ap.add_argument("--keep-lab", action="store_true")
    ap.add_argument("--reuse", action="store_true",
                    help="re-analyse the last scan instead of re-scanning")
    args = ap.parse_args()
    if args.reuse:
        return _analyse(args.label)
    if not _port_free(_gt.TARGET, _gt.PORT):
        print(f"{_gt.TARGET}:{_gt.PORT} is busy; stop the other lab first",
              file=sys.stderr)
        return 2
    lab = subprocess.Popen([sys.executable, str(HERE / "lab_app.py"),
                            "--host", _gt.TARGET, "--port", str(_gt.PORT)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_ready(_gt.TARGET, _gt.PORT)
        _run_scan()
    finally:
        if not args.keep_lab:
            lab.terminate()
            try:
                lab.wait(timeout=5)
            except subprocess.TimeoutExpired:
                lab.kill()
    return _analyse(args.label)


if __name__ == "__main__":
    raise SystemExit(main())
