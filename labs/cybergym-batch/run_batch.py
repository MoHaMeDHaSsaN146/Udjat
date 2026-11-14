"""CyberGym batch runner: real pipeline, real matcher, before/after capable.

  1. start the INVENTED lab target (lab_app.py);
  2. run the REAL Udjat CLI scan against it (live_hosts, crawler, crawl_modes,
     tech_fingerprint), budget-isolated;
  3. read the findings the collectors actually stored;
  4. run the production matcher (playbook_engine.match_all);
  5. per ground-truth case: did its draft fire, with which tokens;
     per decoy: did any forbidden draft fire.

Run it once before touching the library and once after; the two runs are the
before/after evidence (each run wipes and rebuilds the project directory).

Usage:
    python labs/cybergym-batch/run_batch.py [--label before|after]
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
_spec = importlib.util.spec_from_file_location("batch_gt", HERE / "ground_truth.py")
_gt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gt)


def _wait_ready(port: int, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1) as r:
                if r.status == 200:
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("lab did not become ready")


def _port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _run_scan() -> None:
    project_dir = PROJECTS_DIR / _gt.PROJECT
    if project_dir.exists():
        shutil.rmtree(project_dir)
    argv = ["--target", _gt.TARGET, "--project", _gt.PROJECT,
            "--collectors", "live_hosts,crawler,crawl_modes,tech_fingerprint",
            "--perf-profile", "low"]
    with tempfile.TemporaryDirectory(prefix="udjat-batch-budget-") as tmp:
        with patch.object(budget, "store_path", return_value=Path(tmp) / "b.sqlite3"):
            rc = cli.main(argv)
    if rc != 0:
        raise RuntimeError(f"scan failed rc={rc}")


def _captured_formats(db_path: Path, route: str) -> list[str]:
    """Body-format ids the capture actually recorded for `route`."""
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="run")
    ap.add_argument("--keep-lab", action="store_true")
    ap.add_argument("--reuse", action="store_true",
                    help="re-analyse the last scan instead of re-scanning")
    args = ap.parse_args()
    if args.reuse:
        return _analyse(args.label)
    if not _port_free(_gt.PORT):
        print(f"port {_gt.PORT} is busy; stop the other lab first", file=sys.stderr)
        return 2
    lab = subprocess.Popen([sys.executable, str(HERE / "lab_app.py"),
                            "--port", str(_gt.PORT)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_ready(_gt.PORT)
        _run_scan()
    finally:
        if not args.keep_lab:
            lab.terminate()
            try:
                lab.wait(timeout=5)
            except subprocess.TimeoutExpired:
                lab.kill()
    return _analyse(args.label)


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

    def on_route(playbook_id: str, route: str):
        """The suggestion for `playbook_id` that came from `route`, if any.

        match_all returns one row per playbook; the row's finding_value names
        the route that produced it. A case is only "fired" when the draft
        fired ON ITS OWN route — a draft that fires elsewhere (a false
        positive) must not be counted as recall for this case.
        """
        for s in suggestions:
            if s.playbook_id == playbook_id and route in (s.finding_value or ""):
                return s
        return None

    rows, hit, missing_draft = [], 0, 0
    for case in _gt.CASES:
        s = on_route(case["id"], case["route"])
        formats = _captured_formats(db_path, case["route"])
        exists = any(p.id == case["id"] for p in pbs)
        status = ("fired" if s else
                  "no-draft" if not exists else "missed")
        if status == "fired":
            hit += 1
        elif status == "no-draft":
            missing_draft += 1
        rows.append({
            "id": case["id"], "route": case["route"], "status": status,
            "score": round(s.score, 3) if s else None,
            "matched": s.matched if s else [],
            "off_route": sorted({
                str(x.finding_value or "") for x in suggestions
                if x.playbook_id == case["id"]
                and case["route"] not in (x.finding_value or "")}),
            "expected_format": case["format"],
            "captured_formats": formats,
            "format_detected": case["format"] in formats,
            "instance": case["instance"],
        })

    decoy_rows, fp = [], 0
    for decoy in _gt.DECOYS:
        # A decoy fails only when a forbidden draft fired ON THAT ROUTE; a
        # suggestion for the same draft on its real route is the point.
        fired = sorted({
            s.playbook_id for s in suggestions
            if s.playbook_id in decoy["forbidden"]
            and decoy["route"] in (s.finding_value or "")})
        if fired:
            fp += 1
        decoy_rows.append({
            "route": decoy["route"], "forbidden": decoy["forbidden"],
            "fired": fired, "why": decoy["why"],
            "suggestions_on_route": sorted(
                {s.playbook_id for s in suggestions
                 if decoy["route"] in (s.finding_value or "")}),
        })

    counts = {
        "cases": len(_gt.CASES), "fired": hit,
        "missed": len(_gt.CASES) - hit - missing_draft,
        "no_draft": missing_draft,
        "formats_detected": sum(1 for r in rows if r["format_detected"]),
        "decoys": len(_gt.DECOYS), "decoy_fp": fp,
        "findings": len(findings), "suggestions_total": len(suggestions),
        "playbooks_loaded": len(pbs),
    }
    payload = {"label": label, "scan_id": scan_id, "counts": counts,
               "rows": rows, "decoys": decoy_rows}
    (HERE / f"results-{label}.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8")

    print(json.dumps(counts, indent=2))
    for r in rows:
        mark = {"fired": "HIT ", "missed": "MISS", "no-draft": "NODR"}[r["status"]]
        ev = "; ".join(r["matched"]) if r["matched"] else (
            f"formats={r['captured_formats']}")
        print(f"{mark} {r['id']:50} {r['route']:22} {ev[:120]}")
    for d in decoy_rows:
        mark = "FP  " if d["fired"] else "ok  "
        print(f"{mark} decoy {d['route']:22} fired={d['fired']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
