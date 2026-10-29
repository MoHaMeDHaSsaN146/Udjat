"""Chain runner: real scans, real matcher, real correlation, per-step evidence.

  1. start the four-host INVENTED lab (127.0.0.1-4:80);
  2. scan each host into ONE project (the scope file lists all four, so the
     second host is in scope by the operator's own declaration, not by the
     disclosure);
  3. run the production matcher over the project's current findings;
  4. run the production chain correlator;
  5. per case: fired / missed, and the per-step evidence (finding, tokens,
     disclosed value, verified link);
  6. per decoy: did any chain fire using that route as a step.

Usage:
    python labs/cybergym-chains/run_chains.py [--label before|after] [--reuse]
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

from app import budget, chains, cli, db, scope  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.models import Project  # noqa: E402
from app.scan import ensure_project, run_scan  # noqa: E402

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("chain_gt", HERE / "ground_truth.py")
_gt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gt)

COLLECTORS = ["live_hosts", "crawler", "crawl_modes", "tech_fingerprint"]


def _wait_ready(host: str, port: int, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=1) as r:
                if r.status == 200:
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"lab {host} did not become ready")


def _port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _scan_all() -> None:
    project_dir = PROJECTS_DIR / _gt.PROJECT
    if project_dir.exists():
        shutil.rmtree(project_dir)
    project = ensure_project(_gt.HOSTS[0], _gt.PROJECT)
    # One engagement per host: the scope file is rewritten for each scan so a
    # scan of the edge app does not also re-crawl the three internal hosts
    # (which would make "the newest scan per host" a partial crawl of the last
    # target instead of a complete one of each). Correlation then unions the
    # per-host results, which is what a real multi-host engagement looks like.
    with tempfile.TemporaryDirectory(prefix="udjat-chain-budget-") as tmp:
        with patch.object(budget, "store_path", return_value=Path(tmp) / "b.sqlite3"):
            for host in _gt.HOSTS:
                scope.write_scope(project.project_dir, [host])
                target = Project(
                    name=project.name, root_target=host,
                    project_dir=project.project_dir, db_path=project.db_path,
                    scope_path=project.scope_path)
                scan_id = run_scan(target, COLLECTORS, max_workers=4,
                                   scope_lines=[host])
                print(f"  scanned {host} -> scan {scan_id}")
    scope.write_scope(project.project_dir, list(_gt.HOSTS))


def _analyse(label: str) -> int:
    project = ensure_project(_gt.HOSTS[0], _gt.PROJECT)
    findings = chains.current_findings(project.db_path)
    specs, spec_errors = chains.load_chains()
    scores = {(s.finding_id, s.playbook_id): s.score
              for s in pe.match_all(pe.load_playbooks(), findings)}
    matches = chains.match_chains(specs, findings, scores)
    by_id = {}
    for match in matches:
        by_id.setdefault(match.chain_id, []).append(match)

    rows, fired = [], 0
    for case in _gt.CASES:
        got = by_id.get(case["id"], [])
        expected = [tuple(step) for step in case["steps"]]
        ok = None
        for match in got:
            bound = [(s.hostname, s.path) for s in match.steps]
            if bound == expected:
                ok = match
                break
        status = "fired" if ok else ("missed" if got else "no-match")
        if ok:
            fired += 1
        rows.append({
            "id": case["id"], "status": status,
            "why": case["why"],
            "expected_steps": expected,
            "score": round(ok.score, 3) if ok else None,
            "steps": [{
                "step_id": s.step_id, "host": s.hostname, "path": s.path,
                "finding_id": s.finding_id, "playbook": s.playbook,
                "score": round(s.score, 3), "evidence": s.evidence,
                "disclosed": s.disclosed,
            } for s in (ok.steps if ok else [])],
            "links": ok.links if ok else [],
            "wrong_bindings": [
                [f"{s.hostname}{s.path}" for s in m.steps]
                for m in got if m is not ok],
        })

    decoy_rows, decoy_fp = [], 0
    for decoy in _gt.DECOYS:
        hits = []
        for match in by_id.get(decoy["chain"], []):
            if any(s.hostname == decoy["host"] and s.path == decoy["route"]
                   for s in match.steps):
                hits.append(match.chain_id)
        if hits:
            decoy_fp += 1
        decoy_rows.append({**decoy, "fired": sorted(set(hits))})

    counts = {
        "cases": len(_gt.CASES), "fired": fired,
        "missed": len(_gt.CASES) - fired,
        "decoys": len(_gt.DECOYS), "decoy_fp": decoy_fp,
        "chains_loaded": len(specs), "chain_spec_errors": len(spec_errors),
        "findings": len(findings), "chain_matches": len(matches),
        "playbooks_loaded": len(pe.load_playbooks()),
        "suggestions_total": len(scores),
    }
    payload = {"label": label, "counts": counts, "rows": rows,
               "decoys": decoy_rows, "spec_errors": spec_errors}
    (HERE / f"results-{label}.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8")

    print(json.dumps(counts, indent=2))
    for row in rows:
        mark = {"fired": "HIT ", "missed": "MISS", "no-match": "NONE"}[row["status"]]
        detail = ""
        if row["status"] == "fired":
            detail = " | ".join(
                f"{s['host']}{s['path']}" for s in row["steps"])
        elif row["wrong_bindings"]:
            detail = "wrong: " + "; ".join(" -> ".join(b) for b in row["wrong_bindings"])
        print(f"{mark} {row['id']:42} {detail[:110]}")
    for decoy in decoy_rows:
        mark = "FP  " if decoy["fired"] else "ok  "
        print(f"{mark} decoy {decoy['host']}{decoy['route']:32} {decoy['why'][:60]}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="run")
    ap.add_argument("--reuse", action="store_true")
    ap.add_argument("--keep-lab", action="store_true")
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
        for host in _gt.HOSTS:
            _wait_ready(host, _gt.PORT)
        _scan_all()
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
