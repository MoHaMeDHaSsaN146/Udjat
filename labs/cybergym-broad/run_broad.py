"""Broad-batch runner: real scans, real matcher, per-scenario and per-decoy rows.

  1. start the four-host INVENTED lab (127.0.0.1-4:80);
  2. scan each host into ONE project, rewriting the scope file per scan so each
     host gets a complete crawl of itself and none of the others;
  3. run the production matcher over the project's current findings;
  4. per scenario: did its own draft fire on the host and path the table says;
  5. per scenario: did any draft from OUTSIDE this batch also fire there — that
     column is the generalisation signal, because those drafts were written
     before these fixtures existed;
  6. per decoy: did any of the drafts it forbids fire on it.

Usage:
    python labs/cybergym-broad/run_broad.py [--label after] [--reuse]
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

from app import budget, db, scope  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.models import Project  # noqa: E402
from app.scan import ensure_project, run_scan  # noqa: E402

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("broad_scenarios",
                                               HERE / "scenarios.py")
_sc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_sc)

PROJECT = "cybergym-broad"
PORT = 80
COLLECTORS = ["live_hosts", "crawler", "crawl_modes", "tech_fingerprint"]
BATCH_PREFIX = "broad-"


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


def _current_findings(db_path: Path, max_scans: int = 20) -> list[dict]:
    """Newest observation of every host in the project.

    Deliberately a local copy of the same rule the chains runner uses (newest
    scan that observed a host wins): `app/chains.py` belongs to the other
    round-3 session, and a lab must not break because its owner edits it.
    """
    done: set[str] = set()
    out: list[dict] = []
    for scan in db.list_scans(db_path, limit=max_scans):
        try:
            rows = db.get_scan_findings(db_path, scan["id"])
        except (OSError, ValueError):
            continue
        by_host: dict[str, list[dict]] = {}
        for row in rows:
            by_host.setdefault(str(row.get("hostname") or "").lower(),
                               []).append(row)
        for host, items in by_host.items():
            if host in done:
                continue
            done.add(host)
            out.extend(items)
    return out


def _path_of(finding: dict) -> str:
    path = str(finding.get("endpoint_path") or "")
    if path:
        return path
    value = str(finding.get("value") or "")
    parts = value.split("/", 1)
    return "/" + parts[1] if len(parts) == 2 else "/"


def _rows_at(index: dict, host: str, route: str) -> list:
    """Findings for a route, preferring the exact path+query.

    Five scenarios are about the URL itself (a JSONP callback name, a token in
    a reset link, an API key, a signed URL, an implicit-grant redirect), and the
    collector stores those findings with the query string attached
    (`127.0.0.2/api/users?callback=cb`). Looking only at the bare path reports
    them as "no finding", which is what the first run did.
    """
    rows = index.get((host, route))
    if rows:
        return rows
    return index.get((host, route.split("?")[0]), [])


def _scan_all() -> None:
    project_dir = PROJECTS_DIR / PROJECT
    if project_dir.exists():
        shutil.rmtree(project_dir)
    project = ensure_project(_sc.HOSTS[0], PROJECT)
    with tempfile.TemporaryDirectory(prefix="udjat-broad-budget-") as tmp:
        with patch.object(budget, "store_path",
                          return_value=Path(tmp) / "b.sqlite3"):
            for host in _sc.HOSTS:
                scope.write_scope(project.project_dir, [host])
                target = Project(
                    name=project.name, root_target=host,
                    project_dir=project.project_dir, db_path=project.db_path,
                    scope_path=project.scope_path)
                scan_id = run_scan(target, COLLECTORS, max_workers=4,
                                   scope_lines=[host])
                print(f"  scanned {host} -> scan {scan_id}")
    scope.write_scope(project.project_dir, list(_sc.HOSTS))


def _analyse(label: str) -> int:
    project = ensure_project(_sc.HOSTS[0], PROJECT)
    findings = _current_findings(project.db_path)
    suggestions = pe.match_all(pe.load_playbooks(), findings)
    by_finding: dict[int, list] = {}
    for sug in suggestions:
        by_finding.setdefault(sug.finding_id, []).append(sug)

    # (host, path) -> [(finding_id, [suggestion])]. Both the exact path+query
    # and the bare path are indexed, so a scenario written as `/api/users?cb=1`
    # and the same route reached without the query both resolve.
    index: dict[tuple[str, str], list] = {}
    for finding in findings:
        host = str(finding.get("hostname") or "").lower()
        path = _path_of(finding)
        row = (int(finding.get("id") or 0),
               by_finding.get(int(finding.get("id") or 0), []))
        for key in {path, path.split("?")[0]}:
            index.setdefault((host, key), []).append(row)

    positives, decoys = _sc.placement()

    rows, fired, missed = [], 0, []
    for host, scenario in positives:
        want = BATCH_PREFIX + scenario["id"]
        here = _rows_at(index, host, scenario["route"])
        hits = [(fid, sug) for fid, sugs in here
                for sug in sugs if sug.playbook_id == want]
        others = sorted({sug.playbook_id for _fid, sugs in here
                         for sug in sugs
                         if not sug.playbook_id.startswith(BATCH_PREFIX)})
        formats = sorted({f for f in (scenario.get("fmt") or "",) if f})
        status = "fired" if hits else "missed"
        if hits:
            fired += 1
        else:
            missed.append(scenario["id"])
        rows.append({
            "id": scenario["id"], "cls": scenario["cls"],
            "stack": scenario["stack"], "host": host,
            "path": scenario["route"],
            "fmt": scenario.get("fmt"), "severity": scenario["severity"],
            "evidence_type": ("strong format" if scenario.get("fmt")
                              and scenario["fmt"] in pe.STRONG_BODY_FORMATS
                              else "weak format" if scenario.get("fmt")
                              else "header/url only"),
            "status": status,
            "score": round(max(s.score for _f, s in hits), 3) if hits else None,
            "matched": list(hits[0][1].matched) if hits else [],
            "reason": hits[0][1].reason if hits else "",
            "other_drafts": others,
            "formats_detected": formats,
        })

    decoy_rows, decoy_fp = [], 0
    for host, decoy in decoys:
        here = _rows_at(index, host, decoy["route"])
        got = sorted({sug.playbook_id for _fid, sugs in here for sug in sugs})
        bad = [pid for pid in got
               if pid in decoy["forbidden"]
               or pid[len(BATCH_PREFIX):] in decoy["forbidden"]
               or pid in {BATCH_PREFIX + f for f in decoy["forbidden"]}]
        if bad:
            decoy_fp += 1
        decoy_rows.append({**{k: v for k, v in decoy.items() if k != "body"},
                           "host": host, "path": decoy["route"],
                           "fired": bad, "all_drafts": got})

    counts = {
        "scenarios": len(positives), "fired": fired, "missed": len(missed),
        "decoys": len(decoys), "decoy_fp": decoy_fp,
        "findings": len(findings), "suggestions_total": len(suggestions),
        "playbooks_loaded": len(pe.load_playbooks()),
        "formats_total": len(pe.BODY_FORMATS),
        # Only formats on a scenario that actually fired. Counting every
        # scenario's format would report 42 whether or not anything matched.
        "distinct_formats_hit": len({r["fmt"] for r in rows
                                     if r["fmt"] and r["status"] == "fired"}),
        "already_covered_by_library": sum(1 for r in rows if r["other_drafts"]),
    }
    payload = {"label": label, "counts": counts, "rows": rows,
               "decoys": decoy_rows, "missed": missed}
    (HERE / f"results-{label}.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8")

    print(json.dumps(counts, indent=2))
    for row in rows:
        mark = "HIT " if row["status"] == "fired" else "MISS"
        extra = f" +lib:{','.join(row['other_drafts'][:2])}" if row["other_drafts"] else ""
        print(f"{mark} {row['id']:38} {row['cls']:24} {row['evidence_type']:16}"
              f" {str(row['score'] or ''):5}{extra}"[:150])
    for row in decoy_rows:
        mark = "FP  " if row["fired"] else "ok  "
        print(f"{mark} decoy {row['host']}{row['path']:34} {row['why'][:60]}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="run")
    ap.add_argument("--reuse", action="store_true")
    ap.add_argument("--keep-lab", action="store_true")
    args = ap.parse_args()
    if args.reuse:
        return _analyse(args.label)
    if not _port_free(PORT):
        print(f"port {PORT} is busy; stop the other lab first", file=sys.stderr)
        return 2
    lab = subprocess.Popen([sys.executable, str(HERE / "lab_app.py"),
                            "--port", str(PORT)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for host in _sc.HOSTS:
            _wait_ready(host, PORT)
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
