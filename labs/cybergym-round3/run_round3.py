"""Round-3 runner: real scan, real matcher, real chain correlation.

    python labs/cybergym-round3/run_round3.py [--label run] [--reuse]

The lab is served on 80 on two loopback hosts (127.0.0.1 and 127.0.0.2). The
scan is the production CLI with the passive collectors; the project is rebuilt
for each run so the count is not polluted by an older corpus. Every number in
results-*.json is read back from the database after the scan, never from the
scenario table.
"""

from __future__ import annotations

import argparse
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
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import budget, cli, crawl_modes, db  # noqa: E402
from app import chains as chains_module  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.collectors import crawler  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.scan import ensure_project  # noqa: E402
from scenarios import DRAFT_EXEMPT, PORT, PROJECT, SCENARIOS, TARGET  # noqa: E402

HERE = Path(__file__).resolve().parent
HOST2 = "127.0.0.2"


def _wait_ready(port: int, timeout: float = 20.0) -> None:
    """Wait for THIS lab, not merely for something answering on port 80.

    A second lab on the same loopback address is a real failure mode in a
    multi-agent checkout: the first version accepted any 200 and the whole
    scan read 404s from the other fixture. The sentinel is the ownership
    check, so a wrong server fails loudly instead of producing a false score.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/__lab_id__", timeout=1) as r:
                if r.status == 200 and b"cybergym-round3" in r.read(256):
                    return
        except OSError:
            pass
        time.sleep(0.2)
    raise RuntimeError("cybergym-round3 lab did not become ready "
                       "(port may be held by another lab)")


def _port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _prepare_project() -> None:
    """Create the project and add the second loopback host before the scan.

    The lab's cross-host chains need 127.0.0.2 to be inside .scope AND present
    in the hosts table, because the crawler seeds one crawl per known host.
    This is a fixture setup step, not a production change.
    """
    project_dir = PROJECTS_DIR / PROJECT
    if project_dir.exists():
        shutil.rmtree(project_dir)
    project = ensure_project(TARGET, PROJECT)
    scope_path = project.project_dir / ".scope"
    scope_path.write_text(f"{TARGET}\n{HOST2}\n", encoding="utf-8")
    # scan_id 0 is a placeholder; live_hosts/crawler update the row with the
    # real scan id. No FK is declared on hosts.first_seen_scan_id.
    db.upsert_host(project.db_path, HOST2, TARGET, 0, is_root=False,
                   status="unknown")


def _run_scan() -> None:
    argv = ["--target", TARGET, "--project", PROJECT,
            "--collectors", "live_hosts,crawler,crawl_modes,tech_fingerprint",
            "--perf-profile", "low"]
    with tempfile.TemporaryDirectory(prefix="udjat-r3-budget-") as tmp, \
            patch.object(budget, "store_path", return_value=Path(tmp) / "b.sqlite3"), \
            patch.object(crawler, "MAX_PAGES", 220), \
            patch.object(crawl_modes, "MAX_PATHS_PER_HOST", 220):
        rc = cli.main(argv)
    if rc != 0:
        raise RuntimeError(f"scan failed rc={rc}")


def _suggestion_on(suggestions, playbook_id: str, route: str):
    for s in suggestions:
        if s.playbook_id == playbook_id and route in (s.finding_value or ""):
            return s
    return None


def _analyse(label: str) -> int:
    db_path = PROJECTS_DIR / PROJECT / "project.db"
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        print("no scan rows", file=sys.stderr)
        return 1
    scan_id = scans[0]["id"]
    findings = db.get_scan_findings(db_path, scan_id)
    pbs = pe.load_playbooks()
    suggestions = pe.match_all(pbs, findings)

    rows = []
    for case in SCENARIOS:
        if case["id"] in DRAFT_EXEMPT:
            continue
        route = case["path"]
        s = _suggestion_on(suggestions, case["id"], route)
        rows.append({
            "id": case["id"], "route": route, "host": case["host"],
            "format": case["format"],
            "status": "fired" if s else "missed",
            "score": round(s.score, 4) if s else None,
            "matched": s.matched if s else [],
        })

    # Decoys are imported lazily so the lab module's route table is the same
    # table the scan saw.
    import lab_app
    decoy_rows = []
    for decoy in lab_app.DECOYS:
        fired = sorted({
            s.playbook_id for s in suggestions
            if s.playbook_id in decoy["forbidden"]
            and decoy["path"] in (s.finding_value or "")})
        near = sorted({
            s.playbook_id for s in suggestions
            if decoy["path"] in (s.finding_value or "")})
        # `fired` is forbidden-only BY DESIGN (a decoy is built against its own
        # drafts), and `ok` therefore says "no draft this decoy was written for
        # fired" — not "this page produced no suggestion". Reading `ok` as
        # precision under-counted the 21 first-pass decoys at 0/21 when the same
        # run's `near` held 5 suggestions on 3 pages (correction added to
        # results.md on 2026-10-28). `ok_near` records the stricter question so
        # the two can never be confused again.
        decoy_rows.append({
            "path": decoy["path"], "why": decoy["why"],
            "content_type": decoy.get("content_type"),
            "forbidden": decoy["forbidden"], "fired": fired, "near": near,
            "ok": not fired, "ok_near": not near,
        })

    # Generality probe: the same bodies served at neutral paths. Only rows
    # with an r3-* draft are counted; the exempt chain companions have an
    # older draft and are reported in the chain table instead.
    renamed_rows = []
    for scenario_id, renamed_path in getattr(lab_app, "RENAMED", {}).items():
        if scenario_id in DRAFT_EXEMPT:
            continue
        hit = _suggestion_on(suggestions, scenario_id, renamed_path)
        renamed_rows.append({
            "id": scenario_id, "path": renamed_path,
            "status": "fired" if hit else "missed",
            "score": round(hit.score, 4) if hit else None,
            "matched": hit.matched if hit else [],
        })

    scores = {(s.finding_id, s.playbook_id): s.score for s in suggestions}
    chain_matches = chains_module.match_and_record(
        type("P", (), {"db_path": db_path})(), findings=findings, scores=scores)
    chain_specs, chain_errors = chains_module.load_chains()
    chain_rows = []
    for spec in chain_specs:
        found = [m for m in chain_matches if m.chain_id == spec.id]
        chain_rows.append({
            "id": spec.id, "title": spec.title,
            "status": "fired" if found else "missed",
            "matches": [m.as_dict() for m in found],
        })

    counts = {
        "scenarios": len(rows),
        "fired": sum(1 for r in rows if r["status"] == "fired"),
        "missed": sum(1 for r in rows if r["status"] == "missed"),
        "decoys": len(decoy_rows),
        "decoy_fp": sum(1 for r in decoy_rows if not r["ok"]),
        "chains": len(chain_rows),
        "chains_fired": sum(1 for r in chain_rows if r["status"] == "fired"),
        "chain_errors": chain_errors,
        "renamed": len(renamed_rows),
        "renamed_fired": sum(1 for r in renamed_rows
                             if r["status"] == "fired"),
        "findings": len(findings),
        "suggestions_total": len(suggestions),
        "playbooks_loaded": len(pbs),
    }
    payload = {"label": label, "scan_id": scan_id, "counts": counts,
               "scenarios": rows, "decoys": decoy_rows, "chains": chain_rows,
               "renamed": renamed_rows}
    (HERE / f"results-{label}.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8")

    print(json.dumps(counts, indent=2))
    for r in rows:
        mark = "HIT " if r["status"] == "fired" else "MISS"
        ev = "; ".join(r["matched"])[:110] if r["matched"] else "-"
        print(f"{mark} {r['id']:48} {r['score'] or 0:6.3f} {ev}")
    for d in decoy_rows:
        print(("FP   " if not d["ok"] else "ok   ") + d["path"]
              + (f"  <- {','.join(d['fired'])}" if d["fired"] else ""))
    for r in renamed_rows:
        mark = "GEN  " if r["status"] == "fired" else "GEN-MISS "
        print(f"{mark} {r['id']:48} {r['path']} "
              f"{r['score'] or 0:6.3f} {'; '.join(r['matched'])[:80]}")
    for c in chain_rows:
        print(("CHAIN " if c["status"] == "fired" else "MISS  ") + c["id"])
        for m in c["matches"]:
            for line in _render(m):
                print(line)
    return 0


def _render(match: dict) -> list[str]:
    out = [f"   score={match['score']} hosts={match['hosts']}"]
    for step in match["steps"]:
        out.append(f"   {step['step_id']:>8} {step['hostname']}{step['path']} "
                   f"({step['playbook'] or 'structural'}) {step['score']}")
        if step.get("disclosed"):
            out.append(f"            discloses {step['disclosed']}")
    for link in match["links"]:
        out.append(f"   link {link['from_step']}.{link['from_name']} -> "
                   f"{link['to_step']} {link['op']} = {link['value']}")
    return out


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
        _wait_ready(PORT)
        _prepare_project()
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
