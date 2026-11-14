"""Known-class recall runner (operator's bar, not a generic FP lab).

Pipeline measured — nothing hand-crafted:
  1. start the REAL lab target (lab_app.py, genuine instances);
  2. run the REAL Udjat CLI scan against it (live_hosts, crawler,
     tech_fingerprint), budget-isolated the same way the other labs are;
  3. read the findings the collectors actually stored;
  4. run the production matcher (playbook_engine.match_all) over those
     findings;
  5. per ground-truth draft: did it fire, and was the verdict backed by a
     Tier B signal? Cite the raw matched labels.

A draft whose instance is genuinely present but which does not fire is a
FALSE NEGATIVE on the metric the operator cares about; its one-line reason is
derived from whether the collector ever reached the route at all.

Usage:
    python labs/known-class-recall/run_recall.py [--keep-lab]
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
_spec = importlib.util.spec_from_file_location("recall_gt", HERE / "ground_truth.py")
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
    with tempfile.TemporaryDirectory(prefix="udjat-recall-budget-") as tmp:
        with patch.object(budget, "store_path", return_value=Path(tmp) / "b.sqlite3"):
            rc = cli.main(argv)
    if rc != 0:
        raise RuntimeError(f"scan failed rc={rc}")


def _classify(case: dict, fired: dict | None, reached: bool) -> tuple[str, str]:
    if fired:
        tier_b = any("[Tier B]" in m for m in fired["matched"])
        tier_a_only = bool(fired["matched"]) and not tier_b
        if tier_b:
            return "fired-tier-b", fired["matched"][0]
        if tier_a_only:
            return "fired-tier-a-only", fired["matched"][0]
        return "fired-no-evidence", ""
    if not reached:
        return "fn", "crawler never reached the signal (route absent from findings)"
    signal = case["signal"]
    if signal in ("header", "body", "status", "behavior"):
        return "fn", ("signal format not in the drafted detection logic: endpoint "
                      "findings store path only (no %s)" % signal)
    return "fn", "other (route reached and path-level evidence available, still no match)"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the lab's instances include real off-site
    redirects, and this harness must not send traffic anywhere else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _capture(route: str) -> dict | None:
    """Fetch the real response (headers + body head) the collector discards."""
    url = f"http://127.0.0.1:{_gt.PORT}{route}"
    try:
        req = urllib.request.Request(url, method="POST" if route == "/xml" else "GET")
        if route == "/xml":
            req.data = (b'<?xml version="1.0"?><!DOCTYPE stock [<!ENTITY udjat "x">]>'
                        b"<stock>&udjat;</stock>")
        with _OPENER.open(req, timeout=5) as r:
            body = r.read(6000).decode("utf-8", "replace")
            return {"status": r.status,
                    "headers": {k.lower(): v for k, v in r.headers.items()},
                    "body_head": body}
    except urllib.error.HTTPError as exc:
        body = exc.read(6000).decode("utf-8", "replace")
        return {"status": exc.code,
                "headers": {k.lower(): v for k, v in exc.headers.items()},
                "body_head": body}
    except OSError:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep-lab", action="store_true")
    ap.add_argument("--no-counterfactual", action="store_true")
    args = ap.parse_args()
    if not _port_free(_gt.PORT):
        print(f"port {_gt.PORT} is busy; stop the other lab first", file=sys.stderr)
        return 2
    lab = subprocess.Popen([sys.executable, str(HERE / "lab_app.py"),
                            "--port", str(_gt.PORT)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_ready(_gt.PORT)
        _run_scan()
        _analyse(args)
    finally:
        if not args.keep_lab:
            lab.terminate()
            try:
                lab.wait(timeout=5)
            except subprocess.TimeoutExpired:
                lab.kill()
    return 0


def _analyse(args) -> None:
    """Match the recorded findings, then run the counterfactual per FN."""
    db_path = PROJECTS_DIR / _gt.PROJECT / "project.db"
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        print("no scan rows", file=sys.stderr)
        raise SystemExit(1)
    scan_id = scans[0]["id"]
    findings = db.get_scan_findings(db_path, scan_id)
    pbs = pe.load_playbooks()
    suggestions = pe.match_all(pbs, findings)
    by_pb: dict[str, dict] = {}
    for s in suggestions:
        by_pb.setdefault(s.playbook_id, {"finding": s.finding_value,
                                        "score": s.score,
                                        "matched": s.matched,
                                        "reason": s.reason})

    pbmap = {p.id: p for p in pbs}
    rows, counts = [], {"tested": 0, "fired_b": 0, "fired_a": 0, "fn": 0,
                        "reached": 0, "cf_fires": 0, "cf_total": 0}
    for idx, case in enumerate(_gt.CASES):
        route = case["route"].split("?")[0]
        reached = any(route in (f.get("value") or "") or
                      route in (f.get("endpoint_path") or "")
                      for f in findings)
        fired = by_pb.get(case["id"])
        status, note = _classify(case, fired, reached)
        counts["tested"] += 1
        counts["reached"] += int(reached)
        counts[{"fired-tier-b": "fired_b",
                "fired-tier-a-only": "fired_a",
                "fn": "fn"}[status]] += 1
        cf = None
        if status == "fn" and not args.no_counterfactual:
            counts["cf_total"] += 1
            cap = _capture(case["route"])
            if cap and case["id"] in pbmap:
                live = {"id": 9000 + idx, "hostname": _gt.TARGET,
                        "kind": "endpoint", "value": f"{_gt.TARGET}{route}",
                        "endpoint_path": route, "category": "INFO",
                        "raw_json": json.dumps(cap)[:4000]}
                hits = [s for s in pe.match_all(pbs, [live])
                        if s.playbook_id == case["id"]]
                if hits:
                    counts["cf_fires"] += 1
                    cf = {"fires": True, "score": hits[0].score,
                          "matched": hits[0].matched}
                else:
                    sc, mt = pe.match_score(pbmap[case["id"]], live)
                    cf = {"fires": False, "score": sc, "matched": mt}
                if status == "fn":
                    if cf["fires"]:
                        note = ("collector gap: captured path only (no %s); "
                                "counterfactual with the real response FIRES" %
                                case["signal"])
                    elif case.get("mechanism") in ("behavior", "absence"):
                        note = ("by design: %s class needs the check to run, "
                                "matching cannot decide it" %
                                case.get("mechanism"))
                    else:
                        note = ("matcher/storage gap: real %s present but the "
                                "recorded weight keeps it below the gate" %
                                case["signal"])
        rows.append({"id": case["id"], "category": case["category"],
                     "status": status, "route": case["route"],
                     "reached": reached,
                     "score": fired["score"] if fired else None,
                     "matched": fired["matched"] if fired else [],
                     "note": note, "counterfactual": cf,
                     "instance": case["instance"]})

    counts["fn_collector"] = sum(1 for r in rows
                                if r["note"].startswith("collector gap"))
    counts["fn_by_design"] = sum(1 for r in rows
                                if r["note"].startswith("by design"))
    counts["fn_tuning"] = sum(1 for r in rows
                             if r["note"].startswith("matcher/storage"))

    out_json = HERE / "results.json"
    out_json.write_text(json.dumps({"scan_id": scan_id,
                                    "findings": len(findings),
                                    "suggestions": len(suggestions),
                                    "counts": counts, "rows": rows},
                                   indent=2), encoding="utf-8")

    lines = ["# Known-class recall (real target, real pipeline)", "",
             f"scan {scan_id} | findings {len(findings)} | "
             f"suggestions {len(suggestions)} (full library)", "",
             f"- drafts tested: {counts['tested']}",
             f"- routes reached by the crawler: {counts['reached']}",
             f"- fired with Tier B: {counts['fired_b']}",
             f"- fired Tier A-only: {counts['fired_a']}",
             f"- false negatives: {counts['fn']}",
             f"- of those FNs, would fire with the REAL captured response "
             f"(counterfactual, not pipeline): {counts['cf_fires']}/"
             f"{counts['cf_total']}",
             f"  - collector gap (would fire): {counts['fn_collector']}",
             f"  - by design (needs check execution): {counts['fn_by_design']}",
             f"  - matcher/storage tuning gap: {counts['fn_tuning']}", "",
             "| draft | cat | fired? | score | evidence (raw) |",
             "|---|---|---|---|---|"]
    for r in rows:
        ev = "; ".join(r["matched"]) if r["matched"] else r["note"]
        if r.get("counterfactual"):
            cf = r["counterfactual"]
            ev += (f" | counterfactual: score {cf['score']:.2f} "
                   f"{'; '.join(cf['matched']) or 'no tier-qualified evidence'}")
        lines.append(f"| `{r['id']}` | {r['category']} | "
                     f"{'YES' if r['status'].startswith('fired') else 'NO'} | "
                     f"{r['score'] if r['score'] is not None else '-'} | {ev} |")
    (HERE / "results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(json.dumps({"scan_id": scan_id, "findings": len(findings),
                      "suggestions": len(suggestions), "counts": counts},
                     indent=2))
    for r in rows:
        mark = "HIT " if r["status"].startswith("fired") else "MISS"
        ev = "; ".join(r["matched"]) if r["matched"] else r["note"]
        if r.get("counterfactual"):
            cf = r["counterfactual"]
            ev += f" | CF score {cf['score']:.2f}: {'; '.join(cf['matched']) or 'still no evidence'}"
        print(f"{mark} {r['id']:52} {r['category']:7} {ev[:150]}")


if __name__ == "__main__":
    raise SystemExit(main())
