"""End-to-end review of the six hackbot-write-up drafts.

Real HTTP lab, real collectors (live_hosts, crawler, crawl_modes,
tech_fingerprint), real matcher, real chain correlation. No mocks.

    python labs/hackbot-review/run_review.py [--label run]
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

from app import budget, chains, cli, db, playbook_engine as pe, sessions  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.scan import ensure_project  # noqa: E402

HERE = Path(__file__).resolve().parent
TARGET = "127.0.0.1"
PROJECT = "hackbot-review"
PORT = 80

SIX = {
    "js-sourcemap-publicly-served": "/static/js/app.4f2a.js.map",
    "sourcemap-sourcescontent-source-disclosure": "/static/js/app.4f2a.js.map",
    "oauth-dynamic-client-registration-open":
        "/.well-known/oauth-authorization-server",
    "firebase-client-config-disclosure": "/assets/firebase-config.json",
    "otp-verification-hash-in-response": "/api/login/validateOtp",
    "production-mock-data-json-directory": "/dummyData/orders.json",
}

DECOYS = {
    "/blog/source-maps": ["sourcemap-sourcescontent-source-disclosure",
                          "js-sourcemap-publicly-served"],
    "/tutorial/otp-hash": ["otp-verification-hash-in-response"],
    "/docs/spring-config": ["cybergym-spring-config-server-property-exposure"],
    "/download/mongo-sample.txt": ["mongo-http-interface-exposed"],
    "/download/prometheus-sample.txt": ["prometheus-metrics-exposed"],
    "/docs/registry-example.json": ["docker-registry-catalog-exposed"],
    "/tutorial/graphql-introspection.json": ["graphql-introspection-exposure"],
}


def wait_ready(timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/__lab_id__",
                                        timeout=1) as r:
                if r.status == 200 and b"hackbot-review" in r.read(64):
                    return
        except OSError:
            pass
        time.sleep(0.2)
    raise RuntimeError("lab did not become ready")


def port_free() -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", PORT)) != 0


def prepare(project: str) -> None:
    project_dir = PROJECTS_DIR / project
    if project_dir.exists():
        shutil.rmtree(project_dir)
    proj = ensure_project(TARGET, project)
    (proj.project_dir / ".scope").write_text(TARGET + "\n", encoding="utf-8")
    sessions.save_session(proj, "lab", "user", TARGET, "lab=1")


def run_scan(project: str, session: str | None) -> None:
    argv = ["--target", TARGET, "--project", project,
            "--collectors", "live_hosts,crawler,crawl_modes,tech_fingerprint",
            "--perf-profile", "low"]
    if session:
        argv += ["--session", session]
    with tempfile.TemporaryDirectory(prefix="udjat-hb-budget-") as tmp, \
            patch.object(budget, "store_path",
                         return_value=Path(tmp) / "b.sqlite3"):
        rc = cli.main(argv)
    if rc != 0:
        raise RuntimeError(f"scan failed rc={rc}")


def analyse(label: str, project: str, mode: str) -> dict:
    db_path = PROJECTS_DIR / project / "project.db"
    scan = db.list_scans(db_path, limit=1)[0]
    findings = db.get_scan_findings(db_path, scan["id"])
    pbs = list(pe.load_playbooks())
    sug = pe.match_all(pbs, findings)
    scores = {(s.finding_id, s.playbook_id): s.score for s in sug}

    print(f"\n########## MODE={mode} project={project} ##########")
    print(f"scan_id={scan['id']} findings={len(findings)} "
          f"suggestions={len(sug)} playbooks={len(pbs)}")

    print("\n-- six hackbot drafts (end-to-end) --")
    hits = {}
    for s in sug:
        if s.playbook_id in SIX:
            hits.setdefault(s.playbook_id, []).append(s)
            print(f"HIT  {s.playbook_id:48} {s.finding_value:42} "
                  f"{s.score:.3f} {'; '.join(s.matched)[:90]}")
    for pid, route in SIX.items():
        if pid not in hits:
            print(f"MISS {pid:48} {TARGET}{route}")

    print("\n-- decoys --")
    fp = 0
    for path, forbidden in DECOYS.items():
        fired = sorted({s.playbook_id for s in sug
                        if s.playbook_id in forbidden
                        and path in (s.finding_value or "")})
        fp += len(fired)
        print(("FP   " if fired else "ok   ") + path
              + (f"  <- {','.join(fired)}" if fired else ""))

    specs, errors = chains.load_chains()
    matches = chains.match_chains(specs, findings, scores)
    print(f"\n-- chains: {len(matches)} matches, {len(errors)} spec errors --")
    for m in matches:
        print(f"CHAIN {m.chain_id} score={m.score} hosts={m.hosts}")
        for b in m.steps:
            print(f"   {b.step_id:>8} {b.hostname}{b.path} "
                  f"({b.playbook or 'structural'}) {b.score}")

    payload = {
        "label": label, "mode": mode, "project": project,
        "scan_id": scan["id"], "findings": len(findings),
        "suggestions": len(sug),
        "six": {pid: [{"route": s.finding_value, "score": s.score,
                       "matched": s.matched} for s in rows]
                for pid, rows in hits.items()},
        "decoys": DECOYS, "decoy_fp": fp,
        "chains": [{"id": m.chain_id, "score": m.score,
                    "steps": [b.__dict__ for b in m.steps]} for m in matches],
        "chain_errors": errors,
    }
    out = HERE / f"results-{label}-{mode}.json"
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nwrote {out}")
    return payload


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="run")
    args = ap.parse_args()
    if not port_free():
        print("port 80 is busy; stop the other lab first", file=sys.stderr)
        return 2
    lab = subprocess.Popen([sys.executable, str(HERE / "lab_app.py"),
                            "--port", str(PORT)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # The standing dual-mode rule: the same lab is scanned once with no bound
    # session and once as the bound session. A draft that only fires in the
    # authenticated pass is seeing something a logged-out visitor cannot.
    modes = [("anon", None), ("auth", "lab")]
    summary = []
    try:
        wait_ready()
        for mode, session in modes:
            project = PROJECT if mode == "auth" else f"{PROJECT}-anon"
            prepare(project)
            run_scan(project, session)
            summary.append(analyse(args.label, project, mode))
    finally:
        lab.terminate()
        try:
            lab.wait(timeout=5)
        except subprocess.TimeoutExpired:
            lab.kill()
    print("\n########## SUMMARY ##########")
    for row in summary:
        print(f"{row['mode']:5} findings={row['findings']:3} "
              f"suggestions={row['suggestions']:3} "
              f"six_hit={len(row['six'])}/6 decoy_fp={row['decoy_fp']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
