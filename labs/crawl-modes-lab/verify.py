"""End-to-end proof of the dual-mode rule against a real login-gated target.

Runs the ACTUAL scan pipeline (crawler -> crawl_modes collector) with one saved
operator session, then reports what was observed:

- per route: anonymous status, authenticated status, classification
- whether the response evidence reached the endpoint finding the matcher reads
- whether the matcher can cite a header/status token from that evidence

No fixture strings, no mocked HTTP: the server really redirects/denies
anonymous requests and really serves the pages to the session.

    python labs/crawl-modes-lab/verify.py [--keep]
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from app import crawl_modes, db, runtime, scan, sessions  # noqa: E402
from app.models import Project  # noqa: E402
from app import playbook_engine as pe  # noqa: E402

SESSION = "lab-alice"
COOKIE = "session=alice-lab"
EXPECTED = {"/account": "auth-gated", "/admin": "auth-gated",
            "/api/me": "auth-gated", "/public": "same"}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait(port: int) -> None:
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/health", timeout=1) as response:
                if response.status == 200:
                    return
        except (OSError, urllib.error.URLError):
            time.sleep(0.15)
    raise SystemExit(f"lab on port {port} never became ready")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="keep the lab running")
    args = ap.parse_args()
    port = _free_port()
    host = f"127.0.0.1:{port}"
    lab = subprocess.Popen([sys.executable, str(HERE / "app.py"),
                            "--port", str(port)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    work = Path(tempfile.mkdtemp(prefix="udjat-modes-"))
    try:
        _wait(port)
        project_dir = work / "project"
        project_dir.mkdir()
        project = Project(name="crawl-modes-lab", root_target="127.0.0.1",
                          project_dir=project_dir,
                          db_path=project_dir / "project.db",
                          scope_path=project_dir / ".scope")
        db.init_project_db(project.db_path)
        from app import scope as scope_mod
        # The bare host keeps host-scoped collectors (crawler) in scope; the
        # URL rule with the lab's port is what makes its routes reachable.
        scope_mod.write_scope(project_dir, ["127.0.0.1",
                                           f"http://127.0.0.1:{port}/*"])
        sessions.save_session(project, SESSION, "administrator", host, COOKIE)

        with patch("app.budget.store_path",
                   return_value=work / "budget.sqlite3"):
            scan.run_scan(project, ["crawler", "crawl_modes"],
                          workdir=work, session=SESSION)
            scan_id = db.list_scans(project.db_path, limit=1)[0]["id"]
            rows = db.list_crawl_modes(project.db_path, scan_id)
            findings = db.get_scan_findings(project.db_path, scan_id)

        print(f"\nproject {project_dir}")
        print(f"scan {scan_id} · {len(rows)} routes observed · "
              f"{len(findings)} findings\n")
        print(f"{'route':<18}{'anon':<8}{'auth':<8}classification")
        for row in sorted(rows, key=lambda r: r["path"]):
            print(f"{row['path']:<18}"
                  f"{(row['anon'] or {}).get('status')!s:<8}"
                  f"{(row['auth'] or {}).get('status')!s:<8}"
                  f"{row['classification']}")

        attached = {}
        for finding in findings:
            raw = json.loads(finding.get("raw_json") or "{}")
            if "response" in raw:
                attached[finding["endpoint_path"]] = raw["response"]

        print(f"\nendpoint findings carrying response evidence: "
              f"{len(attached)}/{len([f for f in findings if f['kind'] == 'endpoint'])}")
        for path in sorted(attached):
            block = attached[path]
            tokens = sorted(pe._response_tokens(
                {"raw_json": json.dumps({"response": block})}))
            print(f"  {path:<18} {block['classification']:<12} tokens: "
                  f"{', '.join(tokens) or '-'}")

        suggestions = pe.match_all(pe.load_playbooks(), findings)
        print()
        print(f"suggestions from the full library: {len(suggestions)}")
        for suggestion in suggestions:
            print(f"  {suggestion.playbook_id:<40} {suggestion.finding_value:<28} "
                  f"{suggestion.score:.3f} {'; '.join(suggestion.matched[:3])}")

        missing = [path for path, want in EXPECTED.items()
                   if next((r["classification"] for r in rows
                            if r["path"].startswith(path)), None) != want]
        artifact = work / "crawl-modes.json"
        print(f"\nexpected classifications missing: {missing or 'none'}")
        print(f"run artifact: {artifact} ({artifact.exists()})")
        if missing or not artifact.exists():
            return 1
        if not args.keep:
            lab.terminate()
            lab.wait(timeout=5)
        return 0
    finally:
        if lab.poll() is None:
            lab.terminate()
            try:
                lab.wait(timeout=5)
            except subprocess.TimeoutExpired:
                lab.kill()


if __name__ == "__main__":
    raise SystemExit(main())
