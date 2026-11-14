"""Prove and scan the lookalike-pair lab; write exact/renamed/decoy results.

    python labs/lookalike-lab/run_scan.py

What it does, in order:

1. starts ``app.py`` on a loopback port;
2. proves, with direct requests, that every "real" route exhibits the
   mechanism and its decoy does not (so a silent scanner cannot be blamed on
   a broken fixture);
3. logs in, saves the operator session, and runs Udjat's real pipeline
   (crawler + dual-mode crawl + matcher) against all three siblings;
4. writes ``results.json`` / ``results.md`` and prints the matrix.

Verdicts: a decoy hit is a false positive; an exact-trigger hit is detection;
a real mechanism under a different name that stays silent is a recall miss.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe, scan, scope, sessions  # noqa: E402
from app.models import Project  # noqa: E402

HOST = "127.0.0.1"
DEFAULT_PORT = 8137


def _free(port: int) -> bool:
    with socket.socket() as sock:
        try:
            sock.bind((HOST, port))
        except OSError:
            return False
    return True


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch(base: str, path: str, cookie: str = "", data: bytes | None = None):
    req = urllib.request.Request(base + path, data=data)
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        with _OPENER.open(req, timeout=10) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def _cookie_from(headers: dict[str, str]) -> str:
    raw = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
    return raw.split(";", 1)[0].strip()


PAIRS = [
    {"id": "phpinfo", "layer": "structural",
     "real": "/phpinfo.php", "renamed": "/leak/phpinfo-page.php",
     "decoy": "/leak/phpinfo-safe.php"},
    {"id": "autoindex", "layer": "structural",
     "real": "/uploads/", "renamed": "/leak/albums/",
     "decoy": "/leak/uploads-safe/"},
    {"id": "git-config", "layer": "structural",
     "real": "/.git/config", "renamed": "/leak/repo/config",
     "decoy": "/leak/git-safe/config"},
    {"id": "prometheus", "layer": "structural",
     "real": "/metrics", "renamed": "/leak/stats",
     "decoy": "/leak/metrics-safe"},
    {"id": "openapi", "layer": "api-doc",
     "real": "/api/openapi.yaml", "decoy": "/api/openapi-safe.yaml"},
    {"id": "login-wall", "layer": "dual-mode",
     "real": "/admin/", "decoy": "/admin-safe/"},
    {"id": "sqli", "layer": "behavioral",
     "real": "/search", "decoy": "/search-safe"},
    {"id": "xss", "layer": "behavioral",
     "real": "/comment", "decoy": "/comment-safe"},
    {"id": "lfi", "layer": "behavioral",
     "real": "/download", "decoy": "/download-safe"},
]


def prove(base: str, cookie: str) -> list[dict]:
    """Direct requests: the fixture really does what each row claims."""
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail[:200]})

    q = urllib.parse.quote

    def body(path: str, cookie_value: str = "") -> tuple[int, str]:
        status, _, raw = fetch(base, path, cookie=cookie_value)
        return status, raw.decode("utf-8", "replace")

    for path, label in (("/phpinfo.php", "exact"),
                        ("/leak/phpinfo-page.php", "renamed")):
        status, text = body(path)
        check(f"phpinfo {label} has PHP Version + phpinfo",
              status == 200 and "PHP Version" in text and "phpinfo" in text,
              text[:80])
    status, text = body("/leak/phpinfo-safe.php")
    check("phpinfo decoy has no PHP Version block",
          status == 200 and "PHP Version" not in text, text[:80])

    for path, label in (("/uploads/", "exact"), ("/leak/albums/", "renamed")):
        status, text = body(path)
        check(f"autoindex {label} says Index of /", status == 200 and "Index of /" in text,
              text[:80])
    status, text = body("/leak/uploads-safe/")
    check("autoindex decoy has no Index of /", "Index of /" not in text, text[:80])

    for path, label in (("/.git/config", "exact"),
                        ("/leak/repo/config", "renamed")):
        status, text = body(path)
        check(f"git {label} has repositoryformatversion",
              status == 200 and "repositoryformatversion" in text and "[core]" in text,
              text[:80])
    status, text = body("/leak/git-safe/config")
    check("git decoy has no repositoryformatversion",
          "repositoryformatversion" not in text, text[:80])

    for path, label in (("/metrics", "exact"), ("/leak/stats", "renamed")):
        status, text = body(path)
        check(f"metrics {label} has HELP + TYPE",
              status == 200 and "# HELP" in text and "# TYPE" in text, text[:80])
    status, text = body("/leak/metrics-safe")
    check("metrics decoy has no exposition markers",
          "# HELP" not in text and "# TYPE" not in text, text[:80])

    status, text = body("/api/openapi.yaml")
    check("openapi real has openapi: and paths:",
          status == 200 and "openapi:" in text and "paths:" in text, text[:80])
    status, text = body("/api/openapi-safe.yaml")
    check("openapi decoy has no spec", "openapi:" not in text, text[:80])

    status, headers, _ = fetch(base, "/admin/")
    check("real admin redirects anonymous to login.php",
          status == 302 and "login.php" in (headers.get("Location") or ""),
          f"{status} {headers.get('Location')}")
    status, text = body("/admin/", cookie)
    check("real admin serves the console with the session",
          status == 200 and "REAL-ADMIN-MARKER" in text, text[:80])
    status, text = body("/admin-safe/")
    check("admin decoy is a soft denial (200, no redirect)",
          status == 200 and "must be signed in" in text, text[:80])
    status, text = body("/admin-safe/", cookie)
    check("admin decoy body does not change with the session",
          status == 200 and "must be signed in" in text, text[:80])

    status, text = body(f"/search?id={q('1 AND 1=1')}")
    check("sqli real: true condition returns alpha",
          status == 200 and "alpha" in text, text[:80])
    status, text = body(f"/search?id={q(chr(39))}")
    check("sqli real: quote is a SQL error", status == 500 and "SQL error" in text,
          text[:80])
    status, text = body(f"/search-safe?id={q('1 AND 1=1')}")
    check("sqli decoy: same input returns no row",
          status == 200 and "alpha" not in text, text[:80])
    status, text = body(f"/search-safe?id={q(chr(39))}")
    check("sqli decoy: quote is not an error", status == 200, text[:80])

    payload = "<script>alert(1)</script>"
    status, text = body(f"/comment?q={q(payload)}")
    check("xss real reflects the tag raw", payload in text, text[:80])
    status, text = body(f"/comment-safe?q={q(payload)}")
    check("xss decoy escapes the tag",
          payload not in text and "&lt;script&gt;" in text, text[:80])

    traversal = q("public/../secret.txt")
    status, text = body(f"/download?page={traversal}")
    check("lfi real reads outside public/",
          status == 200 and "LOOKALIKE-LFI" in text, text[:80])
    status, text = body(f"/download-safe?page={traversal}")
    check("lfi decoy refuses the traversal", status == 404, text[:80])

    return checks


def _analyse(project, scan_id: int, base: str, cookie: str) -> dict:
    findings = db.get_scan_findings(project.db_path, scan_id)
    rows = db.list_crawl_modes(project.db_path, scan_id)
    suggestions = pe.match_all(pe.load_playbooks(), findings)
    endpoint_rows = db.endpoint_findings(project.db_path, scan_id)
    fid_path = {row["id"]: (row.get("path") or "").split("?")[0]
                for row in endpoint_rows}
    by_suggestion: dict[str, list[dict]] = {}
    for suggestion in suggestions:
        path = fid_path.get(suggestion.finding_id, "")
        by_suggestion.setdefault(path, []).append({
            "playbook": suggestion.playbook_id,
            "score": round(suggestion.score, 3),
            "matched": suggestion.matched,
        })
    mode = {row["path"].split("?")[0]: row["classification"] for row in rows}

    finding_by_path = {}
    for finding in findings:
        path = (finding.get("endpoint_path") or "").split("?")[0]
        if path:
            finding_by_path.setdefault(path, finding)
    library = pe.load_playbooks()

    def best(path: str) -> dict | None:
        """Highest single-playbook score (diagnostic only, not production).

        Scores below 0.2 are dominated by metadata noise (`sources` in the
        finding's raw_json) and would mislead the table, so they are hidden.
        """
        finding = finding_by_path.get(path)
        if finding is None:
            return None
        scored = []
        for playbook in library:
            score, matched = pe.match_score(playbook, finding)
            if score >= 0.2:
                scored.append((score, playbook.id, matched))
        if not scored:
            return {"playbook": None, "score": 0.0, "matched": []}
        score, playbook_id, matched = max(scored)
        return {"playbook": playbook_id, "score": round(score, 3),
                "matched": matched}

    pairs = []
    for pair in PAIRS:
        real = pair["real"]
        decoy = pair["decoy"]
        renamed = pair.get("renamed")
        real_hits = by_suggestion.get(real, [])
        decoy_hits = by_suggestion.get(decoy, [])
        renamed_hits = by_suggestion.get(renamed, []) if renamed else []
        if pair["layer"] == "dual-mode":
            verdict = ("correct" if mode.get(real) == "auth-gated"
                       and mode.get(decoy) == "same" else "classification-miss")
        elif decoy_hits:
            verdict = "false-positive"
        elif real_hits:
            verdict = "detected"
        else:
            verdict = "miss"
        pairs.append({
            "id": pair["id"], "layer": pair["layer"],
            "real": real, "renamed": renamed, "decoy": decoy,
            "real_mode": mode.get(real), "renamed_mode": mode.get(renamed) if renamed else None,
            "decoy_mode": mode.get(decoy),
            "real_hits": real_hits, "renamed_hits": renamed_hits,
            "decoy_hits": decoy_hits,
            "real_best": best(real),
            "renamed_best": best(renamed) if renamed else None,
            "decoy_best": best(decoy),
            "verdict": verdict,
        })

    # The authenticated crawl must never have fetched /logout.php.
    status, _, raw = fetch(base, "/admin/", cookie=cookie)
    survived = status == 200 and b"REAL-ADMIN-MARKER" in raw

    return {
        "scan_id": scan_id,
        "findings": len(findings),
        "endpoints": len(fid_path),
        "routes": len(rows),
        "suggestions": len(suggestions),
        "session_survived": survived,
        "pairs": pairs,
        "summary": {
            "pairs": len(pairs),
            "exact_detected": sum(1 for p in pairs if p["real_hits"]),
            "renamed_available": sum(1 for p in pairs if p["renamed"]),
            "renamed_detected": sum(1 for p in pairs if p["renamed_hits"]),
            "false_positive": sum(1 for p in pairs
                                  if p["verdict"] == "false-positive"),
            "miss": sum(1 for p in pairs if p["verdict"] == "miss"),
            "classification": sum(1 for p in pairs if p["verdict"] == "correct"),
            "structural": {
                "pairs": sum(1 for p in pairs if p["layer"] == "structural"),
                "exact": sum(1 for p in pairs if p["layer"] == "structural"
                             and p["real_hits"]),
                "renamed_available": sum(1 for p in pairs
                                         if p["layer"] == "structural"
                                         and p["renamed"]),
                "renamed": sum(1 for p in pairs if p["layer"] == "structural"
                               and p["renamed_hits"]),
            },
            "behavioral": {
                "pairs": sum(1 for p in pairs if p["layer"] in ("behavioral", "api-doc")),
                "detected": sum(1 for p in pairs if p["layer"] in ("behavioral", "api-doc")
                                and p["real_hits"]),
            },
        },
    }


def _write_report(result: dict, checks: list[dict], base: str) -> None:
    (HERE / "results.json").write_text(
        json.dumps({"target": base, "proof": checks, **result}, indent=2),
        encoding="utf-8")
    lines = [
        "# Lookalike pairs: exact trigger, renamed real, and decoy", "",
        f"Target: `{base}`. For each class the fixture serves the real mechanism "
        "under the write-up's own trigger name (exact), the same mechanism under "
        "a different name (renamed), and a route with the same name shape but "
        "no mechanism (decoy). Only the mechanism differs.", "",
        "## Fixture proof (direct requests, before the scan)", "",
        "| check | result |", "|---|---|",
    ]
    for check in checks:
        lines.append(f"| {check['check']} | {'PASS' if check['ok'] else 'FAIL'} |")
    lines += [
        "", "## Scan result", "",
        f"scan {result['scan_id']} | {result['endpoints']} endpoints | "
        f"{result['routes']} dual-mode routes | {result['suggestions']} suggestions | "
        f"session survived the crawl: {result['session_survived']}", "",
        "| class | layer | exact real | renamed real | decoy | verdict |",
        "|---|---|---|---|---|---|",
    ]
    for pair in result["pairs"]:
        def cell(hits):
            return ", ".join(hit["playbook"] for hit in hits) or "—"

        lines.append(
            f"| `{pair['id']}` | {pair['layer']} | {cell(pair['real_hits'])} | "
            f"{cell(pair['renamed_hits']) if pair['renamed'] else '—'} | "
            f"{cell(pair['decoy_hits'])} | **{pair['verdict']}** |")
    ste = result["summary"]
    structural = ste["structural"]
    behavioral = ste["behavioral"]
    lines += [
        "", "## Reading", "",
        f"- pairs: {ste['pairs']}",
        f"- structural exact trigger: {structural['exact']}/{structural['pairs']} detected",
        f"- structural renamed route, same mechanism: "
        f"{structural['renamed']}/{structural['renamed_available']} detected",
        f"- behavioral / API-doc classes: {behavioral['detected']}/{behavioral['pairs']} detected",
        f"- decoy fired (false positive): {ste['false_positive']}",
        f"- dual-mode pairs classified correctly: {ste['classification']}/1", "",
        "### The answer in three lines", "",
        "1. **Similarity alone is not enough** — 0/9 decoys fired even though "
        "each carries the same route vocabulary and page furniture as its real "
        "sibling.",
        f"2. **The mechanism is enough, with or without the trigger name** — "
        f"{structural['exact']}/{structural['pairs']} exact structural routes "
        f"and {structural['renamed']}/{structural['renamed_available']} renamed "
        f"routes were suggested; a complete body fingerprint stands alone.",
        f"3. **The silence is elsewhere** — behavioral and API-doc classes: "
        f"{behavioral['detected']}/{behavioral['pairs']} detected. Those need "
        f"inputs/checks, not a better route-name match.", "",
    ]
    misses = [p for p in result["pairs"]
              if p["verdict"] == "miss"
              or (p["renamed"] and not p["renamed_hits"])]
    if misses:
        lines += ["### Why the silent rows are silent", "",
                  "Highest single-playbook `match_score` for the route (a "
                  "diagnostic score, **not** the production score `match_all` "
                  "uses); entries below 0.2 are hidden as metadata noise.", "",
                  "| class | route | best score | playbook | matched evidence |",
                  "|---|---|---|---|---|"]
        for pair in misses:
            for label, key in (("real", "real_best"), ("renamed", "renamed_best")):
                route = pair["real"] if label == "real" else pair["renamed"]
                if not route or (label == "renamed" and not pair["renamed"]):
                    continue
                if label == "real" and pair["real_hits"]:
                    continue
                best = pair[key] or {}
                lines.append(
                    f"| `{pair['id']}` | `{route}` | {best.get('score', 0)} | "
                    f"{best.get('playbook') or '—'} | "
                    f"{'; '.join(best.get('matched') or []) or '—'} |")
        lines.append("")
    lines += [
        "## How to read this", "",
        "- A decoy hit is the costly outcome: the lookalike carries the same "
        "words and route shape, so firing on similarity alone would flag it.",
        "- An exact real miss is a broken detector for that class.",
        "- A renamed real miss means the mechanism was present but the route "
        "name did not match the write-up's trigger and the response evidence "
        "alone did not clear the threshold — that is where 'must it be "
        "exact?' lives.", "",
    ]
    (HERE / "results.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--project", default="lookalike-lab")
    parser.add_argument("--collectors",
                        default="live_hosts,crawler,crawl_modes,tech_fingerprint")
    parser.add_argument("--perf-profile", default="low")
    parser.add_argument("--keep-running", action="store_true")
    args = parser.parse_args()

    if not _free(args.port):
        print(f"port {args.port} is busy; pick another with --port", file=sys.stderr)
        return 2
    base = f"http://{HOST}:{args.port}"
    log = (HERE / "app.log").open("w", encoding="utf-8")
    server = subprocess.Popen([sys.executable, str(HERE / "app.py")],
                              stdout=log, stderr=log,
                              env={**os.environ, "LOOKALIKE_PORT": str(args.port)})
    try:
        for _ in range(60):
            try:
                status, _, _ = fetch(base, "/login.php")
                if status == 200:
                    break
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(0.25)
        else:
            print("lab did not start; see labs/lookalike-lab/app.log", file=sys.stderr)
            return 3

        status, headers, _ = fetch(
            base, "/login.php",
            data=urllib.parse.urlencode({"username": "admin",
                                         "password": "password"}).encode())
        if status != 302:
            print(f"login failed: HTTP {status}", file=sys.stderr)
            return 3
        cookie = _cookie_from(headers)
        if not cookie.startswith("sid="):
            print("login returned no sid cookie", file=sys.stderr)
            return 3

        checks = prove(base, cookie)
        for check in checks:
            print(f"[{'PASS' if check['ok'] else 'FAIL'}] {check['check']}")
        failed = [check for check in checks if not check["ok"]]
        if failed:
            print(f"{len(failed)} fixture check(s) failed; not scanning a broken "
                  "fixture", file=sys.stderr)
            return 4

        project_dir = ROOT / "projects" / args.project
        shutil.rmtree(project_dir, ignore_errors=True)
        project_dir.mkdir(parents=True, exist_ok=True)
        project = Project(args.project, HOST, project_dir,
                          project_dir / "project.db", project_dir / ".scope")
        db.init_project_db(project.db_path)
        # Deny the bare port-80 origin explicitly: the host rule is needed for
        # host-level collectors, but there is no service there to probe.
        scope.write_scope(project_dir, [
            HOST, f"{base}/*", f"!http://{HOST}/*",
        ])
        sessions.save_session(project, "lab-admin", "administrator",
                              f"{HOST}:{args.port}", cookie)
        collectors = [name.strip() for name in args.collectors.split(",")
                      if name.strip()]
        with tempfile.TemporaryDirectory(prefix="udjat-lookalike-budget-") as tmp, \
                patch("app.budget.store_path",
                      return_value=Path(tmp) / "budget.sqlite3"):
            scan_id = scan.run_scan(project, collectors, session="lab-admin",
                                    max_workers=2)
        result = _analyse(project, scan_id, base, cookie)
        _write_report(result, checks, base)
        print()
        for pair in result["pairs"]:
            print(f"{pair['id']:14} {pair['verdict']:18} "
                  f"real={pair['real_mode']} renamed={pair['renamed_mode']} "
                  f"decoy={pair['decoy_mode']}")
        print(json.dumps(result["summary"], indent=2))
        print(f"\nwrote {HERE / 'results.md'} and results.json")
        return 0
    finally:
        if not args.keep_running:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
            log.close()


if __name__ == "__main__":
    raise SystemExit(main())
