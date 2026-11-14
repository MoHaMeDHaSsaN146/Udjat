"""Run the consolidated class matrix end to end: real scan, real matcher.

Every class in `fixtures.json` is served as three routes (exact, renamed,
decoy) by `lab_app.py`. This runs the production CLI against that lab
(live_hosts, crawler, crawl_modes, tech_fingerprint), then reads the findings
back from SQLite and scores them with the production matcher.

Why three scans instead of one: the endpoint capture worker fetches every
registered endpoint twice (anonymous + session) at 5 req/s and only waits
`endpoint_capture.MAX_CLOSE_WAIT` (120 s) when the scan closes it. 576 routes
need ~230 s of capture, so a single scan silently truncated the queue and left
most routes with `response: NULL` — measured, not assumed. One scan per role
(192 routes, ~77 s of capture) fits inside the window with margin; the routes,
fixtures and matcher are identical, only the project name differs.

The crawler's page budget (`crawler.MAX_PAGES`, 40) is raised for this scan
only, because the lab publishes one route per class on purpose; it is a
lab-side measurement setting, not a product change, and it is printed in the
results.

    python labs/matrix-all/run_matrix.py [--label run] [--roles exact,renamed,decoy]
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import defaultdict
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import budget, cli, db, playbook_engine as pe  # noqa: E402
from app.collectors import crawler  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.scan import ensure_project  # noqa: E402

import lab_app  # noqa: E402

HERE = Path(__file__).resolve().parent
TARGET = "127.0.0.1"
PROJECT = "matrix-all"
PORT = getattr(lab_app, "PORT", 80)
CRAWLER_BUDGET = 1500
# How long the harness lets the registration-capture worker drain its queue after
# the scan has returned, with the lab still up. See `wait_capture_drained`.
CAPTURE_DRAIN_WAIT = 600.0


@contextlib.contextmanager
def runner_lock(path: Path):
    """Refuse to start a second matrix-all run while one is in flight.

    The scan's own lock (`app/runtime.py:ProjectLock`) only covers `run_scan`,
    and `prepare()` deletes the project directory *outside* it — so two
    concurrent runs can delete each other's database mid-scan, and the port
    check is only a TOCTOU snapshot taken at startup. This lock covers the whole
    run: lab process, project directory, scan, capture drain and the read-back.

    Non-blocking on purpose: a measurement that silently queues behind another
    run is exactly the "which number came from which scan" confusion this is
    here to prevent.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = path.open("a+b")
    try:
        # `os.fstat`, never `read`: on Windows a locked byte range also fails
        # *reads* with PermissionError, which would surface as a traceback
        # instead of the one-line refusal this exists to print.
        if os.fstat(handle.fileno()).st_size == 0:
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK,
                                 errno.EPERM):
                raise
            # On Windows the locked byte range also makes a plain read fail,
            # so the holder's identity lives in an unlocked sidecar. Keep the
            # in-file read as the fallback for a run that crashed before the
            # sidecar was written.
            holder = ""
            for source in (path.with_suffix(".holder"), path):
                try:
                    holder = source.read_text(encoding="utf-8").strip()
                except OSError:
                    continue
                if holder:
                    break
            raise SystemExit(
                f"another matrix-all run holds {path} ({holder or 'unknown'}) "
                f"— refusing to start a second one (a concurrent run deletes "
                f"the same project directory and shares port {PORT})") from None
        holder_text = (f"pid={os.getpid()} "
                       f"started={time.strftime('%Y-%m-%d %H:%M:%S')}")
        holder = path.with_suffix(".holder")
        handle.seek(1)
        handle.truncate()
        handle.write(holder_text.encode())
        handle.flush()
        try:
            holder.write_text(holder_text, encoding="utf-8")
        except OSError:
            pass
        try:
            yield
        finally:
            try:
                holder.unlink()
            except OSError:
                pass
            handle.seek(1)
            handle.truncate()
            handle.flush()
            if os.name == "nt":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        handle.close()


def capture_report(project_name: str) -> dict:
    """What the registration capture actually achieved for this scan.

    Findings are created by `crawl_modes` *while* it observes a route, so an
    endpoint that is never captured produces no finding at all — silently. This
    reads the capture table back so a number can always be quoted with its
    completeness beside it.
    """
    db_path = PROJECTS_DIR / project_name / "project.db"
    if not db_path.exists():
        return {"error": "no project database"}
    counts: dict[str, int] = {}
    pending: list[str] = []
    failed: list[tuple[str, str]] = []
    services: list[tuple] = []
    endpoints = 0
    for attempt in range(10):
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2)
            try:
                for status, n in con.execute(
                        "SELECT status, COUNT(*) FROM endpoint_captures GROUP BY status"):
                    counts[str(status)] = int(n)
                for path, status in con.execute(
                        "SELECT path, status FROM endpoint_captures "
                        "WHERE status = 'pending' ORDER BY endpoint_id"):
                    pending.append(str(path))
                for path, error in con.execute(
                        "SELECT path, COALESCE(error, '') FROM endpoint_captures "
                        "WHERE status = 'error' ORDER BY endpoint_id"):
                    failed.append((str(path), str(error)))
                endpoints = int(list(con.execute(
                    "SELECT COUNT(*) FROM endpoints"))[0][0])
                services = [tuple(row) for row in con.execute(
                    "SELECT id, port, scheme, tls, server FROM services")]
            finally:
                con.close()
            break
        except sqlite3.OperationalError:
            if attempt == 9:
                return {"error": "capture table unreadable (locked)"}
            time.sleep(0.5)
    return {"endpoints": endpoints, "captures": counts, "pending": pending,
            "failed": failed, "services": services}


def pending_captures(project_name: str) -> int | None:
    """Count of capture rows still pending, or None if unreadable."""
    db_path = PROJECTS_DIR / project_name / "project.db"
    if not db_path.exists():
        return None
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2)
        try:
            row = list(con.execute(
                "SELECT COUNT(*) FROM endpoint_captures WHERE status = 'pending'"))
            return int(row[0][0])
        finally:
            con.close()
    except sqlite3.OperationalError:
        return None


def wait_capture_drained(project_name: str,
                         timeout: float = CAPTURE_DRAIN_WAIT) -> dict:
    """Let the capture worker finish before the lab is killed.

    Measured 2026-10-26: `scan._run_scan` calls `capture.close()` with the
    product default `MAX_CLOSE_WAIT = 120 s`, which **returns whether or not the
    queue is empty** ("remaining endpoints stay pending"). This harness then
    terminates the lab in a `finally`, so the still-running worker either never
    reaches the remaining routes (they stay `pending`, no finding) or reaches
    them against a dead port (`error: unreachable`, no finding). On the 197-
    endpoint exact scan that was 2 pending + 3 unreachable, and the routes it hit
    differ between runs — that is the non-determinism, in full.

    The worker lives in this process (`cli.main` runs in-process), so simply not
    killing the lab yet is enough: it drains its own queue at the measured
    ~1.6 endpoints/s and exits when the queue empties.
    """
    started = time.time()
    last = None
    while time.time() - started < timeout:
        count = pending_captures(project_name)
        if count is None:
            time.sleep(0.5)
            continue
        last = count
        if count == 0:
            return {"waited": round(time.time() - started, 1), "pending": 0}
        time.sleep(1.0)
    return {"waited": round(time.time() - started, 1), "pending": last}



def wait_ready(role: str, expected_routes: int, proc=None,
               log_path: Path | None = None, timeout: float = 25.0) -> None:
    """Wait for THE lab serving this role, not just any lab on the port.

    Measured 2026-10-29: a stale lab on port 80 satisfied the old check (it
    answered `{"lab": "matrix-all"}`), and the next role scanned the previous
    role's routes — 83 suggestions instead of 295, then a capture that stalled
    for 9 minutes when that lab was finally stopped. Identity now includes the
    role list and the route count, and a dead child is reported with its own
    stderr instead of waiting out the timeout.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            tail = ""
            if log_path and log_path.exists():
                tail = log_path.read_text(encoding="utf-8", errors="replace")[-400:]
            raise SystemExit(f"matrix lab exited rc={proc.returncode}: {tail}")
        try:
            with urllib.request.urlopen(f"http://{TARGET}:{PORT}/__lab_id__",
                                        timeout=1) as response:
                ident = json.loads(response.read(256))
                if (ident.get("lab") == "matrix-all"
                        and ident.get("roles") == [role]
                        and ident.get("routes") == expected_routes):
                    return
        except (OSError, ValueError):
            pass
        time.sleep(0.2)
    raise SystemExit(f"matrix lab for role {role} did not become ready")


def port_free() -> bool:
    with socket.socket() as sock:
        return sock.connect_ex((TARGET, PORT)) != 0


def prepare(project_name: str) -> None:
    project_dir = PROJECTS_DIR / project_name
    if project_dir.exists():
        shutil.rmtree(project_dir)
    project = ensure_project(TARGET, project_name)
    (project.project_dir / ".scope").write_text(TARGET + "\n", encoding="utf-8")


def run_scan(project_name: str) -> int:
    argv = ["--target", TARGET, "--project", project_name,
            "--collectors", "live_hosts,crawler,crawl_modes,tech_fingerprint",
            "--perf-profile", "low"]
    with tempfile.TemporaryDirectory(prefix="udjat-matrix-budget-") as tmp, \
            patch.object(budget, "store_path",
                         return_value=Path(tmp) / "b.sqlite3"):
        return cli.main(argv)


def route_key(path: str) -> list[str]:
    path = (path or "").split("?")[0]
    keys = [path]
    if path.endswith("/") and len(path) > 1:
        keys.append(path[:-1])
    else:
        keys.append(path + "/")
    return keys


def capture_role(role: str, label: str, include_regressions: bool = True,
                 disambiguate: bool = False, suffix: str = "",
                 drain_wait: bool = True) -> dict:
    """One real scan for one role; returns its manifest, findings, suggestions."""
    project_name = f"{PROJECT}{suffix}-{role}"
    lab_argv = [sys.executable, str(HERE / "lab_app.py"),
                "--port", str(PORT), "--roles", role]
    if not include_regressions:
        lab_argv.append("--no-regressions")
    # The lab's own stderr is kept: a lab that dies mid-scan looks exactly
    # like a slow capture from the runner's side (measured 2026-10-29, the
    # decoy role stalled 9 min with the target refusing connections).
    lab_log = open(HERE / f"lab-{role}.log", "ab")
    lab = subprocess.Popen(lab_argv, stdout=subprocess.DEVNULL,
                           stderr=lab_log)
    expected_routes = len(lab_app.build_routes((role,),
                                               include_regressions=include_regressions)[0])
    started = time.time()
    drain = {"waited": 0.0, "pending": None}
    try:
        wait_ready(role, expected_routes, proc=lab,
                   log_path=HERE / f"lab-{role}.log")
        prepare(project_name)
        crawler.MAX_PAGES = CRAWLER_BUDGET
        rc = run_scan(project_name)
        if rc != 0:
            raise SystemExit(f"scan for role {role} failed rc={rc}")
        # The scan returns as soon as its capture worker hits MAX_CLOSE_WAIT,
        # drained or not, and this function kills the lab in the `finally`.
        # Both of those silently cost routes their findings; wait here, with the
        # lab still answering, so the read-back below sees the whole population.
        if drain_wait:
            drain = wait_capture_drained(project_name)
    finally:
        lab.terminate()
        try:
            lab.wait(timeout=5)
        except subprocess.TimeoutExpired:
            lab.kill()
        lab_log.close()

    elapsed = time.time() - started
    _, manifest = lab_app.build_routes((role,),
                                       include_regressions=include_regressions)
    db_path = PROJECTS_DIR / project_name / "project.db"
    scan = db.list_scans(db_path, limit=1)[0]
    findings = db.get_scan_findings(db_path, scan["id"])
    played = list(pe.load_playbooks())
    suggestions = pe.match_all(played, findings)
    decisions = []
    if disambiguate:
        # Layer is additive and reorder-only: the suggestion SET must be
        # identical, only the order inside a near-tie band may change.
        from app.disambiguation import rerank_all
        suggestions, decisions = rerank_all(findings, suggestions)
    captured = 0
    for finding in findings:
        # `raw_json` is a JSON *string* on the row (the response block is
        # attached at read time by db.get_scan_findings, not exposed as a key),
        # so `finding.get("response")` was always None and this counter read 0
        # on every recorded run. Parse it instead.
        try:
            if (json.loads(finding.get("raw_json") or "{}") or {}).get("response"):
                captured += 1
        except (TypeError, ValueError):
            pass
    report = capture_report(project_name)
    counts = report.get("captures") or {}
    incomplete = (report.get("pending") or []) + [p for p, _ in report.get("failed") or []]
    print(f"[{label}] role={role:8} {elapsed:5.0f}s routes={len(manifest):3} "
          f"findings={len(findings):4} with_response={captured:4} "
          f"suggestions={len(suggestions):4} scan={scan.get('status')} "
          f"captures={counts.get('captured', 0)}/{report.get('endpoints', 0)} "
          f"pending={len(report.get('pending') or [])} "
          f"error={len(report.get('failed') or [])} "
          f"drain_wait={drain['waited']:.0f}s", flush=True)
    if incomplete:
        print(f"[{label}] !! {len(incomplete)} endpoint(s) have no usable "
              f"capture and therefore no finding: "
              f"{', '.join(incomplete[:12])}"
              f"{' ...' if len(incomplete) > 12 else ''}", flush=True)
    dead = [svc for svc in report.get("services") or []
            if len(svc) >= 5 and svc[4] is None]
    if len(report.get("services") or []) > 1:
        print(f"[{label}] note: {len(report['services'])} service origins, "
              f"{len(dead)} without a server banner: {dead}", flush=True)
    return {"role": role, "manifest": manifest, "findings": findings,
            "suggestions": suggestions, "playbooks": played,
            "scan_id": scan["id"], "project": project_name,
            "seconds": round(elapsed, 1), "captured": captured,
            "findings_count": len(findings),
            "scan_status": scan.get("status"),
            "capture_report": report, "drain_wait": drain,
            "decisions": [d.as_dict() for d in decisions]}


def analyse(role_data: list[dict]) -> dict:
    classes: dict[str, dict] = {}
    for data in role_data:
        manifest = data["manifest"]
        findings = data["findings"]
        by_route: dict[str, list] = defaultdict(list)
        for suggestion in data["suggestions"]:
            value = (suggestion.finding_value or "")
            path = value.split("?")[0]
            for key in route_key(path):
                if key in manifest:
                    by_route[key].append(suggestion)
                    break
            else:
                matched = [f for f in findings if f["id"] == suggestion.finding_id]
                if matched:
                    for key in route_key(matched[0].get("endpoint_path") or ""):
                        if key in manifest:
                            by_route[key].append(suggestion)
                            break
        for path, entry in manifest.items():
            row = classes.setdefault(entry["class"], {
                "class": entry["class"], "slug": entry["slug"],
                "source": entry["source"], "id": entry["id"],
                "format": entry["format"], "expect": entry["expect"],
                "behavioral": entry["behavioral"], "routes": {},
            })
            # Order is NOT re-sorted here: `match_all` returns rank order and
            # the disambiguation layer's whole output is a different rank order
            # inside a tie band. Sorting by score would silently undo it and
            # make the with-layer run identical to the baseline by construction.
            ranked = by_route.get(path, [])
            row["routes"][entry["role"]] = {
                "path": path,
                "top1": ranked[0].playbook_id if ranked else None,
                "suggestions": [
                    {"playbook": s.playbook_id, "score": round(s.score, 4),
                     "matched": list(s.matched)[:6]}
                    for s in ranked
                ],
            }
    return classes


def verdict(row: dict, ids: set[str] | None = None) -> dict:
    expect = set(row["expect"])
    # `class` is the draft the fixture earned at build time (in-memory). A lab's
    # scenario id is not always a living draft — cybergym-round3 wrote no draft
    # for the five classes the merge policy folded into pre-existing ones — so
    # the earned draft is the second, equally valid, expectation.
    if row["class"] in (ids or set()):
        expect.add(row["class"])
    out = {}
    for role in ("exact", "renamed", "decoy"):
        route = row["routes"].get(role) or {"suggestions": [], "path": ""}
        plays = {s["playbook"] for s in route["suggestions"]}
        out[role] = {
            "path": route["path"],
            "top1": route.get("top1"),
            "count": len(route["suggestions"]),
            "playbooks": sorted(plays),
            "hits": sorted(expect & plays),
            "evidence": [f"{s['playbook']}:{s['score']:.3f}:{';'.join(s['matched'])}"
                         for s in route["suggestions"]],
        }
    exact, renamed, decoy = out["exact"], out["renamed"], out["decoy"]
    if row["behavioral"] or not expect:
        out["exact_ok"] = None
        out["renamed_ok"] = None
        out["exact_top1_ok"] = None
        out["renamed_top1_ok"] = None
    else:
        out["exact_ok"] = bool(exact["hits"])
        out["renamed_ok"] = bool(renamed["hits"])
        # Top-1 is the only metric a reorder-only layer can move: the set is
        # identical by construction, so `*_ok` above must not change.
        out["exact_top1_ok"] = (exact["top1"] in expect
                                if exact.get("top1") else None)
        out["renamed_top1_ok"] = (renamed["top1"] in expect
                                  if renamed.get("top1") else None)
    out["decoy_clean"] = decoy["count"] == 0
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="run")
    ap.add_argument("--roles", default=",".join(lab_app.ALL_ROLES))
    # One role per invocation, merged into the same results file. The three
    # scans take ~13 minutes together; a single invocation that long is more
    # than a terminal window can be relied on to survive, and a truncated run
    # silently produces a one-role "total" (measured: the first attempt died
    # during the renamed scan and left only the exact numbers on disk).
    ap.add_argument("--resume", action="store_true",
                    help="merge this run's roles into results-<label>.json")
    ap.add_argument("--no-regressions", action="store_true",
                    help="serve the 187-class baseline set (before/after parity)")
    ap.add_argument("--disambiguate", action="store_true",
                    help="apply the corpus tie-breaker (reorder-only) before scoring")
    ap.add_argument("--project-suffix", default="",
                    help="scan into matrix-all<suffix>-<role> (a project dir "
                         "locked by a dead run cannot be reused on Windows)")
    ap.add_argument("--no-drain-wait", action="store_true",
                    help="reproduce the pre-fix behaviour: kill the lab the "
                         "moment the scan returns, leaving the capture queue "
                         "unfinished (the control arm of the stability test)")
    args = ap.parse_args()
    roles = [part.strip() for part in args.roles.split(",") if part.strip()]
    with runner_lock(HERE / ".runner.lock"):
        if not port_free():
            print("port 80 is busy; stop the other lab first", file=sys.stderr)
            return 2
        return _run(args, roles)


def _run(args, roles: list[str]) -> int:
    role_data = [capture_role(role, args.label,
                              include_regressions=not args.no_regressions,
                              disambiguate=args.disambiguate,
                              suffix=args.project_suffix,
                              drain_wait=not args.no_drain_wait)
                 for role in roles]
    classes = analyse(role_data)
    previous = None
    out = HERE / f"results-{args.label}.json"
    if args.resume and out.exists():
        previous = json.loads(out.read_text(encoding="utf-8"))
        merged = {row["class"]: row for row in previous.get("rows", [])}
        for key, row in classes.items():
            old = merged.get(key)
            if old is None:
                merged[key] = row
                continue
            old["routes"].update(row["routes"])
            merged[key] = old
        classes = merged

    ids = {playbook.id for playbook in role_data[0]["playbooks"]}
    rows = []
    totals = defaultdict(int)
    for key in sorted(classes, key=lambda k: (classes[k]["source"], k)):
        row = classes[key]
        result = verdict(row, ids)
        row["result"] = result
        rows.append(row)
        if result["exact_ok"] is not None:
            totals["exact_total"] += 1
            totals["exact_ok"] += int(result["exact_ok"])
            totals["renamed_total"] += 1
            totals["renamed_ok"] += int(result["renamed_ok"])
            if result.get("exact_top1_ok") is not None:
                totals["exact_top1_total"] += 1
                totals["exact_top1_ok"] += int(result["exact_top1_ok"])
            if result.get("renamed_top1_ok") is not None:
                totals["renamed_top1_total"] += 1
                totals["renamed_top1_ok"] += int(result["renamed_top1_ok"])
        totals["decoy_total"] += 1
        totals["decoy_clean"] += int(result["decoy_clean"])
        if result["exact_ok"] is False:
            totals["exact_miss"] += 1
        if result["exact_ok"] and result["renamed_ok"] is False:
            totals["renamed_miss"] += 1
        if not result["decoy_clean"]:
            totals["decoy_fp"] += 1

    disambig = [d for data in role_data for d in data.get("decisions", [])]
    payload = {
        "label": args.label,
        "disambiguate": bool(args.disambiguate),
        "disambiguation": {
            "decisions": len(disambig),
            "applied": sum(1 for d in disambig if d["applied"]),
            "reasons": {reason: sum(1 for d in disambig if d["reason"].split(":")[0] == reason)
                        for reason in sorted({d["reason"].split(":")[0] for d in disambig})},
            "providers": sorted({d["provider"] for d in disambig}),
            "moved": [d for d in disambig if d["applied"]],
        },
        "scans": ([*(previous or {}).get("scans", [])]
                  + [{k: v for k, v in data.items()
                      if k not in ("manifest", "findings", "suggestions",
                                   "playbooks", "decisions")}
                     for data in role_data]),
        "classes": len(rows), "playbooks": len(role_data[0]["playbooks"]),
        "routes": ((previous or {}).get("routes") or 0)
        + sum(len(data["manifest"]) for data in role_data),
        "crawler_budget": CRAWLER_BUDGET,
        "scan_seconds": round(
            (0 if previous is None else previous.get("scan_seconds") or 0)
            + sum(data["seconds"] for data in role_data), 1),
        "totals": dict(totals), "rows": rows,
    }
    out.write_text(json.dumps(payload, indent=1), encoding="utf-8")

    print(f"\nclasses={len(rows)} routes={payload['routes']} "
          f"({payload['scan_seconds']:.0f}s)")
    print(f"exact   {totals['exact_ok']}/{totals['exact_total']} fired")
    print(f"renamed {totals['renamed_ok']}/{totals['renamed_total']} fired")
    print(f"decoy   {totals['decoy_clean']}/{totals['decoy_total']} clean")
    print(f"top1    exact {totals['exact_top1_ok']}/{totals['exact_top1_total']} "
          f"renamed {totals['renamed_top1_ok']}/{totals['renamed_top1_total']}")
    if args.disambiguate:
        print(f"layer   decisions={payload['disambiguation']['decisions']} "
              f"applied={payload['disambiguation']['applied']} "
              f"reasons={payload['disambiguation']['reasons']}")
    print("\n-- exact misses --")
    for row in rows:
        r = row["result"]
        if r["exact_ok"] is False:
            print(f"  {row['source']:20} {row['class'][:46]:46} "
                  f"path={r['exact']['path']} got={r['exact']['playbooks'][:2]}")
    print("\n-- renamed misses (exact fired) --")
    for row in rows:
        r = row["result"]
        if r["exact_ok"] and r["renamed_ok"] is False:
            print(f"  {row['source']:20} {row['class'][:46]:46} "
                  f"path={r['renamed']['path']} exact={r['exact']['playbooks'][:2]}")
    print("\n-- decoy false positives --")
    for row in rows:
        r = row["result"]
        if not r["decoy_clean"]:
            print(f"  {row['source']:20} {row['class'][:40]:40} "
                  f"path={r['decoy']['path']} fired={r['decoy']['playbooks']}")
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
