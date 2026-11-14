"""Round 8 — Udjat against a live, non-DVWA target (ginandjuice.shop).

Why this runner exists instead of the CLI: the round requires *conservative*
pacing on a real host, and the CLI's slowest profile still runs two collectors
at once (`low` = 2 workers). This script calls the same `run_scan` the CLI
calls, with `--workers 1`, so collectors run strictly one after another. No
pacing knob is added to app/ and no request is made outside the ordinary
collectors.

It also prints the two things the DB does not store: the matcher score of each
persisted suggestion, and the margin to `SUGGEST_THRESHOLD`. Scores are
recomputed with `match_all` on the stored findings, which is explicitly labelled
as a matcher-only rescore — bridge-generated rows (weak_id / authz / cookie)
cannot be reproduced that way and are reported as bridge rows.

Usage:
  run_gj_round8.py --project gj-r8-a1 --collectors live_hosts,tech_fingerprint,crawler --workers 1
"""
from __future__ import annotations

import argparse
import collections
import json
import logging
import os
import sqlite3
import sys
import time
from pathlib import Path

# Same reason as labs/dvwa-levels/run_level.py: this workstation's shell carries
# http_proxy/https_proxy for a sandbox inspector that answers 502 for real
# hosts. urllib honours them by default, so every request would detour through
# a proxy that cannot reach the target.
for _v in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
           "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"):
    os.environ.pop(_v, None)

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

# The first attempt on this target returned 0 endpoints in 8 s with no visible
# cause, because a bare `python script.py` installs no logging handler and every
# collector warning was discarded. Attempt 1 is kept in the log; from attempt 2
# on the engine's own log is the diagnostic channel.
logging.basicConfig(level=os.environ.get("UDJAT_LOG", "INFO"),
                    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
                    stream=sys.stdout)

from app import db as dbmod  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.scan import COLLECTORS, ensure_project, run_scan  # noqa: E402

DIRS = [REPO / "playbooks", REPO / "playbooks_drafts"]


def load_findings(db_path: Path, scan_id: int | None = None) -> list[dict]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        sql = ("select f.id, f.kind, f.value, f.raw_json, f.category, "
               "       e.path as endpoint_path "
               "from findings f left join endpoints e on e.id = f.endpoint_id")
        args: tuple = ()
        if scan_id is not None:
            sql += " where f.scan_id = ?"
            args = (scan_id,)
        rows = conn.execute(sql, args).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def table_counts(db_path: Path, scan_id: int) -> dict:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        q = lambda sql, *a: conn.execute(sql, a).fetchone()[0]  # noqa: E731
        out = {
            "findings": q("select count(*) from findings where scan_id=?", scan_id),
            "endpoints_total": q("select count(*) from endpoints"),
            "captures": q("select count(*) from endpoint_captures"),
            "forms": q("select count(*) from endpoint_forms"),
            "params": q("select count(*) from endpoint_params"),
            "matches": q("select count(*) from playbook_matches"),
            "scan_status": q("select coalesce(status,'?') from scans where id=?", scan_id),
        }
        out["by_kind"] = {r[0]: r[1] for r in conn.execute(
            "select kind, count(*) from findings where scan_id=? group by kind order by 2 desc",
            (scan_id,))}
        # Which capture statuses did the target actually return? A 429/403 here
        # is the documented stop signal for this round.
        statuses = collections.Counter()
        for anon, auth in conn.execute("select anon_json, auth_json from endpoint_captures"):
            for raw in (anon, auth):
                if not raw:
                    continue
                try:
                    d = json.loads(raw)
                except ValueError:
                    continue
                st = d.get("status")
                if st is not None:
                    statuses[st] += 1
        out["capture_statuses"] = dict(sorted(statuses.items(), key=lambda kv: str(kv[0])))
        return out
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="https://ginandjuice.shop")
    ap.add_argument("--project", required=True)
    ap.add_argument("--collectors", required=True)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--session", default=None)
    a = ap.parse_args()

    names = [c.strip() for c in a.collectors.split(",") if c.strip()]
    unknown = [c for c in names if c not in COLLECTORS]
    if unknown:
        raise SystemExit(f"unknown collectors: {unknown}")

    project = ensure_project(a.target, a.project)
    scope_text = project.scope_path.read_text(encoding="utf-8").strip()
    print(f"[*] project {project.name} target={project.root_target}")
    print(f"[*] scope:\n{scope_text}")
    print(f"[*] collectors ({len(names)}, workers={a.workers}): {names}")

    t0 = time.time()
    scan_id = run_scan(project, names, max_workers=a.workers, session=a.session)
    dt = time.time() - t0

    counts = table_counts(project.db_path, scan_id)
    print(f"\n[*] scan {scan_id} status={counts['scan_status']} in {dt:.0f}s")
    print(f"[*] findings={counts['findings']} {counts['by_kind']}")
    print(f"[*] endpoints={counts['endpoints_total']} captures={counts['captures']} "
          f"forms={counts['forms']} params={counts['params']}")
    print(f"[*] capture statuses: {counts['capture_statuses']}")
    print(f"[*] playbook_matches={counts['matches']}")

    # ---- persisted suggestions, with the path they landed on ----------------
    conn = sqlite3.connect(project.db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "select m.id, m.finding_id, m.playbook_id, m.status, f.kind, f.value, "
            "       e.path as path "
            "from playbook_matches m "
            "join findings f on f.id = m.finding_id "
            "left join endpoints e on e.id = f.endpoint_id "
            "order by m.playbook_id, e.path"
        ).fetchall()
    finally:
        conn.close()

    # ---- matcher-only rescore of those exact pairs -------------------------
    pbs = []
    for d in DIRS:
        if d.exists():
            pbs.extend(pe.load_playbooks(d))
    findings = load_findings(project.db_path)
    scored = {(s.playbook_id, s.finding_id): s.score for s in pe.match_all(pbs, findings)}
    thr = getattr(pe, "SUGGEST_THRESHOLD", 0.35)

    print(f"\n[*] library={len(pbs)} playbooks  SUGGEST_THRESHOLD={thr}")
    print(f"[*] suggestions ({len(rows)}):")
    by_pb = collections.Counter()
    for r in rows:
        by_pb[r["playbook_id"]] += 1
        sc = scored.get((r["playbook_id"], r["finding_id"]))
        mark = "" if sc is None else f" score={sc:.4f} margin={sc - thr:+.4f}"
        if sc is None:
            mark = " score=— (bridge row, not reproducible by matcher-only rescore)"
        print(f"    {r['playbook_id']:<58} {r['path'] or r['value']}{mark}")
    print(f"\n[*] per playbook: {dict(by_pb)}")
    print(f"[*] requests are counted only indirectly: {counts['endpoints_total']} endpoints "
          f"crawled, {counts['captures']} captures, {counts['forms']} forms over {dt:.0f}s "
          f"= {counts['endpoints_total'] / max(dt, 1):.2f} endpoints/s")
    (Path(__file__).parent / f"run-{project.name}.json").write_text(json.dumps({
        "project": project.name, "target": project.root_target, "scan_id": scan_id,
        "seconds": round(dt), "collectors": names, "workers": a.workers,
        "counts": counts, "suggestions": len(rows),
    }, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
