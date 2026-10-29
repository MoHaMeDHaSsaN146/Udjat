"""First real-environment run: udjat as-is against third-party test targets.

Every lab in this tree was built by the same sessions that tuned the matcher,
so none of them can answer the operator's question: does the tool survive a
site it did not design? This runner does not change the tool at all — it uses
the ordinary CLI collectors, the ordinary matcher and the ordinary database,
and records whatever comes back (including crashes and zero evidence).

Targets are public scanner test beds that are published for exactly this use:

  ginandjuice.shop                  PortSwigger's deliberately vulnerable shop
                                    (the app used in their Academy videos)
  public-firing-range.appspot.com   Google's Firing Range, a scanner test bed

PortSwigger Academy *lab instances* were the operator's first choice, but a
lab instance only exists after an authenticated launch on portswigger.net, so
there is nothing to scan without an account. ginandjuice.shop is PortSwigger's
own vulnerable application and is used here as the closest available stand-in;
this limitation is reported rather than papered over.

    python labs/real-world/run_real.py [--label 1] [--only name,name]

Politeness: the crawler's own MAX_PAGES (40) and depth (2) bound every scan,
collectors run at the CLI's "low" profile, and no active collector
(nuclei/port_scan) is requested.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
import tempfile
import time
import traceback
import urllib.parse
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import budget, cli, db, playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.scan import ensure_project  # noqa: E402

HERE = Path(__file__).resolve().parent

TARGETS = [
    ("ginandjuice.shop", "real-ginandjuice"),
    ("public-firing-range.appspot.com", "real-firingrange"),
]

COLLECTORS = "live_hosts,crawler,crawl_modes,tech_fingerprint"


def prepare(target: str, project: str) -> None:
    project_dir = PROJECTS_DIR / project
    if project_dir.exists():
        shutil.rmtree(project_dir)
    proj = ensure_project(target, project)
    (proj.project_dir / ".scope").write_text(target + "\n", encoding="utf-8")


def run_scan(target: str, project: str) -> dict:
    argv = ["--target", target, "--project", project,
            "--collectors", COLLECTORS, "--perf-profile", "low"]
    started = time.time()
    error = None
    rc = None
    with tempfile.TemporaryDirectory(prefix="udjat-real-budget-") as tmp, \
            patch.object(budget, "store_path",
                         return_value=Path(tmp) / "b.sqlite3"):
        try:
            rc = cli.main(argv)
        except BaseException as exc:  # a crash IS the measurement here
            error = f"{type(exc).__name__}: {exc}"
            traceback.print_exc()
    return {"rc": rc, "error": error, "seconds": round(time.time() - started, 1)}


def analyse(project: str) -> dict:
    """Ordinary matcher over whatever the scan stored. No lab shortcuts."""
    db_path = PROJECTS_DIR / project / "project.db"
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        return {"scans": 0, "error": "no scan row was written"}
    scan = scans[0]
    findings = db.get_scan_findings(db_path, scan["id"])
    playbooks = list(pe.load_playbooks())
    # Two different numbers, and they are not interchangeable:
    #   * the scan itself recorded suggestions through `match_and_record`, which
    #     feeds the project's tech map, playbook stats and exploit-ordering
    #     boosts into the matcher;
    #   * a bare `match_all(playbooks, findings)` here cannot see any of that.
    # Measured 2026-10-26: label 7 reported "0 suggestions" from this bare call
    # while the same scan's own queue held 6, and the Kali API run recorded the
    # same 6. The queue is the product truth; the bare call is kept as a
    # diagnostic only.
    in_memory = pe.match_all(playbooks, findings)
    by_finding = {f.get("id"): f for f in findings}
    playbook_map = {book.id: book for book in playbooks}
    recorded = [row for row in db.list_matches(db_path, "suggested")
                if row.get("scan_id") == scan["id"]]

    # The crawler writes into its run directory (`runs/<timestamp>/`), not
    # `work/`. Looking only at `work/` reported 0 URLs on a run that had 175
    # endpoints — a counter bug, not a crawl failure. Newest run wins.
    urls = []
    candidates = [PROJECTS_DIR / project / "work" / "crawled_urls.txt",
                  PROJECTS_DIR / project / "crawled_urls.txt"]
    candidates += sorted((PROJECTS_DIR / project / "runs").glob("*/crawled_urls.txt"),
                         key=lambda p: p.stat().st_mtime, reverse=True)
    for candidate in candidates:
        if candidate.exists():
            urls = [line for line in candidate.read_text(
                encoding="utf-8", errors="replace").splitlines() if line.strip()]
            break

    by_draft: dict[str, list[dict]] = {}
    for row in recorded:
        book = playbook_map.get(str(row.get("playbook_id")))
        finding = by_finding.get(row.get("finding_id"))
        score, matched = pe.match_score(book, finding) if book and finding else (0.0, [])
        by_draft.setdefault(str(row.get("playbook_id")), []).append(
            {"route": row.get("finding_value"), "score": round(score, 3),
             "matched": matched})

    # Row counts double-count http vs https services (the same path exists on
    # both), so report distinct paths next to raw rows. Measured 2026-10-30:
    # 175 endpoint rows were only 78 distinct paths (100 with query strings),
    # and 175 capture rows likewise 78 distinct paths. Without this split a
    # "159 -> 175" comparison reads as +16 routes when it is +15 query-distinct
    # endpoints across two schemes.
    def _split(url: str) -> tuple[str, str]:
        parts = urllib.parse.urlsplit(str(url))
        path = parts.path + ("?" + parts.query if parts.query else "")
        return parts.scheme, path

    endpoint_urls = []
    for finding in findings:
        if finding.get("kind") != "endpoint":
            continue
        try:
            raw = json.loads(finding.get("raw_json") or "{}")
        except (TypeError, ValueError):
            raw = {}
        endpoint_urls.append(str(raw.get("url")
                                or finding.get("endpoint_path")
                                or finding.get("value")
                                or ""))
    endpoint_scheme_paths = {_split(u) for u in endpoint_urls if u}
    endpoint_paths = {p for _, p in endpoint_scheme_paths}
    captures = []
    try:
        con = sqlite3.connect(str(db_path))
        captures = list(con.execute(
            "select scan_id, path, status from endpoint_captures"))
        con.close()
    except sqlite3.Error as exc:
        print(f"capture table unreadable: {exc}", flush=True)
    capture_rows = [row for row in captures if row[0] == scan["id"]]
    capture_paths = {str(row[1]).split("?")[0] for row in capture_rows}
    capture_errors = sum(1 for row in capture_rows if row[2] != "captured")
    endpoint_paths_bare = {p.split("?")[0] for p in endpoint_paths}

    payload = {
        "project": project,
        "endpoint_rows": len(endpoint_urls),
        "endpoint_paths": len(endpoint_paths),
        "endpoint_scheme_paths": len(endpoint_scheme_paths),
        "capture_rows": len(capture_rows),
        "capture_paths": len(capture_paths),
        "capture_errors": capture_errors,
        "endpoint_paths_uncaptured": sorted(endpoint_paths_bare - capture_paths)[:20],
        "endpoint_paths_uncaptured_count": len(endpoint_paths_bare - capture_paths),
        "scan_id": scan["id"],
        "status": scan.get("status"),
        "findings": len(findings),
        "suggestions": len(recorded),
        "in_memory_suggestions": len(in_memory),
        "playbooks_loaded": len(playbooks),
        "crawled_urls": len(urls),
        "sample_urls": urls[:12],
        "finding_types": sorted({f.get("kind") or f.get("collector") or "?"
                                 for f in findings}),
        "by_draft": {k: sorted(v, key=lambda r: -r["score"])
                     for k, v in sorted(by_draft.items())},
    }
    return payload


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="1")
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    wanted = {part.strip() for part in args.only.split(",") if part.strip()}

    report = []
    for target, project in TARGETS:
        if wanted and project not in wanted and target not in wanted:
            continue
        print(f"\n########## {target} -> {project} ##########", flush=True)
        prepare(target, project)
        run = run_scan(target, project)
        print(f"scan: rc={run['rc']} error={run['error']} "
              f"{run['seconds']}s", flush=True)
        try:
            result = analyse(project)
        except BaseException as exc:
            result = {"error": f"{type(exc).__name__}: {exc}"}
            traceback.print_exc()
        result["scan"] = run
        result["target"] = target
        report.append(result)

        print(f"findings={result.get('findings')} "
              f"suggestions={result.get('suggestions')} "
              f"urls={result.get('crawled_urls')} "
              f"error={result.get('error')}", flush=True)
        for draft, rows in result.get("by_draft", {}).items():
            for row in rows[:3]:
                print(f"  SUG {draft:46} {str(row['route'])[:52]:52} "
                      f"{row['score']:.3f} {'; '.join(row['matched'])[:70]}",
                      flush=True)

    out = HERE / f"results-real-{args.label}.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
