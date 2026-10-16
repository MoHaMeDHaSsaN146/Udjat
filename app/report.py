"""Engagement report (Phase 9): one builder, two renderings.

build_report(project) -> plain-data dict. The dashboard renders it as HTML;
to_markdown() renders the same dict as a Markdown document (downloadable).
Grouped by WSTG category throughout, per the fixed taxonomy.
"""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timezone

from app import db
from app.config import WSTG_CATEGORIES

log = logging.getLogger(__name__)


def build_report(project) -> dict:
    """Assemble everything worth reporting. Read-only, never raises."""
    try:
        scans = db.list_scans(project.db_path, 100000)
        findings = db.query_findings(project.db_path, limit=5000)
        matches = db.list_matches(project.db_path)
        rels = db.list_relationships(project.db_path)
        jobs = db.list_fuzz_jobs(project.db_path, 100)
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("report build degraded: %s", exc)
        scans, findings, matches, rels, jobs = [], [], [], [], []
    by_cat: dict[str, list[dict]] = {c: [] for c in WSTG_CATEGORIES}
    uncategorized: list[dict] = []
    for f in findings:
        if f["category"] in by_cat:
            by_cat[f["category"]].append(f)
        else:
            uncategorized.append(f)
    match_stats: dict[str, int] = {}
    for m in matches:
        match_stats[m["status"]] = match_stats.get(m["status"], 0) + 1
    watchlist: list[dict] = []
    try:
        from app.watchlist import store as watch_store

        watchlist = [a for a in watch_store.list_alerts()
                     if a["project_name"] == project.name][:50]
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.debug("report watchlist skipped: %s", exc)
    try:
        host_count = db.count_table(project.db_path, "hosts")
        finding_count = db.count_table(project.db_path, "findings")
    except (OSError, ValueError, sqlite3.Error):
        host_count, finding_count = 0, len(findings)
    return {
        "project": project.name,
        "target": project.root_target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scans": len(scans),
        "truncated": finding_count > len(findings),
        "executed_checks": [m for m in matches if m["status"] == "executed"],
        "counts": {"hosts": host_count,
                   "findings": finding_count,
                   "relationships": len(rels),
                   "fuzz_jobs": len(jobs)},
        "by_category": {c: rows for c, rows in by_cat.items() if rows},
        "uncategorized": uncategorized,
        "matches": match_stats,
        "suggested": [m for m in matches if m["status"] == "suggested"][:100],
        "relationships": len(rels),
        "fuzz_jobs": jobs[:20],
        "watchlist_alerts": watchlist,
    }


def to_markdown(rep: dict) -> str:
    """Render the report dict as Markdown."""
    L: list[str] = [
        f"# Udjat report — {rep['project']} (`{rep['target']}`)",
        f"_Generated {rep['generated_at']} · {rep['scans']} scans_",
        "",
        "## Summary",
        f"- Hosts seen: {rep['counts']['hosts']}",
        f"- Findings: {rep['counts']['findings']}",
        f"- Relationships: {rep['counts']['relationships']}",
        f"- Fuzz jobs: {rep['counts']['fuzz_jobs']}",
        "",
    ]
    if rep.get("truncated"):
        L.append("WARNING: finding detail is limited to the newest 5000 rows; counts cover all rows.")
    for check in rep.get("executed_checks", []):
        L.append(f"- Executed check {check['playbook_id']}: {check.get('result') or 'no evidence'}")
    for cat, rows in rep["by_category"].items():
        L.append(f"## {cat} ({len(rows)})")
        for f in rows:
            L.append(f"- `{f['hostname']}` [{f['kind']}] {f['value'][:200]}")
        L.append("")
    if rep["uncategorized"]:
        L.append(f"## UNCLASSIFIED ({len(rep['uncategorized'])})")
        for f in rep["uncategorized"]:
            L.append(f"- `{f['hostname']}` [{f['kind']}] {f['value'][:200]}")
        L.append("")
    L.append("## Suggestions queue")
    for status, n in sorted(rep["matches"].items()):
        L.append(f"- {status}: {n}")
    for m in rep["suggested"]:
        L.append(f"- [suggested] `{m['playbook_id']}` on `{m['hostname']}`: "
                 f"{m['finding_value'][:160]}")
    L.append("")
    if rep["watchlist_alerts"]:
        L.append("## Watchlist alerts for this project")
        for a in rep["watchlist_alerts"]:
            kev = " [KEV]" if a["is_kev"] else ""
            L.append(f"- [{a['source']}] `{a['identifier']}`{kev} "
                     f"{a['software_name']} {a['version'] or ''} — "
                     f"{(a['title'] or '')[:160]}")
        L.append("")
    return "\n".join(L) + "\n"
