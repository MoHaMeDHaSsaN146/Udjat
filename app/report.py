"""Engagement report (Phase 9): one builder, two renderings.

build_report(project) -> plain-data dict. The dashboard renders it as HTML;
to_markdown() renders the same dict as a Markdown document (downloadable).
Grouped by WSTG category throughout, per the fixed taxonomy.
"""

from __future__ import annotations

import csv
import io
import logging
import sqlite3
from datetime import datetime, timezone

from app import db, evidence_class
from app.config import WSTG_CATEGORIES
from app.nvd_feed import ATTRIBUTION as NVD_ATTRIBUTION

log = logging.getLogger(__name__)

ASSESSMENT_KEYS = ("cvss_version", "cvss_vector", "cvss_score",
                   "cvss_justification", "wstg_id", "wstg_version",
                   "impact", "reproduction", "constraints")


def _redact_cell(value) -> str:
    """One report cell, redacted for secrets (best-effort, never raises)."""
    text = str(value if value is not None else "")
    try:
        from app import sessions

        return sessions.redact_text(text)
    except (OSError, ValueError, TypeError):
        return text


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
    try:
        states = db.latest_lifecycle_states(project.db_path)
        assessments = db.list_assessments(project.db_path)
        retests = db.list_retests(project.db_path, None, limit=500)
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("report lifecycle data skipped: %s", exc)
        states, assessments, retests = {}, {}, []
    for f in findings:
        f["state"] = states.get(f["id"], "open")
        # One class per finding: confirmed / lead / unverified / static /
        # noise.  Grouping only; no finding is dropped and no verdict moves.
        f["evidence_class"] = evidence_class.classify(f, f["state"])
        a = assessments.get(f["id"])
        f["assessed"] = a is not None
        for k in ASSESSMENT_KEYS:
            f[k] = str((a or {}).get(k) or "")
    by_cat: dict[str, list[dict]] = {c: [] for c in WSTG_CATEGORIES}
    uncategorized: list[dict] = []
    for f in findings:
        if f["category"] in by_cat:
            by_cat[f["category"]].append(f)
        else:
            uncategorized.append(f)
    lifecycle_counts: dict[str, int] = {}
    for f in findings:
        lifecycle_counts[f["state"]] = lifecycle_counts.get(f["state"], 0) + 1
    evidence_counts: dict[str, int] = {name: 0 for name in evidence_class.ORDER}
    for f in findings:
        evidence_counts[f["evidence_class"]] = (
            evidence_counts.get(f["evidence_class"], 0) + 1)
    by_id = {f["id"]: f for f in findings}
    retest_groups: dict[int, list[dict]] = {}
    for r in retests:
        retest_groups.setdefault(r["finding_id"], []).append(r)
    retest_findings: list[dict] = []
    for fid, rows in sorted(retest_groups.items()):
        f = by_id.get(fid, {})
        retest_findings.append({
            "finding_id": fid,
            "hostname": f.get("hostname", "?"),
            "kind": f.get("kind", ""),
            "value": f.get("value", ""),
            "state": f.get("state", states.get(fid, "open")),
            "retests": rows,
        })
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
        "nvd_attribution": NVD_ATTRIBUTION,
        "lifecycle_counts": lifecycle_counts,
        "evidence_classes": evidence_counts,
        "retest_findings": retest_findings,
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
    ec = rep.get("evidence_classes") or {}
    if ec:
        L.append("## Evidence classes")
        for name in evidence_class.ORDER:
            L.append(f"- {evidence_class.LABELS.get(name, name)}: "
                     f"{ec.get(name, 0)}")
        L.append("")
    for check in rep.get("executed_checks", []):
        L.append(f"- Executed check {check['playbook_id']}: "
                 f"{_redact_cell(check.get('result') or 'no evidence')}")
    for cat, rows in rep["by_category"].items():
        L.append(f"## {cat} ({len(rows)})")
        for f in rows:
            L.append(f"- [{f.get('evidence_class', evidence_class.STATIC)}] "
                     f"`{f['hostname']}` [{f['kind']}] "
                     f"{_redact_cell(f['value'])[:200]}")
        L.append("")
    if rep["uncategorized"]:
        L.append(f"## UNCLASSIFIED ({len(rep['uncategorized'])})")
        for f in rep["uncategorized"]:
            L.append(f"- [{f.get('evidence_class', evidence_class.STATIC)}] "
                     f"`{f['hostname']}` [{f['kind']}] "
                     f"{_redact_cell(f['value'])[:200]}")
        L.append("")
    L.append("## Suggestions queue")
    for status, n in sorted(rep["matches"].items()):
        L.append(f"- {status}: {n}")
    for m in rep["suggested"]:
        L.append(f"- [suggested] `{m['playbook_id']}` on `{m['hostname']}`: "
                 f"{_redact_cell(m['finding_value'])[:160]}")
    L.append("")
    if rep["watchlist_alerts"]:
        L.append("## Watchlist alerts for this project")
        for a in rep["watchlist_alerts"]:
            kev = " [KEV]" if a["is_kev"] else ""
            L.append(f"- [{a['source']}] `{a['identifier']}`{kev} "
                     f"{a['software_name']} {a['version'] or ''} — "
                     f"{(a['title'] or '')[:160]}")
        L.append("")
    lc = rep.get("lifecycle_counts") or {}
    L.append("## Retest lifecycle")
    for state, n in sorted(lc.items()):
        L.append(f"- {state}: {n}")
    for rf in rep.get("retest_findings") or []:
        for r in rf["retests"]:
            verdict = ""
            try:
                import json as _json

                verdict = _json.loads(r.get("result_json") or "{}").get("verdict", "")
            except ValueError:
                verdict = ""
            L.append(f"- finding #{rf['finding_id']} `{rf['hostname']}` "
                     f"[{rf['state']}]: retest #{r['id']} `{r['playbook_id']}` "
                     f"-> {r['status']}{f' (verdict={verdict})' if verdict else ''} "
                     f"· evidence: finding #{rf['finding_id']} "
                     f"(scan #{_finding_scan(rep, rf['finding_id']) or '?'})")
    L.append("")
    L.append(f"_{rep.get('nvd_attribution') or NVD_ATTRIBUTION}_")
    return "\n".join(L) + "\n"


def _finding_scan(rep: dict, finding_id: int) -> int | None:
    for rows in list(rep["by_category"].values()) + [rep["uncategorized"]]:
        for f in rows:
            if f["id"] == finding_id:
                return f.get("scan_id")
    return None


def _flat_rows(rep: dict) -> list[dict]:
    out: list[dict] = []
    for rows in list(rep["by_category"].values()) + [rep["uncategorized"]]:
        out.extend(rows)
    return out


def _latest_retest_by_finding(rep: dict) -> dict[int, dict]:
    latest: dict[int, dict] = {}
    for rf in rep.get("retest_findings") or []:
        if rf["retests"]:
            latest[rf["finding_id"]] = rf["retests"][-1]
    return latest


CSV_COLUMNS = [
    "finding_id", "hostname", "category", "kind", "value", "state",
    "evidence_class", *ASSESSMENT_KEYS, "latest_retest",
]


def _csv_safe(value) -> str:
    """CSV formula-injection guard: leading =,+,-,@,tab,CR are prefixed."""
    text = _redact_cell(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_csv(rep: dict) -> str:
    """Local CSV export of the report, formula-safe and secret-redacted."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    latest = _latest_retest_by_finding(rep)
    for f in _flat_rows(rep):
        rt = latest.get(f["id"])
        writer.writerow([_csv_safe(f.get(c)) for c in (
            "id", "hostname", "category", "kind", "value", "state",
            "evidence_class", *ASSESSMENT_KEYS)]
            + [_csv_safe(f"#{rt['id']} {rt['status']}") if rt else ""])
    return buf.getvalue()


def _sarif_level(finding: dict) -> str:
    """SARIF level from the assessed CVSS score; unassessed stays a warning."""
    try:
        score = float(str(finding.get("cvss_score") or "").strip())
    except ValueError:
        return "warning"
    if score >= 7.0:
        return "error"
    if score >= 4.0:
        return "warning"
    return "note"


def to_sarif(rep: dict) -> dict:
    """SARIF 2.1.0 export for CI / GitHub code scanning.

    The findings are local observations from a scope-checked scan; nothing is
    re-tested here.  Rules are one per finding kind, and a result carries the
    WSTG category, lifecycle state and assessment score as properties.
    """
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for f in _flat_rows(rep):
        kind = str(f.get("kind") or "finding")[:100]
        if kind not in rules:
            rules[kind] = {
                "id": kind,
                "name": kind.replace("-", " ").title()[:80],
                "shortDescription": {
                    "text": f"Udjat {kind} observation"},
                "helpUri": ("https://owasp.org/www-project-web-security-"
                            "testing-guide/"),
                "properties": {"tags": [str(f.get("category") or "")]},
            }
        host = str(f.get("hostname") or "unknown")
        results.append({
            "ruleId": kind,
            "level": _sarif_level(f),
            "message": {"text": _redact_cell(
                f"[{f.get('category') or '?'}] {kind}: "
                f"{f.get('value') or ''}")[:1500]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f"https://{host}"},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {
                "finding_id": f.get("id"),
                "scan_id": f.get("scan_id"),
                "state": f.get("state"),
                "category": f.get("category"),
                "cvss_score": f.get("cvss_score") or "",
                "cvss_vector": f.get("cvss_vector") or "",
                "wstg_id": f.get("wstg_id") or "",
            },
        })
    return {
        "$schema": ("https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
                    "master/Schemata/sarif-schema-2.1.0.json"),
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Udjat",
                "informationUri": "https://owasp.org/www-project-web-security-"
                                   "testing-guide/",
                "rules": list(rules.values()),
            }},
            "automationDetails": {"id": str(rep.get("project") or "")},
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": rep.get("generated_at"),
            }],
            "properties": {
                "project": rep.get("project"),
                "target": rep.get("target"),
                "scans": rep.get("scans"),
                "truncated": bool(rep.get("truncated")),
            },
            "results": results,
        }],
    }


JIRA_COLUMNS = ["Summary", "Description", "Issue Type", "Priority", "Labels"]


def _priority_band(score: str) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    if value >= 9.0:
        return "Critical"
    if value >= 7.0:
        return "High"
    if value >= 4.0:
        return "Medium"
    return "Low"


def export_jira_csv(rep: dict) -> str:
    """Jira-compatible CSV import file, generated LOCALLY.

    Sending to a Jira API is outside this decision and needs separate
    authorization; an unassessed finding keeps an empty Priority (never a
    fabricated score) and carries the `unassessed` label instead.
    """
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(JIRA_COLUMNS)
    latest = _latest_retest_by_finding(rep)
    for f in _flat_rows(rep):
        score = f.get("cvss_score") or ""
        rt = latest.get(f["id"])
        desc = [
            f"Finding #{f['id']} [{f['kind']}] on {f['hostname']}",
            f"State: {f['state']}",
            f"CVSS: {f.get('cvss_version') or 'unassessed'} "
            f"{f.get('cvss_score') or ''} {f.get('cvss_vector') or ''}".strip(),
            f"Justification: {f.get('cvss_justification') or '—'}",
            f"WSTG: {f.get('wstg_id') or '—'} {f.get('wstg_version') or ''}".strip(),
            f"Impact (proven only): {f.get('impact') or '—'}",
            f"Reproduction: {f.get('reproduction') or '—'}",
            f"Constraints: {f.get('constraints') or '—'}",
            f"Evidence: finding #{f['id']} (scan #{f.get('scan_id') or '?'}) "
            f"in project {rep['project']}",
            f"Latest retest: #{rt['id']} {rt['status']}" if rt else "Latest retest: none",
        ]
        labels = [str(f["category"] or "uncategorized"), str(f["state"])]
        if not score:
            labels.append("unassessed")
        writer.writerow([
            _csv_safe(f"[{f['kind']}] {str(f['value'])[:120]} on {f['hostname']}"),
            _csv_safe("\n".join(desc)),
            "Bug",
            _priority_band(score),
            _csv_safe(",".join(labels)),
        ])
    return buf.getvalue()
