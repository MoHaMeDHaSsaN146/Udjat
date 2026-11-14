"""AI-visible data access (Phase 8): plain functions, clear docstrings.

This module is the SINGLE source of truth for "what data can an AI pull from
this program". Rules:
- READ-ONLY, always. SELECTs, file reads, and a searchsploit *query* (never
  `-u`, never anything that writes or sends probes). The chat feature and the
  MCP server both call these and nothing else, so neither can ever trigger an
  active test — they can only look at data that already exists.
- Every function returns plain JSON-serializable values (dict/list/str/int).
- Project names are validated exactly like the dashboard (no traversal).
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Optional

from app import db
from app.config import PLAYBOOKS_DIR, PROJECTS_DIR

log = logging.getLogger(__name__)

_NAME_RE = re.compile(r"[a-z0-9][a-z0-9\-_]*")


def _project_db(project: str) -> Path:
    if not _NAME_RE.fullmatch(project or ""):
        raise ValueError(f"unknown project {project!r}")
    project_dir = (PROJECTS_DIR / project).resolve()
    db_path = db.db_path_for(project_dir, project)
    if project_dir.parent != PROJECTS_DIR.resolve() or not db_path.exists():
        raise ValueError(f"unknown project {project!r}")
    return db_path


def list_projects() -> list[dict]:
    """List all projects with target, scan count, finding count, last scan."""
    out: list[dict] = []
    if not PROJECTS_DIR.exists():
        return out
    for child in sorted(PROJECTS_DIR.iterdir()):
        if not child.is_dir() or not db.project_db_exists(child):
            continue
        db_path = db.db_path_for(child)
        try:
            scans = db.list_scans(db_path, 1)
            last = scans[0] if scans else None
            out.append({
                "name": child.name,
                "target": db.get_meta(db_path, "root_target") or "?",
                "scans": len(db.list_scans(db_path, 100000)),
                "findings": db.count_table(db_path, "findings"),
                "suggested": len(db.list_matches(db_path, "suggested")),
                "last_scan": last["started_at"] if last else None,
                "last_status": last["status"] if last else None,
            })
        except (OSError, ValueError) as exc:
            log.warning("tools: skipping unreadable project %s: %s", child.name, exc)
    return out


def get_project_summary(project: str) -> dict:
    """One-project overview: counts, hosts by status, tech stack, recent scans."""
    db_path = _project_db(project)
    counts = {t: db.count_table(db_path, t)
              for t in ("hosts", "endpoints", "tech_stack", "findings",
                        "relationships", "playbook_matches")}
    hosts = db.host_finding_summary(db_path)
    by_status: dict[str, int] = {}
    for h in hosts:
        by_status[h["status"] or "unknown"] = by_status.get(h["status"] or "unknown", 0) + 1
    tech: dict[str, list[str]] = {}
    for h in hosts:
        for t in db.tech_for_host(db_path, h["hostname"]):
            tech.setdefault(h["hostname"], []).append(
                t["software_name"] + (f" {t['version']}" if t.get("version") else ""))
    return {
        "project": project,
        "target": db.get_meta(db_path, "root_target"),
        "counts": counts,
        "hosts_by_status": by_status,
        "tech_stack": tech,
        "suggested": len(db.list_matches(db_path, "suggested")),
        "recent_scans": db.list_scans(db_path, 5),
    }


def query_findings(project: str, category: Optional[str] = None,
                   kind: Optional[str] = None,
                   scan_id: Optional[int] = None,
                   q: Optional[str] = None,
                   limit: int = 50) -> list[dict]:
    """Search a project's findings. Filter by WSTG category, kind, scan, text."""
    db_path = _project_db(project)
    return db.query_findings(db_path, category=category or None,
                             kind=kind or None,
                             scan_id=scan_id or None,
                             q=q or None, limit=min(max(limit, 1), 200))


def query_playbooks(query: Optional[str] = None,
                    category: Optional[str] = None) -> list[dict]:
    """Search the operator's playbook library by text and/or WSTG category."""
    from app import playbook_engine

    out: list[dict] = []
    ql = (query or "").strip().lower()
    for pb in playbook_engine.load_playbooks():
        if category and pb.category != category:
            continue
        blob = " ".join([pb.id, pb.category, pb.trigger.indicator,
                         pb.trigger.context or "", pb.technique or "",
                         pb.tool_hint or ""]).lower()
        if ql and ql not in blob:
            continue
        out.append({
            "id": pb.id, "category": pb.category,
            "trigger": {"indicator": pb.trigger.indicator,
                        "context": pb.trigger.context},
            "technique": pb.technique, "tool_hint": pb.tool_hint,
            "confidence": pb.confidence, "severity": pb.severity,
            "auto_try": pb.auto_try,
            "requires_second_confirmation": pb.requires_second_confirmation,
            "source": pb.source, "notes": pb.notes,
        })
    return out


def get_graph(project: str) -> dict:
    """Attack-surface graph: hosts (status + worst category) and relationships."""
    db_path = _project_db(project)
    rank = ["CRYPST", "AUTHN", "AUTHZ", "INPVAL", "SESS", "IDENT",
            "CONFIG", "ERR", "BUSLOGIC", "CLIENT", "INFO"]
    nodes: list[dict] = []
    for h in db.host_finding_summary(db_path):
        cats = h["categories"]
        worst = "—"
        if cats:
            worst = sorted(cats, key=lambda c: (-cats[c], rank.index(c)
                           if c in rank else 99))[0]
        nodes.append({"id": h["id"], "label": h["hostname"],
                      "status": h["status"] or "unknown",
                      "worst": worst, "total": sum(cats.values())})
    edges = [{"from": r["source_host_id"], "to": r["target_host_id"],
              "kind": r["relation_kind"], "evidence": (r["evidence"] or "")[:300],
              "scan_id": r["scan_id"]}
             for r in db.list_relationships(db_path)]
    return {"nodes": nodes, "edges": edges}


def search_exploits(software: str, version: Optional[str] = None) -> dict:
    """Known exploits/CVEs for a software name. Offline-first, read-only.

    Combines a local searchsploit *query* (never -u, never writes) with
    whatever the watchlist already recorded for this software. Returns
    {"searchsploit": [...], "watchlist_alerts": [...], "note": ...}.
    """
    from app.collectors import _shell

    software = (software or "").strip()
    if not software:
        raise ValueError("software name is required")
    query = software + (f" {version}" if (version or "").strip() else "")
    ss_hits: list[dict] = []
    note = ""
    res = _shell.run(["searchsploit", "-j", query], timeout=120)
    if res.missing_binary:
        note = "searchsploit not installed — watchlist data only"
    elif res.returncode == 0 and res.stdout.strip():
        try:
            data = json.loads(res.stdout)
            results = data.get("RESULTS_EXPLOIT", []) if isinstance(data, dict) else []
            for hit in results if isinstance(results, list) else []:
                if isinstance(hit, dict) and str(hit.get("EDB-ID", "")).strip():
                    ss_hits.append({"edb_id": f"EDB-{hit['EDB-ID']}",
                                    "title": str(hit.get("Title", ""))[:300]})
        except ValueError:
            note = "searchsploit output unparsable"
    alerts: list[dict] = []
    try:
        from app.watchlist import store as watch_store

        for a in watch_store.list_alerts():
            if software.lower() in (a["software_name"] or "").lower():
                alerts.append({
                    "project": a["project_name"], "host": a["host"],
                    "software": a["software_name"], "version": a["version"],
                    "source": a["source"], "identifier": a["identifier"],
                    "severity": a["severity"], "is_kev": bool(a["is_kev"]),
                    "acknowledged": bool(a["acknowledged"]),
                })
    except (OSError, ValueError) as exc:
        note = (note + "; " if note else "") + f"watchlist unreadable: {exc}"
    return {"searchsploit": ss_hits[:30], "watchlist_alerts": alerts[:50],
            "note": note}


def get_watchlist_summary() -> dict:
    """Global watchlist: tracked fingerprint count + unacknowledged alerts."""
    from app.watchlist import store as watch_store

    counts = watch_store.counts()
    alerts = watch_store.list_alerts(acknowledged=False)[:50]
    return {"counts": counts, "unacknowledged": [
        {"id": a["id"], "project": a["project_name"], "host": a["host"],
         "software": a["software_name"], "version": a["version"],
         "source": a["source"], "identifier": a["identifier"],
         "severity": a["severity"], "is_kev": bool(a["is_kev"]),
         "title": (a["title"] or "")[:200]}
        for a in alerts]}


def get_diff(project: str, scan_a: Optional[int] = None,
             scan_b: Optional[int] = None) -> dict:
    """NEW / CHANGED / GONE findings between two scans (defaults: last two)."""
    from app import diff as _diff

    db_path = _project_db(project)
    if scan_a is None or scan_b is None:
        scan_a, scan_b = _diff.last_two_scans(db_path)
    if scan_a is None or scan_b is None:
        return {"scan_a": None, "scan_b": None, "new": [], "changed": [],
                "gone": [], "note": "need two finished scans"}
    result = _diff.diff_scans(db_path, scan_a, scan_b, record=False)
    return {"scan_a": scan_a, "scan_b": scan_b,
            "new": result["new"][:100],
            "changed": [{"was": p["was"], "now": p["now"]}
                        for p in result["changed"][:100]],
            "gone": result["gone"][:100]}


# Registry of AI-callable tools (used by mcp_server.py and the Chat page).
TOOL_FUNCS = {
    "list_projects": list_projects,
    "get_project_summary": get_project_summary,
    "query_findings": query_findings,
    "query_playbooks": query_playbooks,
    "get_graph": get_graph,
    "search_exploits": search_exploits,
    "get_watchlist_summary": get_watchlist_summary,
    "get_diff": get_diff,
}
