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
import sqlite3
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


def _technique_counts(db_path: Path) -> dict[str, dict[str, int]]:
    """Confirmed/candidate technique findings per host, read-only.

    A technique finding is one row with ``kind = technique:<card>``; the
    verdict lives in its ``raw_json``.  The graph shows the counts so a host
    with a confirmed card is visibly different from its twin IP that has none.

    Each scan writes a new finding row, so a re-scan would otherwise count
    the same card again.  Rows arrive newest-first and only the first row per
    (host, card) is counted: the graph answers "what is confirmed now", not
    "how many times was it tested".
    """
    try:
        conn = db.get_conn(db_path)
        try:
            rows = conn.execute(
                "SELECT h.hostname AS host, f.kind AS kind, f.raw_json "
                "FROM findings f JOIN hosts h ON h.id=f.host_id "
                "WHERE f.kind LIKE 'technique:%' ORDER BY f.id DESC "
                "LIMIT 4000").fetchall()
        finally:
            conn.close()
    except (OSError, ValueError, sqlite3.Error):
        return {}
    out: dict[str, dict[str, int]] = {}
    seen: set[tuple[str, str]] = set()
    for row in rows:
        host = str(row["host"] or "").lower()
        key = (host, str(row["kind"] or ""))
        if key in seen:
            continue
        seen.add(key)
        try:
            raw = json.loads(row["raw_json"] or "{}")
        except (TypeError, ValueError):
            raw = {}
        verdict = str(raw.get("verdict") or raw.get("status") or "")
        if verdict not in ("confirmed", "candidate"):
            continue
        bucket = out.setdefault(host, {"confirmed": 0, "candidate": 0})
        bucket[verdict] += 1
    return out


def get_graph(project: str) -> dict:
    """Attack-surface graph: hosts, their host context, and relationships.

    Each node is one host (never merged by IP or product), with the status,
    worst WSTG category, categories, endpoint count, every A-record IP the
    DNS collector saw, the WAF and DB engines already fingerprinted, and the
    confirmed/candidate technique counts.  A program whose two IPs differ (one
    hardened, one forgotten) therefore reads as two visibly different nodes.
    """
    db_path = _project_db(project)
    rank = ["CRYPST", "AUTHN", "AUTHZ", "INPVAL", "SESS", "IDENT",
            "CONFIG", "ERR", "BUSLOGIC", "CLIENT", "INFO"]
    try:
        from app.techniques.context import profiles_for_db
        profiles = profiles_for_db(db_path)
    except (ImportError, OSError, ValueError, sqlite3.Error):
        profiles = {}
    try:
        from app.tech_fusion import labels_by_host
        fused_tech = labels_by_host(db_path)
    except (ImportError, OSError, ValueError, sqlite3.Error):
        fused_tech = {}
    technique = _technique_counts(db_path)
    nodes: list[dict] = []
    for h in db.host_finding_summary(db_path):
        cats = h["categories"]
        worst = "—"
        if cats:
            # Worst is a severity question, not a popularity contest: one
            # INPVAL finding must not be hidden by two INFO findings.
            worst = sorted(cats, key=lambda c: (rank.index(c)
                           if c in rank else 99, -cats[c]))[0]
        hostname = str(h["hostname"] or "")
        profile = profiles.get(hostname.lower())
        counts = technique.get(hostname.lower(), {})
        nodes.append({
            "id": h["id"], "label": hostname,
            "status": h["status"] or "unknown",
            "worst": worst, "total": int(h.get("total", sum(cats.values()))),
            "categories": cats,
            "endpoints": int(h.get("endpoints", 0)),
            "ips": list(profile.ips) if profile else [],
            "waf": list(profile.waf) if profile else [],
            "dbms": list(profile.dbms) if profile else [],
            "tech": (fused_tech.get(hostname.lower())
                     or (list(profile.products[:8]) if profile else [])),
            "technique": {"confirmed": int(counts.get("confirmed", 0)),
                          "candidate": int(counts.get("candidate", 0))},
        })
    edges = [{"from": r["source_host_id"], "to": r["target_host_id"],
              "from_label": r.get("source_host") or "",
              "to_label": r.get("target_host") or "",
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


def _project(name: str):
    """Project handle for read-only helpers that need the object, not just DB."""
    from app.models import Project

    db_path = _project_db(name)
    project_dir = PROJECTS_DIR / name
    target = db.get_meta(db_path, "root_target") or name
    return Project(name, target, project_dir, db_path, project_dir / ".scope")


def list_techniques() -> dict:
    """Every technique card with its tier, output kind and measured coverage."""
    from app.techniques import classify, loader

    result = loader.load_packs()
    report = classify.classify_packs(result.packs, result.errors)
    verdicts = {v.pack_id: v for v in report.verdicts}
    cards = []
    for pack in result.packs:
        verdict = verdicts.get(pack.id)
        cards.append({
            "id": pack.id, "title": pack.title, "category": pack.category,
            "severity": pack.severity, "tier": pack.tier,
            "oracle": pack.oracle.get("type"), "manual": pack.manual,
            "capability": getattr(pack, "capability", None),
            "output_kind": verdict.output_kind if verdict else None,
            "runnable_now": bool(verdict
                                 and verdict.output_kind == classify.EXECUTABLE
                                 and pack.runnable),
        })
    return {"counts": report.counts(), "cards": cards,
            "errors": [{"path": path, "error": message}
                       for path, message in result.errors]}


def get_technique_plan(project: str, limit: int = 50) -> dict:
    """Which cards apply to this project's discovered routes, and why.

    Read-only: the planner joins endpoint facts to card preconditions and
    never sends a request.  ``runnable_now`` is still a hypothesis, not a
    verified finding.
    """
    from app.techniques import planner

    plan = planner.plan(_project(project), limit=min(max(limit, 1), 300))
    return {"project": plan.project, "endpoints": plan.endpoints,
            "counts": plan.counts(),
            "hypotheses": [h.to_dict() for h in plan.hypotheses]}


def query_fuzz_jobs(project: str, limit: int = 20) -> list[dict]:
    """Recent fuzz jobs: target, mode, status, engine, hits and suggestions."""
    db_path = _project_db(project)
    rows = db.list_fuzz_jobs(db_path, min(max(limit, 1), 200))
    keep = ("id", "target", "mode", "rate", "engine", "status", "hits",
            "suggestions", "approved_by", "started_at", "finished_at")
    return [{k: row.get(k) for k in keep if k in row} for row in rows]


def list_playbook_drafts(limit: int = 50) -> list[dict]:
    """Draft playbooks awaiting review, with the file that would be promoted."""
    from app import playbook_engine

    out: list[dict] = []
    for pb in playbook_engine.load_playbooks():
        if pb.tier != "draft":
            continue
        path = playbook_engine.find_playbook_file(pb.id)
        if (path is None or path.parent
                != playbook_engine.PLAYBOOKS_DRAFTS_DIR.resolve()):
            continue
        out.append({"id": pb.id, "category": pb.category,
                    "technique": pb.technique, "source": pb.source,
                    "requires_second_confirmation":
                        pb.requires_second_confirmation,
                    "file": path.name})
        if len(out) >= max(1, min(limit, 500)):
            break
    return out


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
    "list_techniques": list_techniques,
    "get_technique_plan": get_technique_plan,
    "query_fuzz_jobs": query_fuzz_jobs,
    "list_playbook_drafts": list_playbook_drafts,
}
