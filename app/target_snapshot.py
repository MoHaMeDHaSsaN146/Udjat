"""Target Model v2: one read-only projection of the discovered target.

The export and the unified graph must describe the same facts.  Keeping two
builders (the old host graph and the old path map) made that impossible: each
one joined a different subset of the tables and neither knew about page-level
edges.  This module is the shared projection; ``target_export`` and
``target_graph`` are consumers, never alternate sources of truth.

The projection is read-only and offline.  It never sends a request and never
invents a route, parameter, form, WAF or relationship.  Values are bounded and
query strings are removed from edge URLs so a token cannot become graph data.
"""

from __future__ import annotations

import json
import sqlite3
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from app import db

SCHEMA = "udjat.target-export.v1"
MAX_ENDPOINTS = 20_000
MAX_EDGES = 50_000
MAX_FINDINGS = 10_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _chosen_scan(db_path: Path, scan_id: int | None) -> tuple[int | None, dict | None]:
    if scan_id is None:
        rows = db.list_scans(db_path, 1)
        scan_id = int(rows[0]["id"]) if rows else None
    if scan_id is None:
        return None, None
    try:
        return scan_id, db.get_scan(db_path, int(scan_id))
    except (OSError, ValueError, sqlite3.Error):
        return None, None


def _hosts(db_path: Path) -> list[dict]:
    conn = db.get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT id, hostname, parent_domain, is_root, status, "
            "first_seen_scan_id, last_seen_scan_id FROM hosts "
            "ORDER BY hostname").fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def _tech(db_path: Path) -> dict[str, list[str]]:
    try:
        from app.tech_fusion import labels_by_host
        return {str(host).lower(): list(labels)
                for host, labels in labels_by_host(db_path).items()}
    except (ImportError, OSError, ValueError, sqlite3.Error):
        return {}


def _waf(db_path: Path) -> dict[str, list[str]]:
    try:
        from app.techniques.context import profiles_for_db
        return {str(host).lower(): list(profile.waf)
                for host, profile in profiles_for_db(db_path).items()}
    except (ImportError, OSError, ValueError, sqlite3.Error):
        return {}


def _findings(db_path: Path, scan_id: int | None) -> dict[int, list[dict]]:
    """Findings grouped by endpoint id, capped and value-bounded."""
    if scan_id is None:
        return {}
    out: dict[int, list[dict]] = {}
    try:
        rows = db.get_scan_findings(db_path, int(scan_id))
    except (OSError, ValueError, sqlite3.Error):
        return {}
    for row in rows[:MAX_FINDINGS]:
        endpoint_id = row.get("endpoint_id")
        if endpoint_id is None:
            continue
        try:
            raw = json.loads(row.get("raw_json") or "{}")
        except (TypeError, ValueError):
            raw = {}
        out.setdefault(int(endpoint_id), []).append({
            "id": row.get("id"),
            "category": str(row.get("category") or ""),
            "kind": str(row.get("kind") or ""),
            "value": str(row.get("value") or "")[:300],
            "status": str((raw or {}).get("status") or "")[:80],
            "evidence": str((raw or {}).get("evidence") or "")[:300],
        })
    return out


def _canonical_url(value: str) -> str:
    """Absolute URL without query/fragment; empty for anything else."""
    try:
        parts = urllib.parse.urlsplit(str(value or "").strip())
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    # A service row may keep the default port while a captured form action
    # omits it.  They are the same origin; normalise before matching.
    netloc = parts.netloc
    try:
        port = parts.port
    except ValueError:
        return ""
    if port in (80, 443):
        host = parts.hostname or ""
        if host:
            host = f"[{host}]" if ":" in host else host
            if port != (443 if parts.scheme == "https" else 80):
                netloc = f"{host}:{port}"
            else:
                netloc = host
    return urllib.parse.urlunsplit((parts.scheme, netloc,
                                    parts.path or "/", "", ""))


def _endpoint_url(endpoint: dict) -> str:
    origin = str(endpoint.get("origin") or "").rstrip("/")
    path = str(endpoint.get("path") or "/")
    if not path.startswith("/"):
        path = "/" + path
    return _canonical_url(origin + path)


def _endpoint_id_for_url(url: str, by_url: dict[str, int], *,
                         method: str = "") -> int | None:
    clean = _canonical_url(url)
    if not clean:
        return None
    variants = [clean]
    stripped = clean.rstrip("/") or "/"
    if stripped not in variants:
        variants.append(stripped)
    with_slash = stripped + "/" if stripped != "/" else "/"
    if with_slash not in variants:
        variants.append(with_slash)
    for candidate in variants:
        found = (by_url.get(candidate + " " + str(method or "").upper())
                 or by_url.get(candidate))
        if found is not None:
            return found
    return None


def _edge_rows(db_path: Path) -> list[dict]:
    try:
        return db.list_endpoint_edges(db_path)
    except (OSError, ValueError, sqlite3.Error):
        return []


def _page_edges(project, inventory: list[dict],
                 endpoints_by_url: dict[str, int],
                 id_map: dict[int, int] | None = None) -> tuple[list[dict], int]:
    """Stored page edges + form-submit edges derived from captured forms."""
    edges: list[dict] = []
    seen: dict[tuple, dict] = {}
    unresolved_urls: set[str] = set()
    unresolved = 0
    id_map = id_map or {}

    def add(source_id, target_id, source_url, target_url, kind, method="",
            evidence="", source_mode="unknown"):
        nonlocal unresolved
        source_url = _canonical_url(source_url)
        target_url = _canonical_url(target_url)
        if not source_url or not target_url or source_url == target_url:
            return
        if source_id is not None:
            source_id = id_map.get(int(source_id), source_id)
        if target_id is not None:
            target_id = id_map.get(int(target_id), target_id)
        if source_id is None:
            source_id = _endpoint_id_for_url(source_url, endpoints_by_url)
        if target_id is None:
            target_id = _endpoint_id_for_url(target_url, endpoints_by_url,
                                             method=method)
        if target_id is None and target_url not in unresolved_urls:
            unresolved_urls.add(target_url)
            unresolved += 1
        key = (source_id, target_id, target_url, kind, str(method or "").upper())
        if key in seen:
            previous = str(seen[key].get("source_mode") or "unknown")
            current = str(source_mode or "unknown")[:16]
            if (previous != current
                    and {previous, current} <= {"anon", "auth"}):
                seen[key]["source_mode"] = "both"
            return
        row = {
            "source_endpoint_id": source_id,
            "source_url": source_url,
            "target_endpoint_id": target_id,
            "target_url": target_url,
            "kind": kind,
            "method": str(method or "").upper(),
            "evidence": str(evidence or "")[:300],
            "source_mode": str(source_mode or "unknown")[:16],
        }
        seen[key] = row
        edges.append(row)

    for row in _edge_rows(project.db_path):
        add(row.get("source_endpoint_id"), row.get("target_endpoint_id"),
            row.get("source_url") or "", row.get("target_url") or "",
            str(row.get("relation_kind") or "links_to"),
            row.get("method") or "", row.get("evidence") or "",
            row.get("source_mode") or "unknown")

    # A form is already an explicit page -> action relation in endpoint_forms.
    # Deriving it here keeps one representation for the graph/export instead of
    # asking both consumers to re-read the same rows differently.
    for endpoint in inventory:
        source_id = int(endpoint["id"])
        source_url = _endpoint_url(endpoint)
        for form in endpoint.get("forms") or []:
            action = str(form.get("action") or form.get("action_path") or "")
            if not action:
                continue
            if action.startswith(("javascript:", "mailto:", "tel:", "#")):
                continue
            if action.startswith("/"):
                action = str(endpoint.get("origin") or "").rstrip("/") + action
            elif not action.startswith(("http://", "https://")):
                action = urllib.parse.urljoin(source_url + "/", action)
            add(source_id, None, source_url, action, "form_submit",
                form.get("method") or "", "captured form",
                form.get("source_mode") or "unknown")
    return edges, unresolved


def _root_domain(project, host_rows) -> str:
    raw = str(getattr(project, "root_target", "") or "").strip().lower()
    if "://" in raw:
        raw = urllib.parse.urlsplit(raw).hostname or raw
    elif raw:
        raw = urllib.parse.urlsplit("//" + raw).hostname or raw
    if raw:
        return raw
    for row in host_rows:
        if row.get("is_root") and row.get("hostname"):
            return str(row["hostname"]).lower()
    return ""


def _is_external_host(hostname: str, root: str) -> bool:
    """True for a host outside the target's own domain tree (external_ref)."""
    name = str(hostname or "").lower().strip(".")
    base = str(root or "").lower().strip(".")
    if not name or not base:
        return False
    return name != base and not name.endswith("." + base)


def build(project, scan_id: int | None = None) -> dict:
    """Build the complete, bounded Target Model projection.

    Every caller gets the same shape.  ``truncated`` and ``warnings`` are part
    of the contract: a cap must never look like complete coverage.
    """
    db_path: Path = project.db_path
    warnings: list[str] = []
    try:
        db.ensure_target_model_schema(db_path)
    except (OSError, ValueError, sqlite3.Error) as exc:
        warnings.append(f"target-model schema unavailable: {type(exc).__name__}")
    chosen, scan = _chosen_scan(db_path, scan_id)
    if chosen is None:
        warnings.append("no scan recorded")
    try:
        host_rows = _hosts(db_path) if db.project_db_exists(project.project_dir) else []
    except (OSError, ValueError, sqlite3.Error) as exc:
        host_rows = []
        warnings.append(f"host inventory unavailable: {type(exc).__name__}")
    tech = _tech(db_path)
    waf = _waf(db_path)
    findings = _findings(db_path, chosen)
    try:
        inventory = db.list_endpoint_inventory(db_path, chosen)
    except (OSError, ValueError, sqlite3.Error):
        inventory = []
        warnings.append("endpoint inventory unavailable")
    truncated = len(inventory) > MAX_ENDPOINTS
    inventory = inventory[:MAX_ENDPOINTS]

    hosts: list[dict] = []
    root_domain = _root_domain(project, host_rows)
    for row in host_rows:
        hostname = str(row.get("hostname") or "").lower()
        external = _is_external_host(hostname, root_domain)
        hosts.append({
            "id": row.get("id"),
            "hostname": hostname,
            "parent_domain": str(row.get("parent_domain") or "").lower(),
            "is_root": bool(row.get("is_root")) and not external,
            "external": external,
            "status": row.get("status") or "unknown",
            "waf": waf.get(hostname, []),
            "tech": tech.get(hostname, []),
        })

    endpoints: list[dict] = []
    endpoints_by_url: dict[str, int] = {}
    id_map: dict[int, int] = {}
    for row in inventory:
        endpoint_id = int(row["id"])
        merged_ids = [int(value) for value in (row.get("ids") or [endpoint_id])]
        for merged_id in merged_ids:
            id_map[merged_id] = endpoint_id
        # Findings live on the original endpoint rows; after the inventory
        # merges duplicate rows (host+path), every merged id contributes.
        endpoint_findings: list[dict] = []
        seen_findings: set = set()
        for merged_id in merged_ids:
            for finding in findings.get(merged_id, []):
                key = (finding.get("id"), finding.get("kind"),
                       finding.get("value"))
                if key in seen_findings:
                    continue
                seen_findings.add(key)
                endpoint_findings.append(finding)
        sources = [str(item) for item in (row.get("sources") or []) if item]
        if not sources and row.get("source"):
            sources = [part.strip() for part in str(row["source"]).split(",")
                       if part.strip()]
        endpoint = {
            "id": endpoint_id,
            "ids": merged_ids,
            "host_id": row.get("host_id"),
            "host": str(row.get("hostname") or "").lower(),
            "origin": row.get("origin"),
            "origins": list(row.get("origins") or []),
            "services": list(row.get("services") or []),
            "path": row.get("path") or "/",
            "query": row.get("query") or "",
            "url": _endpoint_url(row),
            "method": str(row.get("method") or "").upper(),
            "methods": list(row.get("methods") or []),
            "source": row.get("source"),
            "sources": sources,
            "type": row.get("type") or None,
            "classification": row.get("classification"),
            "authenticated": bool(row.get("authenticated")),
            "params": list(row.get("params") or []),
            "forms": list(row.get("forms") or []),
            "findings": endpoint_findings,
            "finding_count": len(endpoint_findings),
        }
        endpoints.append(endpoint)
        if endpoint["url"]:
            aliases = [endpoint["url"],
                       endpoint["url"].rstrip("/") or "/",
                       (endpoint["url"].rstrip("/") or "") + "/"]
            if endpoint["url"].rstrip("/") == "":
                aliases.append("/")
            for alias in aliases:
                if alias:
                    endpoints_by_url[alias] = endpoint_id
            if endpoint["method"]:
                for alias in aliases:
                    if alias:
                        endpoints_by_url[alias + " " + endpoint["method"]] = endpoint_id

    page_edges, unresolved_edges = _page_edges(
        project, inventory, endpoints_by_url, id_map)
    edges_truncated = len(page_edges) > MAX_EDGES
    if edges_truncated:
        warnings.append(f"page edges capped at {MAX_EDGES}")
        page_edges = page_edges[:MAX_EDGES]

    # Flat aggregates make the export usable without walking every endpoint;
    # they are copies of the endpoint rows, never a second source of truth.
    all_params: list[dict] = []
    all_forms: list[dict] = []
    for endpoint in endpoints:
        for param in endpoint["params"]:
            all_params.append({
                "endpoint_id": endpoint["id"],
                "host": endpoint["host"],
                "path": endpoint["path"],
                **param,
            })
        for form in endpoint["forms"]:
            all_forms.append({
                "endpoint_id": endpoint["id"],
                "host": endpoint["host"],
                "path": endpoint["path"],
                **form,
            })

    try:
        relationships = db.list_relationships(db_path, limit=MAX_EDGES)
    except (OSError, ValueError, sqlite3.Error):
        relationships = []
    rels = [{
        "id": row.get("id"),
        "source_host": row.get("source_host") or "",
        "target_host": row.get("target_host") or "",
        "kind": row.get("relation_kind") or "",
        "evidence": str(row.get("evidence") or "")[:300],
        "scan_id": row.get("scan_id"),
    } for row in relationships]

    origin = ""
    try:
        from app.scan import project_base_url
        origin = project_base_url(project) or ""
    except (ImportError, OSError, ValueError, sqlite3.Error):
        origin = ""
    if not origin:
        origin = str(project.root_target or "")
        if origin and "://" not in origin:
            origin = "http://" + origin

    if truncated:
        warnings.append(f"endpoints capped at {MAX_ENDPOINTS}")
    return {
        "schema": SCHEMA,
        "generated_at": _now(),
        "project": project.name,
        "target": project.root_target,
        "origin": origin.rstrip("/"),
        "scan_id": chosen,
        "scan": scan,
        "counts": {
            "hosts": len(hosts),
            "subdomains": sum(1 for host in hosts
                              if not host["is_root"] and not host["external"]),
            "external": sum(1 for host in hosts if host["external"]),
            "endpoints": len(endpoints),
            "params": sum(len(e["params"]) for e in endpoints),
            "forms": sum(len(e["forms"]) for e in endpoints),
            "relationships": len(rels),
            "page_edges": len(page_edges),
            "unresolved_page_edges": unresolved_edges,
            "findings": sum(e["finding_count"] for e in endpoints),
        },
        "hosts": hosts,
        "subdomains": [host["hostname"] for host in hosts
                       if not host["is_root"] and not host["external"]],
        "endpoints": endpoints,
        "params": all_params,
        "forms": all_forms,
        "relationships": rels,
        "page_edges": page_edges,
        "warnings": warnings,
        "truncated": bool(truncated or edges_truncated),
    }


__all__ = ["SCHEMA", "build"]
