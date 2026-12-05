"""Read-only Target Map: paths, methods, forms, findings and known relations.

The graph is derived only from rows already written by collectors.  It does not
send a request, guess a route, or invent a WebSocket event name.  Path nodes are
created from the discovered endpoint hierarchy; page -> action edges come from
captured forms; host-level ``relationships`` remain labelled with their stored
kind and evidence.
"""
from __future__ import annotations

import json
import re
import sqlite3
import urllib.parse
from pathlib import Path

from app import db

MAX_NODES = 1600
MAX_EDGES = 4000
RANK = ["CRYPST", "AUTHN", "AUTHZ", "INPVAL", "SESS", "IDENT",
        "CONFIG", "ERR", "BUSLOGIC", "CLIENT", "INFO"]
STATIC_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|otf|map|pdf|zip|"
    r"bak|sqlite|db|json|xml|txt|md|yml|yaml)(?:$|\?)", re.I)
WS_RE = re.compile(r"/(?:socket\.io|websocket|ws|socket)(?:/|$)", re.I)
GRAPHQL_RE = re.compile(r"(?:^|/)(?:graphql|graphiql)(?:/|$)", re.I)
FILE_RE = re.compile(r"(?:backup|\.env|\.git|/ftp/|/support/logs|/encryptionkeys)", re.I)


def _origin(project) -> str:
    try:
        from app.scan import project_base_url
        base = project_base_url(project)
        if base:
            return base.rstrip("/")
    except (ImportError, OSError, ValueError):
        pass
    raw = str(getattr(project, "root_target", "") or "").strip()
    if not raw:
        return "http://unknown"
    return raw if "://" in raw else "http://" + raw


def _path(value: str) -> str:
    """Normalise a discovered path without ever turning it into a URL."""
    raw = str(value or "/").strip()
    if raw.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(raw)
        raw = parsed.path or "/"
        if parsed.query:
            raw += "?" + parsed.query
    raw = raw.split("#", 1)[0]
    if not raw.startswith("/"):
        raw = "/" + raw
    return raw


def _clean_path(value: str) -> str:
    path = _path(value).split("?", 1)[0] or "/"
    return path.rstrip("/") or "/"


def _node_type(path: str, endpoint: bool = False) -> str:
    if WS_RE.search(path):
        return "websocket"
    if GRAPHQL_RE.search(path):
        return "graphql"
    if FILE_RE.search(path) or STATIC_RE.search(path):
        return "file"
    if re.match(r"^/(?:api|rest|v\d+|graphql)(?:/|$)", path, re.I):
        return "api"
    return "page" if endpoint else "path"


def _label(path: str) -> str:
    if path == "/":
        return "/"
    return path.rstrip("/").rsplit("/", 1)[-1] or "/"


def _rank(categories: list[str]) -> str:
    """The worst category, by severity rank before frequency.

    A path with one INPVAL finding and two INFO findings is an INPVAL path;
    sorting by count first let the INFO noise label it as benign.
    """
    if not categories:
        return ""
    return sorted(categories, key=lambda c: (
        RANK.index(c) if c in RANK else 99, -categories.count(c)))[0]


def _finding_path(row: dict) -> str:
    raw = str(row.get("endpoint_path") or "")
    if raw:
        return _clean_path(raw)
    value = str(row.get("value") or "")
    if value.startswith(("http://", "https://")):
        return _clean_path(value)
    return ""


def _add_node(nodes: dict, node_id: str, **values) -> dict:
    node = nodes.setdefault(node_id, {"id": node_id, "findings": [],
                                      "categories": [], "forms": [],
                                      "params": [], "methods": set()})
    node.update({key: value for key, value in values.items()
                 if value is not None})
    return node


def _get_ancestors(path: str) -> list[str]:
    parts = [part for part in path.split("/") if part]
    out = ["/"]
    current = ""
    for part in parts:
        current += "/" + part
        out.append(current)
    return out


def build(project, scan_id: int | None = None) -> dict:
    db_path: Path = project.db_path
    scans = db.list_scans(db_path, 1)
    chosen = scan_id
    if chosen is None and scans:
        chosen = int(scans[0]["id"])
    if chosen is not None:
        try:
            scan = db.get_scan(db_path, int(chosen))
        except (OSError, ValueError):
            scan = None
        if scan is None:
            chosen = None
    try:
        inventory = db.list_endpoint_inventory(db_path, chosen)
    except sqlite3.Error:
        # Older project DBs may not have every optional capture table.  The
        # graph still works from the endpoint rows that are present.
        inventory = []
        for row in db.list_endpoints_by_path(db_path, limit=2000):
            host = str(row.get("hostname") or "")
            port = row.get("port")
            scheme = row.get("scheme") or "http"
            authority = f"[{host}]" if ":" in host else host
            inventory.append({
                "path": row.get("path") or "/", "method": row.get("method"),
                "hostname": host, "origin": f"{scheme}://{authority}"
                + (f":{port}" if port else ""), "query": "",
                "id": row.get("id"), "source": row.get("source"),
                "classification": None, "forms": [], "params": [],
                "matches": [], "finding_id": None,
            })
    origin = _origin(project)
    if inventory:
        endpoint_origin = str(inventory[0].get("origin") or "").rstrip("/")
        if endpoint_origin and ":" not in urllib.parse.urlsplit(origin).netloc:
            origin = endpoint_origin
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}
    origin_id = "origin:" + origin

    def edge(source: str, target: str, kind: str, evidence: str = "",
             **extra) -> None:
        if source == target:
            return
        key = (source, target, kind)
        if key in edges:
            return
        edges[key] = {"from": source, "to": target, "kind": kind,
                      "evidence": str(evidence or "")[:300], **extra}

    _add_node(nodes, origin_id, label=origin, kind="origin", type="origin",
              path="/", origin=origin, url=origin, method="—",
              findings=[], categories=[], forms=[], params=[], methods=set())

    path_to_node: dict[str, str] = {"/": origin_id}

    def path_node(path: str, endpoint: bool = False, **values) -> str:
        path = _clean_path(path)
        if path == "/":
            return origin_id
        node_id = "path:" + origin_id + "|" + path
        parent_path = path.rsplit("/", 1)[0] or "/"
        parent = path_node(parent_path) if parent_path != path else origin_id
        node = _add_node(
            nodes, node_id, label=_label(path), kind="path",
            type=_node_type(path), path=path, origin=origin,
            url=origin + path, method="—", findings=[], categories=[],
            forms=[], params=[], methods=set())
        if parent != node_id:
            edge(parent, node_id, "contains")
        if endpoint:
            node["kind"] = "endpoint"
        node.update({key: value for key, value in values.items()
                     if value is not None})
        path_to_node[path] = node_id
        return node_id

    for row in inventory:
        path = _clean_path(row.get("path") or "/")
        node_id = path_node(path, endpoint=True,
                            hostname=row.get("hostname"),
                            origin=row.get("origin") or origin,
                            method=str(row.get("method") or "UNKNOWN").upper(),
                            classification=row.get("classification"),
                            endpoint_id=row.get("id"),
                            source=row.get("source"),
                            query=row.get("query") or "")
        node = nodes[node_id]
        node["finding_id"] = row.get("finding_id")
        method = str(row.get("method") or "").upper()
        if not re.fullmatch(r"[A-Z]+", method):
            method = "UNKNOWN"
        if node_id == origin_id:
            # The root endpoint is the origin itself; keep its origin shape
            # and never let a missing method corrupt the root metadata.
            node["method"] = "GET" if method == "UNKNOWN" else method
            node["kind"], node["type"] = "origin", "origin"
        else:
            node["methods"].add(method)
            node["type"] = _node_type(path, endpoint=True)
        if row.get("classification") in ("auth-gated", "auth-diff",
                                         "auth-blocked"):
            node["authenticated"] = True
        node["forms"].extend(row.get("forms") or [])
        node["params"].extend(row.get("params") or [])
        node["suggestions"] = row.get("matches") or []
        if row.get("full_path"):
            node["url"] = (row.get("origin") or origin) + row["full_path"]
        for form in row.get("forms") or []:
            action = _clean_path(form.get("action_path") or form.get("action") or "/")
            if action != path:
                target = path_node(action, endpoint=False)
                edge(node_id, target, "form_submit",
                     f"{str(form.get('method') or 'GET').upper()} form")

    findings = db.query_findings(db_path, scan_id=chosen, limit=2000)
    findings_by_path: dict[str, list[dict]] = {}
    for row in findings:
        path = _finding_path(row)
        if not path:
            path = "/"
        findings_by_path.setdefault(path, []).append(row)
        if path not in path_to_node:
            path_node(path)
    for path, rows in findings_by_path.items():
        node_id = path_to_node.get(path)
        if not node_id:
            continue
        node = nodes[node_id]
        for row in rows:
            category = str(row.get("category") or "")
            node["categories"].append(category)
            try:
                raw = json.loads(row.get("raw_json") or "{}")
            except (TypeError, ValueError):
                raw = {}
            node["findings"].append({
                "id": row.get("id"), "kind": row.get("kind"),
                "category": category, "value": str(row.get("value") or "")[:300],
                "evidence": str(raw.get("evidence") or "")[:300],
                "status": raw.get("status") or "",
            })
        node["worst"] = _rank(node["categories"])
        node["finding_count"] = len(node["findings"])
        node["authenticated"] = bool(node.get("authenticated")) or any(
            str(row.get("kind") or "").startswith("active_web_authz")
            or "authz" in str(row.get("kind") or "") for row in rows)

    # Host-level relation rows are real observations; attach them to host
    # nodes, never to a guessed path.
    try:
        relationships = db.list_relationships(db_path)
    except (OSError, ValueError, sqlite3.Error):
        relationships = []
    for rel in relationships:
        source_host = str(rel.get("source_host") or "")
        target_host = str(rel.get("target_host") or "")
        if not source_host:
            continue

        def host_node(host: str) -> str:
            node_id = "host:" + host
            if node_id not in nodes:
                _add_node(nodes, node_id, label=host, kind="host", type="host",
                          hostname=host, findings=[], categories=[], forms=[],
                          params=[], methods=set(), method="—")
                edge(origin_id, node_id, "host")
            return node_id

        src = host_node(source_host)
        dst = host_node(target_host) if target_host else "ext:any"
        if dst == "ext:any" and dst not in nodes:
            _add_node(nodes, dst, label="* (any origin)", kind="external",
                      type="external", findings=[], categories=[], forms=[],
                      params=[], methods=set(), method="—")
        edge(src, dst, str(rel.get("relation_kind") or "relation"),
             str(rel.get("evidence") or ""), scan_id=rel.get("scan_id"))

    # Root/structural nodes that never became endpoints are retained as context.
    for node in nodes.values():
        node["finding_count"] = len(node.get("findings") or [])
        if node.get("finding_count") and not node.get("worst"):
            node["worst"] = _rank(node["categories"])
        node["methods"] = sorted(node.get("methods") or [])
        node["method"] = node.get("method") or (
            "/".join(node["methods"]) if node["methods"] else "—")
        if node.get("type") == "path" and node.get("kind") == "path":
            node["label"] = _label(node.get("path") or "")
    ordered_nodes = list(nodes.values())[:MAX_NODES]
    allowed = {node["id"] for node in ordered_nodes}
    ordered_edges = [edge for edge in edges.values()
                     if edge["from"] in allowed and edge["to"] in allowed][:MAX_EDGES]
    return {
        "project": project.name,
        "scan_id": chosen,
        "origin": origin,
        "nodes": ordered_nodes,
        "edges": ordered_edges,
        "counts": {
            "nodes": len(ordered_nodes), "edges": len(ordered_edges),
            "findings": sum(len(node.get("findings") or [])
                            for node in ordered_nodes),
            "truncated": len(nodes) > len(ordered_nodes),
        },
        "note": ("Derived from stored endpoints/forms/findings; WebSocket "
                 "channels are path-derived and event names are shown only "
                 "when evidence stored them."),
    }


__all__ = ["build"]
