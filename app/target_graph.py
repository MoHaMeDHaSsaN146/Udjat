"""Unified, domain-centered target graph.

This is a projection of :mod:`app.target_snapshot`, not another collector or a
second database builder.  Node ids are host-scoped, so the same path on two
different subdomains can never overwrite each other (the old target map keyed
the tree by path alone).  Page edges come from the shared snapshot and connect
the exact endpoint ids that the collectors recorded.
"""

from __future__ import annotations

import math
import re
import urllib.parse

from app import target_snapshot

RANK = ["CRYPST", "AUTHN", "AUTHZ", "INPVAL", "SESS", "IDENT",
        "CONFIG", "ERR", "BUSLOGIC", "CLIENT", "INFO"]
WS_RE = re.compile(r"/(?:socket\.io|websocket|ws|socket)(?:/|$)", re.I)
GRAPHQL_RE = re.compile(r"(?:^|/)(?:graphql|graphiql)(?:/|$)", re.I)
STATIC_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|otf|map|pdf|zip|"
    r"bak|sqlite|db|json|xml|txt|md|yml|yaml)(?:$|\?)", re.I)
FILE_RE = re.compile(
    r"(?:backup|\.env|\.git|/ftp/|/support/logs|/encryptionkeys)", re.I)


def _clean_path(value: str) -> str:
    raw = str(value or "/").split("?", 1)[0].split("#", 1)[0]
    if not raw.startswith("/"):
        raw = "/" + raw
    return raw.rstrip("/") or "/"


def _label(path: str) -> str:
    if path == "/":
        return "/"
    return path.rstrip("/").rsplit("/", 1)[-1] or "/"


def _type(path: str) -> str:
    if WS_RE.search(path):
        return "websocket"
    if GRAPHQL_RE.search(path):
        return "graphql"
    if FILE_RE.search(path) or STATIC_RE.search(path):
        return "file"
    if re.match(r"^/(?:api|rest|v\d+|graphql)(?:/|$)", path, re.I):
        return "api"
    return "page"


def _depth(path: str) -> int:
    return max(0, len([part for part in _clean_path(path).split("/") if part]) - 1)


def _worst(categories: list[str]) -> str:
    if not categories:
        return ""
    return sorted(categories, key=lambda category: (
        RANK.index(category) if category in RANK else 99,
        -categories.count(category)))[0]


def _host_node(host: dict, root: str) -> dict:
    hostname = str(host.get("hostname") or "")
    waf = [str(item) for item in host.get("waf") or [] if item]
    label = hostname
    if waf:
        label += "\nwaf: " + ", ".join(waf[:3])
    external = bool(host.get("external"))
    is_domain = (not external) and (bool(host.get("is_root"))
                                    or hostname.lower() == root.lower())
    if external:
        label += "\nexternal"
    return {
        "id": "host:" + hostname,
        "label": label,
        "kind": "external" if external else ("domain" if is_domain else "host"),
        "type": "domain" if is_domain else "host",
        "hostname": hostname,
        "external": external,
        "status": host.get("status") or "unknown",
        "waf": waf,
        "tech": list(host.get("tech") or []),
        "findings": [],
        "categories": [],
        "finding_count": 0,
        "params": [],
        "forms": [],
        "method": "—",
        "path": "/",
    }


def _dir_node(host: str, path: str) -> dict:
    return {
        "id": f"dir:{host}|{path}",
        "label": _label(path),
        "kind": "dir",
        "type": "dir",
        "hostname": host,
        "path": path,
        "method": "—",
        "findings": [],
        "categories": [],
        "finding_count": 0,
        "params": [],
        "forms": [],
    }


def _endpoint_node(endpoint: dict) -> dict:
    path = _clean_path(endpoint.get("path") or "/")
    method = str(endpoint.get("method") or "").upper()
    label = _label(path)
    findings = list(endpoint.get("findings") or [])
    categories = [str(item.get("category") or "") for item in findings]
    return {
        "id": f"endpoint:{endpoint['id']}",
        "label": label,
        "kind": "endpoint",
        "type": _type(path),
        "hostname": endpoint.get("host") or "",
        "host_id": endpoint.get("host_id"),
        "endpoint_id": endpoint.get("id"),
        "path": path,
        "query": endpoint.get("query") or "",
        "url": endpoint.get("url") or "",
        "method": method or "—",
        "methods": list(endpoint.get("methods") or []),
        "source": endpoint.get("source"),
        "sources": list(endpoint.get("sources") or []),
        "origins": list(endpoint.get("origins") or []),
        "services": list(endpoint.get("services") or []),
        "classification": endpoint.get("classification"),
        "authenticated": bool(endpoint.get("authenticated")),
        "params": list(endpoint.get("params") or []),
        "forms": list(endpoint.get("forms") or []),
        "findings": findings,
        "categories": categories,
        "finding_count": len(findings),
        "worst": _worst(categories),
        "suggestions": [],
    }


def _layout(nodes: list[dict], root: str) -> None:
    """Place the domain at the centre and subdomains in a ring around it."""
    host_nodes = {node["hostname"]: node for node in nodes
                  if node["type"] in ("domain", "host")}
    root_node = next((node for node in host_nodes.values()
                      if node["type"] == "domain"), None)
    if root_node is None:
        return
    subdomains = sorted((node for node in host_nodes.values()
                         if node is not root_node),
                        key=lambda node: node["hostname"])
    radius = 900 if subdomains else 0
    for index, node in enumerate(subdomains):
        angle = (2 * math.pi * index / max(1, len(subdomains)))
        node["x"] = round(math.cos(angle) * radius, 2)
        node["y"] = round(math.sin(angle) * radius, 2)
    root_node["x"], root_node["y"] = 0.0, 0.0

    by_host: dict[str, list[dict]] = {}
    for node in nodes:
        if node["type"] in ("domain", "host"):
            continue
        by_host.setdefault(node.get("hostname") or "", []).append(node)

    for hostname, children in by_host.items():
        host_node = host_nodes.get(hostname)
        if host_node is None:
            continue
        children.sort(key=lambda node: (node["type"] != "dir",
                                        _clean_path(node.get("path") or "/")))
        base_x = float(host_node.get("x") or 0)
        base_y = float(host_node.get("y") or 0)
        if host_node is root_node:
            base_angle = 0.0
            span = 2 * math.pi
        else:
            base_angle = math.atan2(base_y, base_x)
            span = 1.6
        total = max(1, len(children))
        for index, node in enumerate(children):
            if host_node is root_node:
                angle = base_angle + (2 * math.pi * index / total)
            else:
                angle = base_angle + ((index / max(1, total - 1)) - 0.5) * span
            depth = _depth(node.get("path") or "/")
            distance = 130 + depth * 105
            if node.get("kind") == "endpoint":
                distance += 55
            node["x"] = round(base_x + math.cos(angle) * distance, 2)
            node["y"] = round(base_y + math.sin(angle) * distance, 2)


def build(project, scan_id: int | None = None) -> dict:
    """Build the unified graph payload from one Target Model snapshot."""
    snapshot = target_snapshot.build(project, scan_id)
    root = str(project.root_target or "").strip().lower()
    if "://" in root:
        root = (urllib.parse.urlsplit(root).hostname or root).lower()
    elif root:
        root = (urllib.parse.urlsplit("//" + root).hostname or root).lower()
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}
    warnings = list(snapshot.get("warnings") or [])

    def edge(source: str, target: str, kind: str, evidence: str = "",
             **extra) -> None:
        if source == target:
            return
        key = (source, target, kind)
        if key in edges:
            return
        edges[key] = {"from": source, "to": target, "kind": kind,
                      "evidence": str(evidence or "")[:300], **extra}

    root_host = None
    for host in snapshot.get("hosts") or []:
        node = _host_node(host, root)
        nodes[node["id"]] = node
        if node["type"] == "domain":
            root_host = node
    if root_host is None:
        node = {
            "id": "host:" + root, "label": root, "kind": "domain",
            "type": "domain", "hostname": root, "status": "unknown",
            "waf": [], "tech": [], "findings": [], "categories": [],
            "finding_count": 0, "params": [], "forms": [], "method": "—",
            "path": "/",
        }
        nodes[node["id"]] = node
        root_host = node
    for node in nodes.values():
        if node is root_host or node["type"] != "host":
            continue
        if node.get("external"):
            # B2: a third-party host (external_ref / unconfirmed asset) is not
            # a subdomain. It keeps its own edge kind so the UI can hide it
            # unless the operator asks to show external hosts.
            edge(root_host["id"], node["id"], "references_external",
                 "external host referenced by the target")
        else:
            edge(root_host["id"], node["id"], "contains_host",
                 "subdomain of " + root)

    endpoint_nodes: dict[int, str] = {}
    for endpoint in snapshot.get("endpoints") or []:
        endpoint_id = int(endpoint["id"])
        node = _endpoint_node(endpoint)
        node_id = node["id"]
        endpoint_nodes[endpoint_id] = node_id
        nodes[node_id] = node
        host_id = "host:" + str(endpoint.get("host") or "")
        if host_id not in nodes:
            missing = str(endpoint.get("host") or "unknown")
            nodes[host_id] = {
                "id": host_id, "label": missing, "kind": "host",
                "type": "host", "hostname": missing, "status": "unknown",
                "waf": [], "tech": [], "findings": [], "categories": [],
                "finding_count": 0, "params": [], "forms": [],
                "method": "—", "path": "/",
            }
            edge(root_host["id"], host_id, "contains_host",
                 "host present in the endpoint inventory")
        path = _clean_path(endpoint.get("path") or "/")
        parent_path = path.rsplit("/", 1)[0] or "/"
        parent = host_id
        if parent_path != "/":
            parts = [part for part in parent_path.split("/") if part]
            current = ""
            for part in parts:
                current += "/" + part
                dir_id = f"dir:{endpoint.get('host')}|{current}"
                if dir_id not in nodes:
                    nodes[dir_id] = _dir_node(endpoint.get("host") or "", current)
                    edge(parent, dir_id, "contains")
                parent = dir_id
        edge(parent, node_id, "contains")
        for form in endpoint.get("forms") or []:
            node["forms"].append(form)

    for page_edge in snapshot.get("page_edges") or []:
        source_id = page_edge.get("source_endpoint_id")
        target_id = page_edge.get("target_endpoint_id")
        source = endpoint_nodes.get(int(source_id)) if source_id is not None else None
        target = endpoint_nodes.get(int(target_id)) if target_id is not None else None
        if not source or not target:
            continue
        edge(source, target, str(page_edge.get("kind") or "links_to"),
             str(page_edge.get("evidence") or ""),
             source_mode=page_edge.get("source_mode"),
             method=page_edge.get("method") or "")

    # Host-level relationships (DNS/CNAME/redirect/...) stay host-scoped;
    # they answer a different question from a page -> page edge.
    for relation in snapshot.get("relationships") or []:
        source_host = str(relation.get("source_host") or "").lower()
        target_host = str(relation.get("target_host") or "").lower()
        source = "host:" + source_host if source_host else ""
        target = "host:" + target_host if target_host else ""
        if source in nodes and target in nodes:
            edge(source, target, str(relation.get("kind") or "relationship"),
                 str(relation.get("evidence") or ""))

    ordered_nodes = sorted(nodes.values(), key=lambda node: (
        0 if node["type"] == "domain"
        else 2 if node.get("external")
        else 1 if node["type"] == "host"
        else 3 if node["type"] == "dir" else 4, node["id"]))
    _layout(ordered_nodes, root)
    allowed = {node["id"] for node in ordered_nodes}
    ordered_edges = [item for key, item in sorted(edges.items())
                     if item["from"] in allowed and item["to"] in allowed][:50000]
    return {
        "schema": snapshot.get("schema"),
        "project": snapshot.get("project"),
        "target": snapshot.get("target"),
        "origin": snapshot.get("origin"),
        "scan_id": snapshot.get("scan_id"),
        "generated_at": snapshot.get("generated_at"),
        "layout": "domain-radial",
        "nodes": ordered_nodes,
        "edges": ordered_edges,
        "counts": {
            "nodes": len(ordered_nodes),
            "edges": len(ordered_edges),
            "hosts": sum(1 for node in ordered_nodes
                         if node["type"] in ("domain", "host")
                         and not node.get("external")),
            "external": sum(1 for node in ordered_nodes if node.get("external")),
            "endpoints": sum(1 for node in ordered_nodes
                             if node.get("kind") == "endpoint"),
            "params": int((snapshot.get("counts") or {}).get("params") or 0),
            "forms": int((snapshot.get("counts") or {}).get("forms") or 0),
            "findings": sum(int(node.get("finding_count") or 0)
                            for node in ordered_nodes),
            "truncated": bool(snapshot.get("truncated")),
        },
        "warnings": warnings,
        "note": ("Domain-centred radial layout from the shared Target Model. "
                 "WAF/tech are labels on the host node; params/forms are "
                 "endpoint attributes. Page edges come from stored links, "
                 "calls and captured forms; missing targets stay in the export. "
                 "External hosts (external_ref) stay in the data with "
                 "external=true and are hidden by default in the UI."),
    }


__all__ = ["build"]
