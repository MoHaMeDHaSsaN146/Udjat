"""Read-only view helpers for the endpoint explorer and parameter inventory.

The explorer turns the deduplicated endpoint inventory into a browser tree:
project domain -> subdomains (nested by hostname label) -> directories ->
endpoints.  The parameter inventory flattens every query parameter, stored
parameter and form field (name + type only, never a value) so one page can
answer "where are all the parameters?".

Nothing here writes, scans or invents data; both helpers only rearrange rows
that :func:`app.db.list_endpoint_inventory` already returned.
"""

from __future__ import annotations

import urllib.parse


def root_host(root_target: str) -> str:
    """The bare lowercase host of a project root target (URL or hostname)."""
    raw = str(root_target or "").strip().lower()
    if not raw:
        return ""
    try:
        if "://" in raw:
            parsed = urllib.parse.urlsplit(raw)
        else:
            parsed = urllib.parse.urlsplit("//" + raw)
        host = parsed.hostname or raw
    except ValueError:
        host = raw
    return host.strip(".")


def row_sources(row: dict) -> list[str]:
    """Every tool that found this endpoint or its inputs (stable order)."""
    out: list[str] = []

    def add(values) -> None:
        for value in values or []:
            text = str(value or "").strip()
            if text and text not in out:
                out.append(text)

    values = row.get("sources")
    if not values:
        values = str(row.get("source") or "").split(",")
    add(values)
    for param in row.get("params") or []:
        add(param.get("discovery_sources"))
    for form in row.get("forms") or []:
        add(form.get("discovery_sources"))
        for field in form.get("fields") or []:
            add(field.get("discovery_sources"))
    return out


def _sort_endpoints(rows: list[dict]) -> None:
    rows.sort(key=lambda row: (str(row.get("method") or ""),
                               str(row.get("full_path") or row.get("path") or "")))


def build_endpoint_tree(root_target: str, rows: list[dict]) -> dict:
    """Group endpoint rows into domain -> subdomain -> dir -> endpoint nodes."""
    root = root_host(root_target)
    hosts: dict[str, dict] = {}

    def ensure_host(name: str) -> dict:
        name = str(name or "").lower().strip(".")
        node = hosts.get(name)
        if node is None:
            node = {
                "hostname": name,
                "is_root": bool(root and name == root),
                "children": [],
                "dirs": [],
                "endpoints": [],
                "rows": [],
                "parent": "",
            }
            hosts[name] = node
        return node

    if root:
        ensure_host(root)
    for row in rows:
        ensure_host(str(row.get("hostname") or ""))["rows"].append(row)

    names = sorted(hosts)
    for name in names:
        node = hosts[name]
        if not name or (root and name == root):
            continue
        parent = ""
        parts = name.split(".")
        for index in range(1, len(parts)):
            candidate = ".".join(parts[index:])
            if candidate in hosts and candidate != name:
                parent = candidate
                break
        if not parent and root and name.endswith("." + root):
            parent = root
        node["parent"] = parent

    roots: list[dict] = []
    external: list[dict] = []
    for name in names:
        node = hosts[name]
        parent = node.get("parent")
        if parent and parent in hosts:
            hosts[parent]["children"].append(node)
        elif node["is_root"] or not root:
            roots.append(node)
        else:
            external.append(node)

    def sort_hosts(items: list[dict]) -> None:
        items.sort(key=lambda item: item["hostname"])
        for item in items:
            sort_hosts(item["children"])

    sort_hosts(roots)
    sort_hosts(external)

    for node in hosts.values():
        for row in node["rows"]:
            path = str(row.get("path") or "/")
            parts = [part for part in path.split("/") if part]
            # The last path segment is the endpoint leaf, not a directory:
            # `/login` sits at the host root and `/v1/users` sits under `/v1`.
            if len(parts) <= 1:
                node["endpoints"].append(row)
                continue
            current_dirs = node["dirs"]
            current_path = ""
            target = None
            for part in parts[:-1]:
                current_path += "/" + part
                found = next((item for item in current_dirs
                              if item["name"] == part), None)
                if found is None:
                    found = {"name": part, "path": current_path,
                             "dirs": [], "endpoints": []}
                    current_dirs.append(found)
                target = found
                current_dirs = found["dirs"]
            target["endpoints"].append(row)

    def annotate_dir(node: dict) -> None:
        counts = {"dirs": 0,
                  "endpoints": len(node["endpoints"]),
                  "findings": sum(int(row.get("finding_count") or 0)
                                  for row in node["endpoints"]),
                  "params": sum(len(row.get("params") or [])
                                for row in node["endpoints"]),
                  "forms": sum(len(row.get("forms") or [])
                               for row in node["endpoints"])}
        sources: set[str] = set()
        for row in node["endpoints"]:
            sources.update(row_sources(row))
        node["dirs"].sort(key=lambda item: item["name"])
        for child in node["dirs"]:
            annotate_dir(child)
            counts["dirs"] += 1 + child["counts"]["dirs"]
            counts["endpoints"] += child["counts"]["endpoints"]
            counts["findings"] += child["counts"]["findings"]
            counts["params"] += child["counts"]["params"]
            counts["forms"] += child["counts"]["forms"]
            sources.update(child["sources"])
        _sort_endpoints(node["endpoints"])
        node["counts"] = counts
        node["sources"] = sorted(sources)

    def annotate_host(node: dict) -> None:
        counts = {"hosts": 0,
                  "dirs": 0,
                  "endpoints": len(node["endpoints"]),
                  "findings": sum(int(row.get("finding_count") or 0)
                                  for row in node["endpoints"]),
                  "params": sum(len(row.get("params") or [])
                                for row in node["endpoints"]),
                  "forms": sum(len(row.get("forms") or [])
                               for row in node["endpoints"])}
        sources: set[str] = set()
        for row in node["endpoints"]:
            sources.update(row_sources(row))
        for child in node["children"]:
            annotate_host(child)
            counts["hosts"] += 1 + child["counts"]["hosts"]
            counts["dirs"] += child["counts"]["dirs"]
            counts["endpoints"] += child["counts"]["endpoints"]
            counts["findings"] += child["counts"]["findings"]
            counts["params"] += child["counts"]["params"]
            counts["forms"] += child["counts"]["forms"]
            sources.update(child["sources"])
        for directory in node["dirs"]:
            annotate_dir(directory)
            counts["dirs"] += 1 + directory["counts"]["dirs"]
            counts["endpoints"] += directory["counts"]["endpoints"]
            counts["findings"] += directory["counts"]["findings"]
            counts["params"] += directory["counts"]["params"]
            counts["forms"] += directory["counts"]["forms"]
            sources.update(directory["sources"])
        _sort_endpoints(node["endpoints"])
        node["counts"] = counts
        node["sources"] = sorted(sources)

    for node in roots + external:
        annotate_host(node)

    totals = {
        "hosts": len(hosts),
        "roots": len(roots),
        "external": len(external),
        "endpoints": sum(node["counts"]["endpoints"] for node in roots + external),
        "dirs": sum(node["counts"]["dirs"] for node in roots + external),
    }
    return {"root": roots[0] if roots else None, "hosts": roots,
            "external": external, "totals": totals}


def parameter_inventory(rows: list[dict]) -> dict:
    """Every query parameter, stored parameter and form field, deduplicated."""
    entries: list[dict] = []
    for row in rows:
        host = str(row.get("hostname") or "")
        base_path = str(row.get("path") or "/")
        path = str(row.get("full_path") or base_path)
        endpoint_sources = row_sources(row)
        for param in row.get("params") or []:
            name = str(param.get("name") or "")
            if not name:
                continue
            mode = str(param.get("source_mode") or "")
            sources = [str(item) for item in
                       (param.get("discovery_sources") or endpoint_sources)]
            entries.append({
                "host": host,
                "path": path,
                "base_path": base_path,
                "endpoint_id": row.get("id"),
                "name": name,
                "kind": "query",
                "where": "query string" if mode == "url" else "parameter",
                "type": "",
                "method": str(row.get("method") or "GET").upper(),
                "source_mode": mode,
                "sources": sources,
                "form_action": "",
            })
        for form in row.get("forms") or []:
            action_path = str(form.get("action_path")
                              or form.get("action") or "")
            form_method = str(form.get("method") or "GET").upper()
            form_sources = [str(item) for item in
                            (form.get("discovery_sources") or [])]
            for field in form.get("fields") or []:
                name = str(field.get("name") or "")
                if not name:
                    continue
                sources = [str(item) for item in
                           (field.get("discovery_sources") or form_sources
                            or endpoint_sources)]
                entries.append({
                    "host": host,
                    "path": path,
                    "base_path": base_path,
                    "endpoint_id": row.get("id"),
                    "name": name,
                    "kind": "form",
                    "where": "form field",
                    "type": str(field.get("type") or "text"),
                    "method": form_method,
                    "source_mode": str(form.get("source_mode") or ""),
                    "sources": sources,
                    "form_action": action_path,
                })
    seen: set[tuple] = set()
    unique: list[dict] = []
    for entry in entries:
        key = (entry["host"].lower(),
               entry["base_path"].rstrip("/") or "/",
               entry["name"], entry["kind"], entry["form_action"],
               entry["method"], entry["type"], entry["where"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(entry)
    unique.sort(key=lambda entry: (entry["host"].lower(), entry["base_path"],
                                   entry["name"].lower(), entry["kind"]))
    names = sorted({entry["name"] for entry in unique},
                   key=lambda value: (value.lower(), value))
    hosts = sorted({entry["host"] for entry in unique}, key=str.lower)
    return {
        "entries": unique,
        "total": len(unique),
        "query_count": sum(1 for entry in unique if entry["kind"] == "query"),
        "form_count": sum(1 for entry in unique if entry["kind"] == "form"),
        "unique_names": names,
        "name_count": len(names),
        "hosts": hosts,
        "host_count": len(hosts),
    }


__all__ = ["build_endpoint_tree", "parameter_inventory", "root_host",
           "row_sources"]
