"""API schema import (decision 17.9): OpenAPI, GraphQL introspection, .well-known.

Operations enter services/endpoints as entities carrying source, schema
version, method, parameters (names only — never default/example VALUES, so a
documented default can never become a stored credential) and an explicit
completeness degree. A path with an unresolved placeholder is an operation
template: recorded for review, never a sendable endpoint row.

Local imports touch nothing. Fetched documents, external $ref resolution,
GraphQL introspection and .well-known probes are ACTIVE and therefore
operator-triggered, scope-checked and budget-metered through scope.urlopen
(decisions 1/2). Caps: 2 MiB per document, 50 external refs, depth 5; cycles,
oversized documents and unparseable documents are counted explicitly as
coverage — never silently dropped. Import never executes mutations or any
operation; nothing here sends a request derived from the imported document.
"""

from __future__ import annotations

import json
import logging
import urllib.parse
import urllib.request

from app import db, scope

log = logging.getLogger(__name__)

MAX_DOC_BYTES = 2 * 1024 * 1024
MAX_REFS = 50
MAX_REF_DEPTH = 5
MAX_OPERATIONS = 500
MAX_PARAMS_PER_OPERATION = 50
MAX_REF_NODES = 500
METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
WELL_KNOWN_FILES = ("/.well-known/security.txt", "/.well-known/openid-configuration",
                    "/.well-known/assetlinks.json", "/.well-known/change-password",
                    "/.well-known/nodeinfo")
USER_AGENT = "Udjat api-specs"
GRAPHQL_QUERY = ("{__schema{queryType{name} mutationType{name} subscriptionType{name} "
                 "types{name kind fields{name args{name type{name kind "
                 "ofType{name kind ofType{name kind}}}}}}}}}")


class SpecError(ValueError):
    """Invalid schema input (missing/oversized/unparseable document, bad label)."""


def _load_doc(doc) -> dict:
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, bytes):
        doc = doc.decode("utf-8", "replace")
    if isinstance(doc, str):
        if len(doc.encode("utf-8", "replace")) > MAX_DOC_BYTES:
            raise SpecError(f"document too large (max {MAX_DOC_BYTES} bytes)")
        try:
            parsed = json.loads(doc)
        except ValueError as exc:
            raise SpecError(f"unreadable JSON document: {exc}")
        if not isinstance(parsed, dict):
            raise SpecError("document root must be an object")
        return parsed
    raise SpecError(f"unsupported document type: {type(doc).__name__}")


def _pointer(doc, pointer: str):
    node = doc
    for part in pointer.lstrip("/").split("/"):
        if not part:
            continue
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list):
            try:
                node = node[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return node


def _collect_refs(node, out: list, budget: int = MAX_REF_NODES) -> None:
    """Bounded walk collecting every $ref string under node."""
    stack = [node]
    while stack and budget > 0 and len(out) < 500:
        item = stack.pop()
        budget -= 1
        if isinstance(item, dict):
            ref = item.get("$ref")
            if isinstance(ref, str):
                out.append(ref)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _resolve_external(project, base_url: str | None, ref: str, stats: dict):
    """Resolve one $ref: internal pointer, or scope-checked bounded fetch."""
    if ref.startswith("#"):
        return None  # internal refs resolve against the root document by caller
    url, _, pointer = ref.partition("#")
    url = urllib.parse.urljoin(base_url or "", url)
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        stats["ref_invalid"] += 1
        return None
    if project is None:
        stats["ref_skipped_offline"] += 1
        return None
    try:
        scope.check_or_raise(url, project.project_dir)
    except (PermissionError, ValueError):
        stats["ref_out_of_scope"] += 1
        return None
    if stats["refs_fetched"] >= MAX_REFS:
        stats["ref_cap"] += 1
        return None
    try:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with scope.urlopen(request, timeout=15) as response:
            body = response.read(MAX_DOC_BYTES + 1)
    except (OSError, ValueError, TimeoutError):
        stats["ref_fetch_failed"] += 1
        return None
    if len(body) > MAX_DOC_BYTES:
        stats["ref_too_large"] += 1
        return None
    stats["refs_fetched"] += 1
    try:
        external = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        stats["ref_unparseable"] += 1
        return None
    return _pointer(external, pointer) if pointer else external


def _completeness(node, doc: dict, project, base_url: str | None, stats: dict) -> str:
    """full when every reachable $ref resolves; partial otherwise (counted)."""
    refs: list[str] = []
    _collect_refs(node, refs)
    seen: set[str] = set()
    unresolved = 0
    pending = [(ref, 1) for ref in refs]
    while pending:
        ref, depth = pending.pop()
        if ref in seen:
            continue
        seen.add(ref)
        if ref.startswith("#"):
            target = _pointer(doc, ref[1:])
        else:
            if depth > MAX_REF_DEPTH:
                stats["ref_depth"] += 1
                unresolved += 1
                continue
            target = _resolve_external(project, base_url, ref, stats)
        if target is None:
            unresolved += 1
            continue
        if len(seen) < MAX_REFS * 2:
            nested: list[str] = []
            _collect_refs(target, nested)
            pending.extend((nref, depth + 1) for nref in nested)
    if unresolved:
        stats["unresolved_operations"] = stats.get("unresolved_operations", 0) + 1
        return "partial"
    return "full"


def _parameters(item: dict, doc: dict, project, base_url, stats) -> list[dict]:
    """Parameter names/meta only — default/example VALUES are never copied."""
    out: list[dict] = []
    for raw in (item.get("parameters") or [])[:MAX_PARAMS_PER_OPERATION]:
        param = raw
        if isinstance(raw, dict) and isinstance(raw.get("$ref"), str):
            if raw["$ref"].startswith("#"):
                param = _pointer(doc, raw["$ref"][1:])
            else:
                param = _resolve_external(project, base_url, raw["$ref"], stats)
        if not isinstance(param, dict):
            out.append({"name": "<unresolved-ref>", "resolved": False})
            continue
        schema = param.get("schema") if isinstance(param.get("schema"), dict) else {}
        entry = {
            "name": str(param.get("name", "")),
            "in": str(param.get("in", "query")),
            "required": bool(param.get("required")),
            "type": str(schema.get("type", "")) or None,
            "resolved": True,
        }
        out.append(entry)
    return out


def import_openapi(project, doc, label: str = "openapi", *,
                   base_url: str | None = None) -> dict:
    """Parse an OpenAPI/Swagger document into operation entities (local only)."""
    root = _load_doc(doc)
    version = root.get("openapi")
    spec_version = (f"openapi {version}" if version
                    else f"swagger {root.get('swagger')}" if root.get("swagger") else "unknown")
    paths = root.get("paths")
    if not isinstance(paths, dict):
        raise SpecError("document has no paths object")
    stats = {"refs_fetched": 0, "ref_out_of_scope": 0, "ref_skipped_offline": 0,
             "ref_cap": 0, "ref_depth": 0, "ref_fetch_failed": 0, "ref_invalid": 0,
             "ref_too_large": 0, "ref_unparseable": 0}
    operations: list[dict] = []
    truncated = False
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        path_params = item.get("parameters") or []
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            if len(operations) >= MAX_OPERATIONS:
                truncated = True
                break
            combined = {**op, "parameters": list(path_params) + list(op.get("parameters") or [])}
            completeness = _completeness(combined, root, project, base_url, stats)
            body = op.get("requestBody")
            content_types = []
            if isinstance(body, dict) and isinstance(body.get("content"), dict):
                content_types = sorted(body["content"].keys())[:10]
            operations.append({
                "method": method.upper(),
                "path": str(path),
                "template": "{" in str(path),
                "operation_id": str(op.get("operationId", "")) or None,
                "tags": [str(t) for t in (op.get("tags") or [])][:10],
                "parameters": _parameters(combined, root, project, base_url, stats),
                "request_body_types": content_types,
                "completeness": completeness,
            })
        if truncated:
            break
    return {
        "label": label, "spec_version": spec_version, "kind": "openapi",
        "operations": operations,
        "coverage": {**stats, "operations_truncated": truncated,
                     "operations_total": len(operations)},
    }


def fetch_openapi(project, url: str, label: str = "openapi", *,
                  base_url: str | None = None) -> dict:
    """Fetch a document with the operator's consent — scope+budget checked."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SpecError("schema URL must be http(s)")
    scope.check_or_raise(url, project.project_dir)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with scope.urlopen(request, timeout=20) as response:
            body = response.read(MAX_DOC_BYTES + 1)
    except (OSError, ValueError, TimeoutError) as exc:
        raise SpecError(f"schema fetch failed: {exc}")
    if len(body) > MAX_DOC_BYTES:
        raise SpecError(f"schema document too large (max {MAX_DOC_BYTES} bytes)")
    result = import_openapi(project, body, label, base_url=base_url or url)
    result["fetched_from"] = url
    return result


def introspect_graphql(project, url: str, label: str = "graphql") -> dict:
    """Authorized introspection: active POST through scope+budget."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SpecError("GraphQL URL must be http(s)")
    scope.check_or_raise(url, project.project_dir)
    payload = json.dumps({"query": GRAPHQL_QUERY}).encode("utf-8")
    request = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"})
    # The body is this module's fixed __schema query: a read, audited as such.
    request._udjat_mutation = "readonly"
    try:
        with scope.urlopen(request, timeout=20) as response:
            body = json.loads(response.read(MAX_DOC_BYTES + 1).decode("utf-8", "replace"))
    except (OSError, ValueError, TimeoutError) as exc:
        raise SpecError(f"introspection request failed: {exc}")
    errors = body.get("errors") if isinstance(body, dict) else None
    schema = (body.get("data") or {}).get("__schema") if isinstance(body, dict) else None
    if not isinstance(schema, dict):
        note = ("introspection disabled or refused — the API may still exist; "
                "absence of introspection is not absence of an API")
        if errors:
            note = f"{note} (server said: {str(errors)[:200]})"
        return {"label": label, "kind": "graphql", "spec_version": "introspection-disabled",
                "operations": [], "coverage": {"introspection": "disabled"},
                "note": note}
    types = {t.get("name"): t for t in (schema.get("types") or [])
             if isinstance(t, dict) and isinstance(t.get("name"), str)}
    operations = []
    for root_key, method in (("queryType", "QUERY"), ("mutationType", "MUTATION")):
        root_type = types.get((schema.get(root_key) or {}).get("name"))
        fields = (root_type or {}).get("fields") or []
        for field in fields[:MAX_OPERATIONS - len(operations)]:
            if not isinstance(field, dict) or not field.get("name"):
                continue
            args = field.get("args") or []
            operations.append({
                "method": "POST", "path": parts.path or "/",
                "template": False, "operation_id": f"{method} {field['name']}",
                "tags": [method],
                "parameters": [{"name": str(a.get("name", "")), "in": "graphql-args",
                                "required": False,
                                "type": (((a.get("type") or {}).get("name"))
                                         or (((a.get("type") or {}).get("ofType") or {}).get("name"))),
                                "resolved": True}
                               for a in args[:MAX_PARAMS_PER_OPERATION]
                               if isinstance(a, dict)],
                "request_body_types": [],
                "completeness": "full",
            })
    return {"label": label, "kind": "graphql", "spec_version": "introspection",
            "operations": operations,
            "coverage": {"introspection": "answered", "operations_total": len(operations),
                         "types_seen": len(types)}}


def fetch_well_known(project, host: str, label: str = "well-known") -> dict:
    """Fetch the fixed .well-known set; endpoint-bearing JSON becomes operations."""
    host = host.strip().lower()
    if not host:
        raise SpecError("host is required")
    operations, files, coverage = [], [], {}
    for filename in WELL_KNOWN_FILES:
        url = f"https://{host}{filename}"
        try:
            scope.check_or_raise(url, project.project_dir)
        except (PermissionError, ValueError):
            coverage[filename] = "out-of-scope"
            continue
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with scope.urlopen(request, timeout=15) as response:
                status = getattr(response, "status", 200)
                body = response.read(MAX_DOC_BYTES + 1)
        except (OSError, ValueError, TimeoutError):
            coverage[filename] = "unreachable"
            continue
        if status != 200 or len(body) > MAX_DOC_BYTES:
            coverage[filename] = f"http {status}" if status != 200 else "too-large"
            continue
        coverage[filename] = "found"
        text = body.decode("utf-8", "replace")
        files.append({"url": url, "preview": text[:300]})
        if filename.endswith("openid-configuration"):
            try:
                doc = json.loads(text)
            except ValueError:
                coverage[filename] = "found-unparseable"
                continue
            for key, value in sorted(doc.items()):
                if not (key.endswith("_endpoint") or key == "issuer") or not isinstance(value, str):
                    continue
                target = urllib.parse.urlsplit(value)
                if target.scheme not in ("http", "https") or not target.hostname:
                    continue
                same_root = target.hostname.lower() == host or \
                    target.hostname.lower().endswith("." + host)
                operations.append({
                    "method": "GET",
                    "path": urllib.parse.urlunsplit(("", "", target.path or "/",
                                                     target.query, "")),
                    "template": False,
                    "operation_id": f"{filename}:{key}",
                    "tags": ["well-known"], "parameters": [],
                    "request_body_types": [],
                    "completeness": "full" if same_root else "declared-off-root",
                    "declared_url": value,
                    "same_root": same_root,
                })
    return {"label": label, "kind": "well-known", "spec_version": "well-known",
            "operations": operations, "files": files,
            "coverage": {**coverage, "operations_total": len(operations)}}


def record(project, result: dict, scan_id: int | None = None) -> dict:
    """Persist operations: concrete paths become endpoints, templates stay findings."""
    from app import services
    scan_id = scan_id if scan_id is not None else db.create_scan(project.db_path)
    host = project.root_target
    host_id = db.upsert_host(project.db_path, host, host, scan_id)
    source = f"{result['kind']}:" + result.get("label", "spec")
    recorded = templates = 0
    for op in result.get("operations", []):
        payload = {
            "source": source, "spec_version": result.get("spec_version"),
            "method": op["method"], "path": op["path"],
            "parameters": op.get("parameters", []),
            "template": bool(op.get("template")),
            "completeness": op.get("completeness", "full"),
            "operation_id": op.get("operation_id"),
            "tags": op.get("tags", []),
            "request_body_types": op.get("request_body_types", []),
        }
        if op.get("declared_url"):
            payload["declared_url"] = op["declared_url"]
        endpoint_id = None
        sendable = not payload["template"] and op.get("completeness") != "declared-off-root"
        if sendable:
            endpoint_id = services.add_endpoint(
                project.db_path, host_id, op["path"], scan_id, source=source,
                method=op["method"])
            recorded += 1
        else:
            templates += 1
        db.add_finding(project.db_path, scan_id, host_id, endpoint_id,
                       "INFO", "api_operation",
                       f"{op['method']} {op['path']}"
                       + (" (template — not sendable)" if not sendable else ""),
                       json.dumps(payload))
    db.finish_scan(project.db_path, scan_id, "done")
    return {"scan_id": scan_id, "operations": len(result.get("operations", [])),
            "endpoints": recorded, "templates": templates,
            "coverage": result.get("coverage", {}), "note": result.get("note")}


def list_operations(project, limit: int = 200) -> list[dict]:
    conn = db.get_conn(project.db_path)
    try:
        rows = conn.execute(
            "SELECT id, scan_id, value, raw_json, created_at FROM findings "
            "WHERE kind='api_operation' ORDER BY id DESC LIMIT ?",
            (int(limit),)).fetchall()
    finally:
        conn.close()
    out = []
    for row in rows:
        try:
            payload = json.loads(row["raw_json"] or "{}")
        except ValueError:
            payload = {}
        out.append({"id": row["id"], "scan_id": row["scan_id"], "value": row["value"],
                    "created_at": row["created_at"], **payload})
    return out
