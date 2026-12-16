"""An API schema served to an anonymous caller.

Two things are measured separately, because they are different claims:

* the definition document is readable without a session — the schema names
  every operation, the parameters, the security schemes and often an internal
  ``servers`` host.  That is information disclosure on its own;
* an operation the document itself marks as unauthenticated answers an
  anonymous GET with content.  A ``security`` block describes intent, not
  enforcement, so the document is used as a target list and the answer is
  measured, not assumed.  A 200 whose body is an error envelope (an error key
  with no resource data beside it) is a refusal, not a read.

Only GET is sent, no parameters are invented, and a path with a ``{param}``
placeholder is skipped: filling it with a guess would turn a documented route
into a target-specific request.  The definition is parsed as JSON only;
``.yaml`` candidates are listed but a YAML body is not decoded, so a YAML-only
deployment reports ``negative`` with the status recorded rather than a guess.
"""
from __future__ import annotations

import json
import re
import uuid

from app.capabilities.base import Context, READ_ONLY, Result, text

NAME = "api_schema_exposure_probe"
CATEGORY = "API"
MODE = "probe"
INTENT = READ_ONLY
ANONYMOUS = True

_METHODS = frozenset({"get", "put", "post", "delete", "options", "head",
                      "patch", "trace"})
_MAX_CANDIDATES = 8
_MAX_PUBLIC_READS = 3
_LOGIN_WORDS = ("sign in", "log in", "login", "password", "authenticate")
# An error envelope carries no resource data: it is a refusal with a 200.
_ERROR_KEYS = frozenset({"error", "errors", "errormessage", "error_description"})
_ERROR_META = frozenset({"status", "code", "timestamp", "path", "trace",
                         "requestid", "message", "detail", "type", "title"})

# Framework defaults plus the two common context prefixes.  A deployment that
# renames the document is covered by the same list under its own prefix.
_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/swagger/v1/swagger.json",
    "/api/openapi.json",
    "/api/v1/openapi.json",
    "/api-docs",
)


def _definition(body: str) -> dict:
    """Return the document only when it is a real OpenAPI/Swagger definition."""
    try:
        doc = json.loads(body)
    except (ValueError, UnicodeError):
        return {}
    if not isinstance(doc, dict):
        return {}
    if "openapi" not in doc and "swagger" not in doc:
        return {}
    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        return {}
    return doc


def _operations(doc: dict) -> list[dict]:
    """Flatten paths into operations, carrying the effective security block."""
    global_security = doc.get("security")
    out: list[dict] = []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if method.lower() not in _METHODS or not isinstance(operation, dict):
                continue
            if "security" in operation:
                security = operation.get("security")
            else:
                security = global_security
            # An empty list is an explicit "no authentication"; a missing
            # block inherits the global one.
            public = not security
            out.append({
                "path": str(path),
                "method": method.upper(),
                "public": public,
                "operation_id": str(operation.get("operationId") or ""),
            })
    return out


def _servers(doc: dict) -> list[str]:
    rows = doc.get("servers")
    if isinstance(rows, list):
        return [str((row or {}).get("url") or "")[:120]
                for row in rows if isinstance(row, dict) and row.get("url")]
    host = doc.get("host")
    if host:
        base = str(doc.get("basePath") or "")
        return [f"//{host}{base}"[:120]]
    return []


def _schemes(doc: dict) -> list[str]:
    components = doc.get("components")
    if isinstance(components, dict):
        schemes = components.get("securitySchemes")
        if isinstance(schemes, dict):
            return sorted(str(name) for name in schemes)
    legacy = doc.get("securityDefinitions")
    if isinstance(legacy, dict):
        return sorted(str(name) for name in legacy)
    return []


def _looks_like_login(body: str) -> bool:
    head = body[:2000].lower()
    return ("<form" in head and any(word in head for word in _LOGIN_WORDS))


def _error_envelope(body: str) -> bool:
    """A 200 that is a refusal: an error key and no resource data beside it."""
    try:
        node = json.loads(body[:4000])
    except (ValueError, UnicodeError):
        return False
    if not isinstance(node, dict):
        return False
    keys = {str(key).lower() for key in node}
    if not keys & _ERROR_KEYS:
        return False
    return not (keys - _ERROR_KEYS - _ERROR_META)


def _readable(response: dict) -> tuple[bool, str]:
    status = int(response.get("status") or 0)
    body = text(response)
    if not 200 <= status < 300:
        return False, f"status {status}"
    if not body.strip():
        return False, "empty body"
    if _looks_like_login(body):
        return False, "login page"
    if _error_envelope(body):
        return False, "error envelope"
    lowered = body[:400].lower()
    if "<html" in lowered and "application/json" not in str(
            (response.get("headers") or {}).get("content-type", "")).lower():
        return False, "HTML document"
    return True, f"{len(body)} bytes"


def run(ctx: Context) -> list[Result]:
    base = ctx.base_url.rstrip("/")
    control_path = f"/.udjat-{uuid.uuid4().hex[:10]}"
    control = ctx.get(ctx.url(control_path))
    control_status = int(control.get("status") or 0)
    control_body = text(control)[:300]

    seen: list[str] = []
    found: tuple[str, dict] | None = None
    for path in _PATHS[:_MAX_CANDIDATES]:
        if ctx.requests >= ctx.max_requests:
            break
        url = ctx.url(path)
        response = ctx.get(url)
        status = int(response.get("status") or 0)
        body = text(response)
        seen.append(f"{path}={status}")
        if status == 0:
            continue
        if status == 200 and control_status == 200 and body[:300] == control_body:
            # A catch-all handler answers the control with the same bytes.
            seen[-1] += "(soft-404)"
            continue
        doc = _definition(body)
        if doc:
            found = (url, doc)
            break

    if found is None:
        evidence = "; ".join(seen) + f"; control {control_path}={control_status}"
        verdict = "negative"
        title = "No OpenAPI/Swagger definition is served anonymously"
        if control_status == 200 and len(control_body) > 40:
            verdict = "inconclusive"
            title = ("Every candidate path answers like the application page "
                     "(soft 404)")
            evidence += ("; the control path returned a real page, so a "
                         "definition cannot be told apart from a catch-all")
        return [Result(NAME, CATEGORY, verdict, title, evidence,
                       url=base + control_path, status=control_status)]

    url, doc = found
    operations = _operations(doc)
    public = [op for op in operations if op["public"]]
    version = str(doc.get("openapi") or doc.get("swagger") or "")
    servers = _servers(doc)
    schemes = _schemes(doc)
    path_hint = re.sub(r"^https?://[^/]+", "", url)

    evidence = (
        f"{path_hint}: HTTP 200, definition version {version}, "
        f"{len(operations)} operations, {len(public)} without a security "
        f"requirement, {len(servers)} server entr"
        f"{'y' if len(servers) == 1 else 'ies'}, "
        f"{len(schemes)} security scheme"
        f"{'' if len(schemes) == 1 else 's'}"
        f"{(' (' + ', '.join(schemes[:4]) + ')') if schemes else ''}; "
        f"control {control_path}={control_status}"
        f"{('; server: ' + servers[0]) if servers else ''}"
    )
    results = [Result(
        NAME, CATEGORY, "confirmed",
        "The API definition is readable without a session",
        evidence, url=url, status=200,
        raw={
            "path": path_hint,
            "version": version,
            "operations": len(operations),
            "public_operations": len(public),
            "servers": servers[:5],
            "security_schemes": schemes[:10],
        })]

    reads: list[str] = []
    answered: list[str] = []
    for op in public:
        if len(reads) >= _MAX_PUBLIC_READS:
            break
        path = op["path"]
        if not path.startswith("/") or path.startswith("//"):
            # The definition is target-controlled data.  A path that is an
            # absolute or protocol-relative URL must never become a request to
            # a third party, so it is skipped rather than fetched.
            continue
        if op["method"] != "GET" or "{" in path:
            continue
        if ctx.requests >= ctx.max_requests:
            break
        target = ctx.url(path)
        response = ctx.get(target)
        ok, why = _readable(response)
        reads.append(f"GET {path}={int(response.get('status') or 0)}"
                     f"{'' if ok else ' (' + why + ')'}")
        if ok:
            answered.append(path)

    if answered:
        results.append(Result(
            NAME, CATEGORY, "candidate",
            (f"{len(answered)} operation(s) the definition marks as public "
             "answer an anonymous GET"),
            "; ".join(reads) + "; the document describes intent, the response "
            "is the measurement — confirm the operation is meant to be public",
            url=ctx.url(answered[0]), status=200,
            raw={"public_reads": answered[:5], "attempted": reads}))
    elif reads:
        results.append(Result(
            NAME, CATEGORY, "negative",
            "Documented-public operations did not answer anonymously",
            "; ".join(reads),
            url=ctx.url(public[0]["path"]) if public else url, status=0))
    return results
