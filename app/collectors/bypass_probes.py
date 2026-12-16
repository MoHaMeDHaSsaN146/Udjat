"""Safe-default access-control bypass probes (read-only verbs).

Runs the read-only bypass capabilities against the project's endpoint
inventory without needing a session:

* ``middleware_subrequest_bypass`` — subrequest header changes the decision;
* ``path_normalization_bypass`` — proxy/origin path disagreement;
* ``trusted_header_bypass`` — forwarding headers treated as identity;
* ``privilege_parameter_probe`` — client-supplied role/debug flags;
* ``api_version_rollback`` — an older version of the same protected route;
* ``method_tampering_bypass`` — HEAD answers where GET is denied;
* ``referer_bypass`` — the route trusts the page it came from;
* ``client_side_path_traversal_probe`` — a served script joins a location
  value to a request path;
* ``static_alias_traversal_probe`` — an off-by-slash static prefix escapes
  to a public file outside its root.

Every module owns its own baseline + controls + recheck, and the opener is
the scope-checked one. The collector is in the default plan; it sends at most
``MAX_REQUESTS`` GET/HEAD requests and stores no response body.
"""
from __future__ import annotations

import importlib
import json
import logging
import urllib.parse
from pathlib import Path

from app import db, scope
from app.capabilities.base import Context
from app.models import Finding, Project

log = logging.getLogger(__name__)

MODULES = (
    "middleware_subrequest_bypass",
    "path_normalization_bypass",
    "trusted_header_bypass",
    "privilege_parameter_probe",
    "api_version_rollback",
    "method_tampering_bypass",
    "referer_bypass",
    "client_side_path_traversal_probe",
    "static_alias_traversal_probe",
)
MAX_REQUESTS = 160


def _opener(req, timeout=10):
    return scope.urlopen(req, timeout=timeout, follow_redirects=False)


def _origin(project: Project) -> str:
    raw = str(project.root_target or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    parts = urllib.parse.urlsplit(raw)
    if not parts.hostname:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def _routes(project: Project, scheme: str) -> list[dict]:
    try:
        rows = db.list_endpoints(project.db_path, limit=300)
    except (OSError, ValueError) as exc:
        log.warning("bypass_probes: endpoint inventory unavailable: %s", exc)
        return []
    out: list[dict] = []
    for row in rows:
        path = str(row.get("path") or "/")
        row_scheme = str(row.get("scheme") or scheme or "http").lower()
        host = str(row.get("hostname") or "")
        if not host:
            continue
        netloc = host
        port = row.get("port")
        try:
            port_num = int(port) if port else 0
        except (TypeError, ValueError):
            port_num = 0
        if port_num and not ((row_scheme == "http" and port_num == 80)
                             or (row_scheme == "https" and port_num == 443)):
            netloc = f"{host}:{port_num}"
        out.append({"method": str(row.get("method") or "GET").upper(),
                    "path": path, "url": f"{row_scheme}://{netloc}{path}"})
    return out


def _run_module(name: str, ctx: Context):
    module = importlib.import_module(f"app.capabilities.{name}")
    return module.run(ctx)


def _findings(results, base_host: str) -> list[Finding]:
    out: list[Finding] = []
    for item in results:
        if item.verdict not in ("confirmed", "candidate"):
            continue
        url = str(item.url or "")
        parts = urllib.parse.urlsplit(url)
        raw = {
            "capability": item.capability,
            "verdict": item.verdict,
            "evidence": item.evidence,
            "status": item.status,
            "critical": bool(item.critical),
            **(item.raw or {}),
        }
        out.append(Finding(
            hostname=parts.hostname or base_host,
            category=item.category,
            kind=f"capability_{item.verdict}",
            value=str(item.title or "")[:200],
            endpoint_path=(parts.path or None),
            service_url=url or None,
            endpoint_method=None,
            raw_json=json.dumps(raw, ensure_ascii=False)[:4000],
        ))
    return out


def run(project: Project, workdir: Path) -> list[Finding]:
    origin = _origin(project)
    if not origin:
        log.info("bypass_probes: no target origin")
        return []
    scheme = urllib.parse.urlsplit(origin).scheme
    routes = _routes(project, scheme)
    if not routes:
        log.info("bypass_probes: no discovered routes; nothing to test")
        return []
    context = Context(
        origin, routes=routes, opener=_opener, max_requests=MAX_REQUESTS)
    results = []
    for name in MODULES:
        try:
            results.extend(_run_module(name, context))
        except Exception as exc:  # one module must not stop the collector
            log.warning("bypass_probes: module %s failed: %s: %s", name,
                        type(exc).__name__, exc)
    findings = _findings(results, urllib.parse.urlsplit(origin).hostname or "")
    counts: dict[str, int] = {}
    for item in results:
        counts[item.verdict] = counts.get(item.verdict, 0) + 1
    log.info("bypass_probes: modules=%s requests=%s verdicts=%s findings=%s",
             len(MODULES), context.requests, counts, len(findings))
    return findings


__all__ = ["run", "MODULES", "MAX_REQUESTS"]
