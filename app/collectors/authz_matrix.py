"""Read-only GET authorization matrix collector.

Runs after the route inventory exists. With a bound operator session it mines
object identifiers from authenticated GET responses, stores each identifier
with its route + session, and replays the identifiers through a second session
bound to the same host. Without a session (or without a peer) it records why
it did nothing and returns no findings — it never invents credentials and
never falls back to an unauthenticated guess.

Every request is GET. The collector persists findings through the normal scan
runner, so the matcher can turn a confirmed candidate into a suggestion but
the program never auto-confirms BOLA from a single response pair.
"""
from __future__ import annotations

import json
import logging
import urllib.parse
from pathlib import Path

from app import authz_matrix, scope
from app.models import Finding, Project
from app.runtime import current as run_context

log = logging.getLogger(__name__)

SUGGESTED_PLAYBOOK = "authorization-matrix"


def _opener(req, timeout=authz_matrix.TIMEOUT):
    return scope.urlopen(req, timeout=timeout, follow_redirects=False)


def _scan_id() -> int | None:
    ctx = run_context.get() or {}
    try:
        return int(ctx.get("scan_id")) if ctx.get("scan_id") is not None else None
    except (TypeError, ValueError):
        return None


def run(project: Project, workdir: Path) -> list[Finding]:
    ctx = run_context.get() or {}
    session_name = str(ctx.get("session") or "").strip()
    if not session_name:
        log.info("authz_matrix: no operator session bound; the GET-only "
                 "authorization matrix needs one account plus a peer session")
        return []
    result = authz_matrix.run(project, opener=_opener, scan_id=_scan_id(),
                              session_name=session_name)
    for skipped in (result.get("skipped") or [])[:10]:
        log.warning("authz_matrix skipped %s: %s", skipped.get("url"),
                    skipped.get("why"))
    for error in (result.get("errors") or [])[:10]:
        log.warning("authz_matrix error: %s", error)
    if result.get("reason"):
        log.info("authz_matrix: %s", result["reason"])
    findings: list[Finding] = []
    for item in result.get("findings_list") or []:
        url = str(item.get("url") or "")
        parts = urllib.parse.urlsplit(url)
        hostname = parts.hostname or str(project.root_target or "")
        route = str(item.get("route") or parts.path or "/")
        raw = {
            "check": item.get("check"),
            "evidence": item.get("evidence"),
            "status": item.get("status"),
            "suggested_playbook": SUGGESTED_PLAYBOOK,
            **(item.get("raw") or {}),
        }
        findings.append(Finding(
            hostname=hostname,
            category="AUTHZ",
            kind="authz_matrix_" + str(item.get("check") or "candidate"),
            value=str(item.get("title") or "")[:200],
            endpoint_path=route[:2000],
            service_url=url or None,
            endpoint_method="GET",
            raw_json=json.dumps(raw, ensure_ascii=False)[:4000],
        ))
    log.info("authz_matrix: session=%s peers=%s routes=%s ids=%s "
             "requests=%s findings=%s", result.get("session"),
             result.get("peers"), result.get("routes"),
             result.get("object_ids"), result.get("requests"), len(findings))
    return findings


__all__ = ["run", "SUGGESTED_PLAYBOOK"]
