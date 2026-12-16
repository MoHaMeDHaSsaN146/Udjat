"""Anonymous object-access collector (GET only, no session required).

Replays every object-bearing GET route in the inventory without an
Authorization header and records a candidate when the route answers 2xx. It
does not need a bound operator session, so it closes the inventory-wide gap
that the A/B matrix leaves when no peer or owner object exists.
"""
from __future__ import annotations

import json
import logging
import urllib.parse
from pathlib import Path

from app import scope, unauth_access
from app.models import Finding, Project

log = logging.getLogger(__name__)

SUGGESTED_PLAYBOOK = "authorization-matrix"


def _opener(req, timeout=unauth_access.TIMEOUT):
    return scope.urlopen(req, timeout=timeout, follow_redirects=False)


def run(project: Project, workdir: Path) -> list[Finding]:
    result = unauth_access.run(project, opener=_opener)
    for skipped in (result.get("skipped") or [])[:10]:
        log.warning("unauth_access skipped %s: %s", skipped.get("url"),
                    skipped.get("why"))
    for error in (result.get("errors") or [])[:10]:
        log.warning("unauth_access error: %s", error)
    if result.get("reason"):
        log.info("unauth_access: %s", result["reason"])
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
            "object_id": item.get("object_id"),
            "field": item.get("field"),
            "object_type": item.get("object_type"),
            "shared_type": item.get("shared_type"),
            "source": item.get("source"),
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
    log.info("unauth_access: routes=%s ids=%s requests=%s findings=%s",
             result.get("routes"), result.get("object_values"),
             result.get("requests"), len(findings))
    return findings


__all__ = ["run", "SUGGESTED_PLAYBOOK"]
