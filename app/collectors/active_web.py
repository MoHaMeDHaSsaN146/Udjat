"""active_web collectors: safe-by-default and explicit full profiles.

``active_web_safe`` is part of every normal scan and can only select the
GET-only, read-only families from :mod:`app.active_web`.  ``active_web`` remains
an explicit opt-in collector and can also run the gated POST/session families,
which still pass through the shared mutation gate.

Every selected family is appended to ``active_web_runs`` with finding, clean,
blocked or error status.  Manual one-check runs use the same engine and history
but never write findings into a scan.
"""
from __future__ import annotations

import json
import logging
import urllib.parse
from pathlib import Path

from app import active_web, active_web_config, db, mutation, scope
from app.models import Finding, Project
from app.runtime import current as run_context

log = logging.getLogger(__name__)

SUGGESTED_PLAYBOOK = {
    "sqli_login_bypass": "sqlmap-injection-probe",
    "open_redirect": "open-redirect-probe",
    "cors_reflection": "cors-live-probe",
    "public_pii": "idor-anonymous-read",
    "stored_markup": "dalfox-xss-probe",
    "graphql_introspection": "graphql-introspection-exposure",
    "authz_collection": "authorization-matrix",
    "idor_basket": "authorization-matrix",
    "backup_null_byte": "backup-null-byte-bypass",
    "null_byte_filter_bypass": "backup-null-byte-bypass",
    "access_log_exposure": "access-log-exposure",
    "admin_config_exposure": "admin-config-exposure",
    "scoreboard_exposure": "authorization-matrix",
    "sql_error_disclosure": "sqlmap-injection-probe",
    "password_hash_collection": "authorization-matrix",
    "public_secret_material": "public-secret-exposure",
}


def _opener(req, timeout=active_web.TIMEOUT):
    return scope.urlopen(req, timeout=timeout, follow_redirects=False)


def _base(project: Project) -> str:
    from app.scan import project_base_url, project_start_url

    # A target URL may name a context path (http://host/app).  Probes must use
    # that path, not the web root, or every safe check reads the wrong page.
    base = project_start_url(project) or project_base_url(project)
    if not base:
        root = str(project.root_target or "").strip()
        if not root:
            return ""
        base = root if "://" in root else f"http://{root}"
    return base if base.endswith("/") else base + "/"


def _scan_id() -> int | None:
    ctx = run_context.get()
    if not ctx:
        return None
    try:
        return int(ctx.get("scan_id")) if ctx.get("scan_id") is not None else None
    except (TypeError, ValueError):
        return None


def _record(project: Project, result: dict, *, scan_id: int | None,
            source: str) -> None:
    for run in result.get("runs") or []:
        try:
            db.add_active_web_run(
                project.db_path,
                scan_id=scan_id,
                check_id=str(run.get("check") or ""),
                source=source,
                status=str(run.get("status") or "error"),
                safe_default=bool(run.get("safe_default")),
                findings=int(run.get("findings") or 0),
                requests=int(run.get("requests") or 0),
                detail=str(run.get("detail") or ""),
                checked_at=str(run.get("started_at") or "") or None,
            )
        except (OSError, ValueError) as exc:
            # History is an observability aid; it must never fail a scan.
            log.warning("active_web history write failed for %s: %s",
                        run.get("check"), exc)


def _findings(project: Project, base: str, result: dict) -> list[Finding]:
    host = urllib.parse.urlsplit(base).hostname or str(project.root_target)
    findings: list[Finding] = []
    for item in result["findings"]:
        raw = {
            "check": item["check"],
            "evidence": item["evidence"],
            "status": item["status"],
            "suggested_playbook": SUGGESTED_PLAYBOOK.get(item["check"], ""),
        }
        findings.append(Finding(
            hostname=host,
            category=item["category"],
            kind="active_web_" + item["check"],
            value=item["title"][:200],
            endpoint_path=urllib.parse.urlsplit(item["url"]).path or "/",
            service_url=item["url"],
            raw_json=json.dumps(raw, ensure_ascii=False)[:4000],
        ))
    log.info("active_web %s: %d findings, %d requests, %d skipped, %d errors",
             "full" if any(not r.get("safe_default") for r in result["runs"])
             else "safe",
             len(findings), result["requests"], len(result["skipped"]),
             len(result["errors"]))
    for skipped in result["skipped"]:
        log.warning("active_web skipped %s %s: %s", skipped["method"],
                    skipped["url"], skipped["why"])
    for error in result["errors"]:
        log.warning("active_web error: %s", error)
    return findings


def _run(project: Project, profile: str) -> list[Finding]:
    base = _base(project)
    if not base:
        log.warning("active_web: project has no base URL")
        return []
    try:
        check_ids = active_web_config.selected_ids(project, profile)
    except ValueError as exc:
        log.warning("active_web %s selection failed: %s", profile, exc)
        return []
    if not check_ids:
        log.info("active_web %s: every check is disabled for this project", profile)
        return []
    ctx = run_context.get() or {}
    session_name = str(ctx.get("session") or "").strip() or None
    result = active_web.run(project, base, opener=_opener,
                            confirm=mutation.permit, checks=check_ids,
                            session_name=session_name)
    scan_id = _scan_id()
    _record(project, result, scan_id=scan_id, source="scan")
    auth = result.get("auth") or {}
    if auth.get("configured"):
        log.info("active_web auth stage: session=%s attached=%s unattached=%s",
                 auth.get("session"), auth.get("attached"),
                 auth.get("unattached"))
        if not auth.get("attached"):
            log.warning("active_web auth stage: session %r was not attached "
                        "to any request (%s)", auth.get("session"),
                        auth.get("last_reason") or "host/scheme mismatch")
    return _findings(project, base, result)


def run(project: Project, workdir: Path) -> list[Finding]:
    """Explicit full profile: safe + gated checks selected by the project."""
    return _run(project, "full")


def run_safe(project: Project, workdir: Path) -> list[Finding]:
    """Default-scan profile: GET-only checks, never a gated family."""
    return _run(project, "safe")


def run_one(project: Project, check_id: str) -> dict:
    """Run exactly one check for the operator; returns the raw engine result.

    This path never persists findings.  It still uses the scope-aware opener
    and the shared mutation gate, so a gated check reports ``blocked`` rather
    than silently performing a POST when the policy is closed.
    """
    if check_id not in active_web.CHECK_BY_ID:
        raise ValueError(f"unknown active_web check {check_id!r}")
    base = _base(project)
    if not base:
        raise ValueError("project has no base URL")
    ctx = run_context.get() or {}
    session_name = str(ctx.get("session") or "").strip() or None
    result = active_web.run(project, base, opener=_opener,
                            confirm=mutation.permit, checks=[check_id],
                            session_name=session_name)
    _record(project, result, scan_id=_scan_id(), source="manual")
    return result


__all__ = ["run", "run_safe", "run_one", "SUGGESTED_PLAYBOOK"]
