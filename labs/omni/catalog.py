"""Inventory and fixed critical/non-critical classification for the Omni lab.

This module is deliberately a *catalogue*, not a detector change.  It reads the
same registries the product uses and records what the lab can execute under the
operator's critical-check rule (AGENTS.md, 2026-10-20).

The allow-list is fail-closed: anything not explicitly listed here is critical
and must never be executed by the lab runner.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

# Read-only checks whose verdict is decided by one or two HTTP responses and
# which do not change account/session state.  This is the *only* executable set.
NON_CRITICAL: dict[str, str] = {
    "http-methods-xst": "read-only OPTIONS/TRACE observation",
    "cors-live-probe": "read-only CORS header observation; no data access",
    "transport-hygiene-check": "read-only cookie/CSP/HSTS observation",
    "header-route-override": "read-only GET path-override sentinel",
    "graphql-introspection-exposure": "read-only introspection query",
    "open-redirect-probe": "read-only GET; redirects never followed",
    "disclosure-endpoint": "read-only GET of a public disclosure path",
    "reflected-marker": "read-only GET reflection marker; no execution",
    "reflected-json-sink": "read-only GET JSON/DOM sink marker; no execution",
    "direct-file-access": "read-only GET of a page-declared file",
    "user-agent-access": "read-only GET with two User-Agent values",
    "cookie-markup-sink": "read-only GET; cookie markup never executed",
    "reflected-script-xss": "read-only GET/POST reflection; no browser execution",
    "boolean-param-access": "read-only GET boolean parameter comparison",
    "session-id-in-url": "read-only GET; compares a URL value to the supplied cookie",
    "traversal-directory-list": "read-only GET directory listing comparison",
    "xpath-injection": "two read-only GETs; no extraction",
    "idor-swap": "read-only GET of two objects; no mutation",
    "backup-file-probe": "read-only GET of backup candidates",
    "wsdl-endpoint": "read-only GET of a WSDL document",
    "clickjacking-frame-protection-missing": "one read-only header GET",
    "phpinfo-page-exposed": "one read-only GET of a rendered page",
}

# Groups are only used to make the report readable.  The reason for a critical
# verdict is derived from the live playbook when it is available.
CRITICAL_GROUP: dict[str, str] = {
    "lfi-canary-probe": "local file read/canary",
    "stored-markup-probe": "writes persistent markup",
    "weak-session-id-probe": "session identifier analysis",
    "login-throttle-probe": "authentication attempts",
    "role-page-access-probe": "privileged access probe",
    "encoding-oracle-probe": "authenticated encoding oracle",
    "authorization-matrix": "requires second confirmation",
    "heartbleed-weak-ssl": "TLS/crypto probe",
    "shellshock-cgi-probe": "code-execution class",
    "jwt-alg-none-bypass": "AUTHN token bypass",
    "jwt-weak-secret-probe": "AUTHN token forgery",
    "otp-rate-limit-check": "AUTHN OTP attempts",
    "timing-attack-user-enum": "AUTHN timing attempts",
    "oauth-redirect-uri-check": "AUTHN redirect flow",
    "session-fixation-check": "AUTHN/SESS state",
    "password-spray-check": "AUTHN credential attempts",
    "sqlmap-injection-probe": "SQL injection / external tool",
    "dalfox-xss-probe": "XSS execution class / external tool",
    "ssti-probe": "server-side code evaluation",
    "command-injection-probe": "command execution class",
    "http-smuggling-probe": "parser desynchronization",
    "ssrf-oob-probe": "server-side request / OAST",
    "xxe-oob-probe": "XML external entity / OAST",
    "lfi-traversal-probe": "local file traversal",
    "iis-shortname-enum": "IIS path enumeration (reported inconclusive by design)",
    "file-upload-probe": "writes an uploaded file",
    "price-tamper-reflect": "business-state probe",
    "price-tamper-accepted": "changes order state",
    "stored-header-markup": "writes persistent markup",
    "session-invalidation-replay": "changes session state",
    "csrf-detection-methodology-state-changing-endpoint-with-no-a": "CSRF/state change",
    "log-injection-probe": "writes to a server log",
    "second-order-injection-candidate": "writes a stored canary",
    "host-header-injection": "password-reset/host state",
    "traversal-file-read": "local file read",
    "java-deserialization-surface": "serialization surface (inconclusive by design)",
    "java-deserialization-acceptance": "submits a serialized object",
    "cache-poisoning-probe": "shared-cache state",
    "upload-canary": "writes an uploaded file",
    "logout-invalidation": "changes session state",
    "captcha-reuse": "stateful CAPTCHA attempt",
}


def _playbook_map() -> dict[str, Any]:
    from app import playbook_engine

    return {pb.id: pb for pb in playbook_engine.load_playbooks()}


def classify_check(check_id: str, playbook: Any | None = None) -> dict:
    """Return the fixed classification for one registered check."""
    if check_id in NON_CRITICAL:
        return {
            "critical": False,
            "reason": NON_CRITICAL[check_id],
            "execution": "execute",
        }
    reason = CRITICAL_GROUP.get(check_id, "not in the read-only allow-list")
    if playbook is not None:
        if getattr(playbook, "requires_second_confirmation", False):
            reason = "playbook requires second confirmation"
        elif getattr(playbook, "category", "") == "AUTHN":
            reason = "AUTHN category"
    return {
        "critical": True,
        "reason": reason,
        "execution": "dossier",
    }


def snapshot() -> dict:
    """Build the complete inventory from the live registries."""
    from app import active_web, checks
    from app.browser.detectors import DETECTOR_NAMES
    from app.capabilities import available

    playbooks = _playbook_map()
    check_rows = []
    for check_id in checks.CHECK_FUNCS:
        pb = playbooks.get(check_id)
        row = {
            "id": check_id,
            "inputs": [
                {
                    "name": field.name,
                    "required": bool(field.required),
                    "default": field.default,
                }
                for field in checks.INPUT_SPECS.get(check_id, [])
            ],
            "playbook": {
                "present": pb is not None,
                "tier": getattr(pb, "tier", None),
                "category": getattr(pb, "category", None),
                "requires_second_confirmation": bool(
                    getattr(pb, "requires_second_confirmation", False)
                ),
            },
        }
        row.update(classify_check(check_id, pb))
        check_rows.append(row)

    pbs = list(playbooks.values())
    active = [p for p in pbs if getattr(p, "tier", "tested") != "draft"]
    drafts = [p for p in pbs if getattr(p, "tier", "tested") == "draft"]
    return {
        "counts": {
            "checks": len(check_rows),
            "non_critical_checks": sum(not r["critical"] for r in check_rows),
            "critical_checks": sum(r["critical"] for r in check_rows),
            "playbooks_loaded": len(pbs),
            "playbooks_active": len(active),
            "playbooks_drafts": len(drafts),
            "active_web": len(active_web.CHECK_SPECS),
            "browser_detectors": len(DETECTOR_NAMES),
            "capabilities": len(available()),
        },
        "checks": check_rows,
        "active_web": [
            {
                "id": spec["id"],
                "safe_default": bool(spec["safe_default"]),
                "method": spec["method"],
                "scope": "phase-2",
            }
            for spec in active_web.CHECK_SPECS
        ],
        "browser": [{"id": name, "scope": "phase-2"} for name in DETECTOR_NAMES],
        "capabilities": [
            {"id": name, "scope": "phase-2"} for name in available()
        ],
        "playbooks": {
            "active": [p.id for p in active],
            "drafts": [p.id for p in drafts],
        },
    }


def _slug(value: str) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return text[:64] or "contract"


def contract_findings(playbooks: list[Any], base_url: str) -> list[dict]:
    """One evidence-rich finding per playbook, for matcher contract checks.

    The finding is synthetic and is never sent to the lab.  It answers a narrow
    question: can the loaded playbook still be suggested when its own declared
    trigger evidence is present?  It is not a vulnerability-finding claim.
    """
    findings = []
    for index, pb in enumerate(playbooks, start=1):
        indicator = str(getattr(pb.trigger, "indicator", "") or "")
        context = str(getattr(pb.trigger, "context", "") or "")
        name = _slug(pb.id)
        path = f"/contract/{index:03d}/{name}"
        evidence = f"{indicator} {context}".strip()
        findings.append(
            {
                "id": 100000 + index,
                "hostname": "127.0.0.1",
                "category": pb.category,
                "kind": "endpoint",
                # Keep the declared trigger words in prose fields, not
                # URL-encoded: this is a matcher contract, not a live URL.
                "value": f"{base_url}{path} {indicator} {context}".strip(),
                "endpoint_path": path,
                "raw_json": json.dumps(
                    {
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "text/html"},
                            "body_head": evidence[:4000],
                        },
                        "contract_playbook": pb.id,
                    }
                ),
            }
        )
    return findings


def write_snapshot(path: Path) -> dict:
    payload = snapshot()
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return payload
