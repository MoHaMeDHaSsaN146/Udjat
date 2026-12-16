"""Evidence class: keep a confirmed finding apart from a static lead ([21]).

The 2026-12-09 round produced 2500 findings and 12 suggestions, but only one
item was worth a submission.  A flat list hides that.  Every finding now
carries exactly one class:

``confirmed``               an active probe confirmed it, or an independent
                            re-request re-observed the recorded evidence.
``lead_needs_dynamic_test`` a bounded discovery (a claim block, a browser
                            sink) that a human must still verify.
``unverified``              a re-check ran and did NOT re-observe the
                            evidence, or the re-check could not run.
``static_signature``        inventory and static analysis: hosts, tech,
                            endpoints, JS markers.  Useful, not a claim.
``noise``                   policy notes that never become a report item.

This module only classifies.  It never deletes a finding and never changes a
verdict; it exists so the report and the dashboard can group the same rows.
"""

from __future__ import annotations

import json

CONFIRMED = "confirmed"
LEAD = "lead_needs_dynamic_test"
UNVERIFIED = "unverified"
STATIC = "static_signature"
NOISE = "noise"

ORDER = (CONFIRMED, LEAD, UNVERIFIED, STATIC, NOISE)

LABELS = {
    CONFIRMED: "confirmed",
    LEAD: "lead — needs a dynamic test",
    UNVERIFIED: "unverified — re-check failed",
    STATIC: "static signature",
    NOISE: "noise / policy note",
}

# Inventory and static analysis: real data, no vulnerability claim.
INVENTORY_KINDS = frozenset({
    "live_host", "live_host_unreachable", "tech", "dns_record", "subdomain",
    "endpoint", "wayback_url", "service", "port", "waf", "favicon",
    "tls_certificate", "external_ref", "relationship",
})

STATIC_KINDS = frozenset({
    "js_sink", "js_secret", "js_endpoint", "source_map",
    "graphql_endpoint", "graphql_introspection", "graphql_operation",
    "client_storage", "robots", "sitemap",
    "content_discovery", "config_surface", "cdn_bypass",
    "header_override", "security_headers", "cors_policy",
})

# Policy notes the report should not read as a weakness.
NOISE_KINDS = frozenset({"third_party_cname", "cors_wildcard"})

# Active probes that record their own baseline/control and only write a
# finding after it holds.  A static kind in this set would be a mistake.
ACTIVE_CONFIRMING_KINDS = frozenset({
    "ssti", "sqli_error", "xss_reflection", "open_redirect", "ssrf",
    "lfi_traversal", "cors_credentialed_wildcard",
})


def _payload(finding: dict) -> dict:
    raw = finding.get("raw_json")
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        data = json.loads(str(raw))
    except (ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def classify(finding: dict, state: str = "open") -> str:
    """One class for one finding.  Never raises."""
    if str(state or "").strip().lower() == "unverified":
        return UNVERIFIED
    kind = str(finding.get("kind") or "").strip().lower()
    payload = _payload(finding)
    verification = payload.get("verification")
    if isinstance(verification, dict):
        status = str(verification.get("status") or "").strip().lower()
        if status == "confirmed":
            return CONFIRMED
        if status == "unverified":
            return UNVERIFIED
    if kind in NOISE_KINDS:
        return NOISE
    if kind in INVENTORY_KINDS or kind in STATIC_KINDS:
        return STATIC
    if isinstance(payload.get("claim"), dict):
        return LEAD
    if kind in ACTIVE_CONFIRMING_KINDS:
        return CONFIRMED
    return STATIC


def counts(findings: list[dict], states: dict[int, str] | None = None) -> dict[str, int]:
    """{class: n} in ORDER order, with every class present."""
    states = states or {}
    out = {name: 0 for name in ORDER}
    for finding in findings:
        out[classify(finding, states.get(finding.get("id"), "open"))] += 1
    return out
