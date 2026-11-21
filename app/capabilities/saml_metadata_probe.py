"""Does a SAML federation metadata document waive response signing?

Read-only. One GET of the entity's metadata, then the XML is inspected for the
two declarations that make an unsigned or re-signed assertion acceptable:

* ``AuthnRequestsSigned`` / ``WantAuthnRequestsSigned`` /
  ``WantAssertionsSigned`` is explicitly ``"false"``
* a ``SignatureMethod`` or ``DigestMethod`` algorithm is SHA-1

Only an explicit declaration counts. An absent attribute is left alone because
the SAML profiles give it a meaning that depends on which side published the
metadata; guessing there is how a scanner reports every federation as weak.
The probe never sends an assertion, never signs anything and never touches a
login endpoint. No metadata route, a non-XML body, or a gate is ``blocked``;
a document with no waived requirement is ``negative``.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from app.capabilities.base import Context, Result, text

NAME = "saml_metadata_probe"
CATEGORY = "AUTHN"
MODE = "probe"

_SIGNING_FLAGS = ("AuthnRequestsSigned", "WantAuthnRequestsSigned",
                  "WantAssertionsSigned")
_METHOD_TAGS = ("SignatureMethod", "DigestMethod")
_GATE = (401, 403, 429)


def _local(tag: str) -> str:
    return str(tag).rsplit("}", 1)[-1]


def _route(ctx: Context) -> str:
    spec = (ctx.profile.get("routes") or {}).get("saml_metadata")
    if isinstance(spec, str):
        return spec.strip()
    if isinstance(spec, dict):
        return str(spec.get("path") or "").strip()
    declared = str(ctx.setting("saml_metadata_url") or "").strip()
    if declared:
        return declared
    for row in ctx.routes:
        path = str(row.get("path") or row.get("route") or "")
        if path and "saml" in path.lower() and "metadata" in path.lower() \
                and "{" not in path:
            return path
    return ""


def run(ctx: Context) -> list[Result]:
    route = _route(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No SAML metadata document declared",
            "profile.routes.saml_metadata, profile.settings.saml_metadata_url "
            "or a discovered metadata route is required")]
    url = ctx.url(route)
    response = ctx.get(url, headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The metadata document could not be reached",
            f"{response.get('error') or 'no response'}", url=url)]
    if status in _GATE:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The metadata document answered a gate",
            f"status={status}", url=url, status=status)]
    raw_body = text(response)
    if status != 200 or not raw_body.strip():
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route did not return a metadata document",
            f"status={status}; body={len(raw_body)} bytes", url=url,
            status=status)]
    if "<!DOCTYPE" in raw_body.upper() or "<!ENTITY" in raw_body.upper():
        return [Result(
            NAME, CATEGORY, "blocked",
            "Metadata carries a DTD; not parsed",
            "a document with a DOCTYPE/ENTITY declaration is refused rather "
            "than expanded, so an entity-expansion payload cannot reach the "
            "parser", url=url, status=status)]
    try:
        root = ET.fromstring(raw_body)
    except ET.ParseError as exc:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The response is not parseable XML metadata",
            f"XML parse error: {exc}", url=url, status=status)]

    waived: list[str] = []
    weak_hash: list[str] = []
    for node in root.iter():
        name = _local(node.tag)
        for flag in _SIGNING_FLAGS:
            value = str(node.get(flag) or "").strip().lower()
            if value == "false" and flag not in waived:
                waived.append(flag)
        if name in _METHOD_TAGS:
            algorithm = str(node.get("Algorithm") or "")
            if "sha1" in algorithm.lower().replace("-", "") and \
                    algorithm not in weak_hash:
                weak_hash.append(algorithm)

    entity = str(root.get("entityID") or "")
    if not waived and not weak_hash:
        return [Result(
            NAME, CATEGORY, "negative",
            "Metadata does not waive response signing and uses no SHA-1 method",
            f"GET {route} -> {status}; entityID present={bool(entity)}; "
            f"declared flags={', '.join(_SIGNING_FLAGS)}", url=url,
            status=status)]
    parts = []
    if waived:
        parts.append("explicitly false: " + ", ".join(waived))
    if weak_hash:
        parts.append("SHA-1 methods: " + ", ".join(weak_hash))
    return [Result(
        NAME, CATEGORY, "candidate",
        "SAML metadata waives a signing requirement or names a SHA-1 method",
        f"GET {route} -> {status}; " + "; ".join(parts) +
        "; no assertion was sent and no login was attempted",
        url=url, status=status,
        raw={"route": route, "waived_flags": waived,
             "weak_methods": weak_hash,
             "entity_id_present": bool(entity)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
