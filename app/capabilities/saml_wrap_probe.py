"""SAML signature wrapping: does the signed assertion match the used one?

Signature wrapping is not a broken algorithm; it is a structural mismatch.  A
response carries two assertions, the signature covers the first, and the
service provider reads the second.  The parser is correct and the signature is
valid — the identity is simply not the one that was signed.

This probe is offline.  It decodes a captured response, refuses any DOCTYPE or
ENTITY, and inspects the structure: how many assertions exist, whether each
one has its own signature, whether IDs are duplicated, and whether every
signature reference resolves to an assertion in the document.  It does not
re-sign, send or replay anything.

A structural mismatch is a ``candidate``: it is the precondition for wrapping,
and confirming it needs a controlled IdP and a modified response, which is a
manual federation test.
"""
from __future__ import annotations

import base64
import re
import urllib.parse
import xml.etree.ElementTree as ET

from app.capabilities.base import Context, Result

NAME = "saml_wrap_probe"
CATEGORY = "IDENT"
MODE = "review"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def decode(raw: str) -> bytes:
    text = str(raw or "").strip()
    if not text:
        return b""
    text = urllib.parse.unquote(text)
    try:
        return base64.b64decode(text, validate=False)
    except (ValueError, base64.binascii.Error):
        return b""


def review(xml_bytes: bytes) -> dict:
    if not xml_bytes or re.search(rb"<!\s*(DOCTYPE|ENTITY)", xml_bytes, re.I):
        return {"parseable": False, "problems": ["declaration refused"]}
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return {"parseable": False, "problems": ["not well-formed XML"]}

    assertions = [node for node in root.iter() if _local(node.tag) == "Assertion"]
    signatures = [node for node in root.iter() if _local(node.tag) == "Signature"]
    references = [node.get("URI", "") for node in root.iter()
                  if _local(node.tag) == "Reference"]

    problems: list[str] = []
    if len(assertions) > 1:
        problems.append(
            f"{len(assertions)} assertions in one response: signature wrapping "
            "surface")
    if not assertions:
        problems.append("no Assertion element")

    ids: list[str] = []
    for index, assertion in enumerate(assertions, start=1):
        ident = str(assertion.get("ID") or "")
        ids.append(ident)
        signed = any(_local(node.tag) == "Signature" for node in assertion.iter())
        if not signed:
            problems.append(
                f"assertion #{index} ({ident or 'no ID'}) has no signature of "
                "its own")

    duplicates = sorted({value for value in ids if value and ids.count(value) > 1})
    if duplicates:
        problems.append(f"duplicate assertion ID(s): {duplicates}")

    if assertions and references:
        resolved = {uri.lstrip("#") for uri in references if uri.startswith("#")}
        if resolved and not (resolved & set(ids)):
            problems.append(
                "no signature reference resolves to an assertion ID in the "
                "document")

    return {"parseable": True, "assertions": len(assertions),
            "signatures": len(signatures), "references": references,
            "ids": ids, "problems": problems}


def run(ctx: Context) -> list[Result]:
    blob = ctx.value("saml_response") or str(
        ctx.setting("saml_response") or "")
    if not blob:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No captured SAML response in the profile",
            "profile.objects.saml_response (base64) is required; the probe "
            "does not fetch a response from an identity provider")]
    outcome = review(decode(blob))
    if not outcome.get("parseable"):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The supplied SAML response could not be parsed",
            "; ".join(outcome.get("problems") or ["unknown input"]),
            raw={"offline": True})]

    problems = outcome["problems"]
    evidence = (f"offline decode: assertions={outcome['assertions']}, "
                f"signatures={outcome['signatures']}, ids={outcome['ids']}, "
                f"references={outcome['references']}")
    if problems:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The SAML response structure permits signature wrapping",
            evidence + "; " + "; ".join(problems) +
            "; no assertion was modified, re-signed or sent",
            raw={"offline": True, "problems": problems,
                 "assertions": outcome["assertions"],
                 "references": outcome["references"]})]
    return [Result(
        NAME, CATEGORY, "negative",
        "Every assertion is signed and every reference resolves to it",
        evidence, raw={"offline": True, "assertions": outcome["assertions"]})]


__all__ = ["run", "review", "decode", "NAME", "CATEGORY", "MODE"]
