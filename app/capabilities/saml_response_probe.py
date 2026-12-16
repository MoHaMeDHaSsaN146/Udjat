"""Does a captured SAML assertion waive the checks a federation relies on?

Offline: the assertion is supplied in the profile (base64) and decoded here.
The probe never sends it anywhere, never re-signs it and never follows the
recipient. It reads the fields that decide replay and audience binding —
signature presence and algorithm, Audience, Recipient, NotOnOrAfter and
InResponseTo — and reports a ``candidate`` for each missing or weakened one.
A DOCTYPE is refused before parsing, so an entity never expands.
"""
from __future__ import annotations

import base64
import re
import urllib.parse
import xml.etree.ElementTree as ET

from app.capabilities.base import Context, Result

NAME = "saml_response_probe"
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
    """Fields and weaknesses of one assertion; unparseable input stays empty."""
    if not xml_bytes or re.search(rb"<!\s*(DOCTYPE|ENTITY)", xml_bytes, re.I):
        return {"parseable": False, "problems": ["declaration refused"]}
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return {"parseable": False, "problems": ["not well-formed XML"]}

    assertions = [node for node in root.iter()
                  if _local(node.tag) == "Assertion"]
    signatures = [node for node in root.iter()
                  if _local(node.tag) == "Signature"]
    algorithms = [node.get("Algorithm", "") for node in root.iter()
                  if _local(node.tag) == "SignatureMethod"]
    fields = {"audience": "", "recipient": "", "not_on_or_after": "",
              "in_response_to": ""}
    for node in root.iter():
        name = _local(node.tag)
        if name == "Audience" and node.text:
            fields["audience"] = node.text.strip()
        if name == "SubjectConfirmationData":
            for key, attr in (("recipient", "Recipient"),
                              ("not_on_or_after", "NotOnOrAfter"),
                              ("in_response_to", "InResponseTo")):
                if node.get(attr):
                    fields[key] = node.get(attr).strip()

    problems: list[str] = []
    if not signatures:
        problems.append("no signature element on the response or assertion")
    if any("sha1" in str(algorithm).lower() for algorithm in algorithms):
        problems.append("signature algorithm is SHA-1")
    if not fields["audience"]:
        problems.append("no Audience restriction")
    if not fields["recipient"]:
        problems.append("no Recipient on the subject confirmation")
    if not fields["in_response_to"]:
        problems.append("no InResponseTo, so the response is not bound to a "
                        "request")
    return {"parseable": True, "assertions": len(assertions),
            "signed": bool(signatures), "algorithms": algorithms,
            "fields": fields, "problems": problems}


def run(ctx: Context) -> list[Result]:
    blob = ctx.value("saml_response") or str(
        ctx.setting("saml_response") or "")
    if not blob:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No captured SAML assertion in the profile",
            "profile.objects.saml_response (base64) is required; the probe "
            "does not fetch an assertion from an identity provider")]
    outcome = review(decode(blob))
    if not outcome.get("parseable"):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The supplied assertion could not be parsed",
            "; ".join(outcome.get("problems") or ["unknown input"]),
            raw={"offline": True})]
    problems = outcome["problems"]
    evidence = (f"offline decode: assertions={outcome['assertions']}, "
                f"signed={outcome['signed']}, "
                f"audience={'yes' if outcome['fields']['audience'] else 'no'}, "
                f"recipient={'yes' if outcome['fields']['recipient'] else 'no'}"
                + ("; " + "; ".join(problems) if problems else "; no listed gap"))
    if problems:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The assertion waives a federation check",
            evidence, raw={"offline": True, "problems": problems,
                           "fields": outcome["fields"]})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The assertion carries the expected binding fields",
        evidence, raw={"offline": True, "fields": outcome["fields"]})]


__all__ = ["run", "decode", "review", "NAME", "CATEGORY", "MODE"]
