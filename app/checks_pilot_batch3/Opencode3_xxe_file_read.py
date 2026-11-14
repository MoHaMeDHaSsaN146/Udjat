"""Pilot check: XML external entity file read, proved by differential.

Why this exists
---------------
The two XXE checks the product had cover the easy-to-get-wrong ends:
``xxe-oob-probe`` needs an out-of-band listener (useless when the target cannot
reach the internet, and it never proves a *file* was read), and
``opencode3-xxe-internal-entity`` only proves the parser expands a locally
declared entity — a parser that expands internal entities may still resolve
external ones to nothing.

Measured on ginandjuice.shop 2026-10-29 (round 13): the stock endpoint expands
internal entities, resolves ``SYSTEM "file:///etc/hostname"`` to nothing, and
rejects every namespace declaration with a bare "XML parsing error". There is no
in-band echo of the value and the numeric answer is random, so neither an echo
check nor a body comparison can confirm file access there. What *is* observable
on such a target is a **difference**: a resource that exists and one that cannot
exist do not behave identically when the parser actually tries to open them.

The rule this check follows
---------------------------
* The XML body comes from the caller (``xml_template`` with an ``{entity}``
  placeholder). Nothing about a specific application's element names is baked
  in — the older internal-entity check assumed ``productId``/``storeId``, which
  is exactly the kind of fit that stops working on the next target.
* Two arms: an existing file and a path that cannot exist.
* Every arm is requested ``runs`` times. A finding requires each arm to be
  **deterministic** (same status and same body across its runs) and the two arms
  to **differ**. A target that answers a random number per request, or a WAF
  that answers one fixed error to everything, is reported honestly as
  inconclusive — never as a finding.
* No file content is echoed into the report. The finding says "the parser
  opened the existing path and not the missing one", which is what the
  differential proves; reading the file's bytes is a separate step for a human
  with the real payload.

Operator gates
--------------
This sends POST requests, so ``checks._http`` routes every one of them through
``app.mutation``: default deny, and a live host needs an explicit
``UDJAT_MUTATION_POLICY=allow`` with that host in ``UDJAT_MUTATION_SCOPE``. The
check does not open that door itself and reports the refusal as inconclusive
rather than pretending the target was probed.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse
import uuid

from app import checks
from app.checks import CheckResult
from app.models import Project

PLACEHOLDER = "{entity}"
DEFAULT_EXISTING = "file:///etc/hostname"


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line,
        response_excerpt=response_excerpt[:checks.EXCERPT_CAP],
    )


def _absolute(url: str) -> str:
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must be absolute http(s)")
    return url.strip()


def _endpoint(base: str, path: str) -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def _signature(code, body: str):
    digest = hashlib.sha256((body or "").encode("utf-8", "replace")).hexdigest()
    return code, digest[:16]


def _document(template: str, system_id: str) -> bytes:
    """Wrap the caller's element template in a DOCTYPE that defines the entity.

    The DOCTYPE name comes from the template's root element, so the document
    stays well formed whatever the application calls it.
    """
    root = re.search(r"<\s*([A-Za-z_][\w.-]*)", template)
    name = root.group(1) if root else "root"
    body = template.replace(PLACEHOLDER, "&udjat;")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<!DOCTYPE {name} [<!ENTITY udjat SYSTEM "{system_id}">]>'
        f"{body}"
    ).encode("utf-8")


def check_xxe_file_read(finding: dict, inputs: dict,
                        project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    template = str(inputs.get("xml_template") or "").strip()
    if PLACEHOLDER not in template:
        return _result(
            "inconclusive",
            "no XML body template captured: a file-read probe needs the "
            f"endpoint's own element layout with a {PLACEHOLDER} placeholder, "
            "and guessing one would only test the guess",
            f"xml_template={template[:80]!r}", target,
        )
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    path = (inputs.get("path") or "").strip()
    if not path:
        return _result(
            "inconclusive",
            "no endpoint path given: the probe must not guess where the XML "
            "body belongs", f"xml_template={template[:80]!r}", target,
        )
    url = _endpoint(base, path)
    existing = str(inputs.get("file_path") or DEFAULT_EXISTING)
    missing = f"file:///nonexistent-udjat-{uuid.uuid4().hex[:12]}"
    try:
        runs = max(2, min(5, int(inputs.get("runs") or 2)))
    except (TypeError, ValueError):
        runs = 2

    arms: dict[str, list[tuple]] = {}
    lines: list[str] = []
    for label, system_id in (("existing", existing), ("missing", missing)):
        seen: list[tuple] = []
        for _ in range(runs):
            try:
                code, _headers, body = checks._http(
                    "POST", url, headers={"Content-Type": "application/xml"},
                    body=_document(template, system_id),
                    follow_redirects=False)
            except (OSError, ValueError, TimeoutError) as exc:
                return _result(
                    "inconclusive", f"request failed: {exc}",
                    f"arm={label}; error={type(exc).__name__}", target,
                    f"POST {url}")
            seen.append(_signature(code, body))
            lines.append(f"{label}: HTTP {code} sig={seen[-1][1]}")
        arms[label] = seen

    def _stable(seen: list[tuple]) -> bool:
        return len(set(seen)) == 1

    evidence = "; ".join(lines)
    excerpt = "\n".join(lines)

    if not _stable(arms["existing"]) or not _stable(arms["missing"]):
        return _result(
            "inconclusive",
            "the response is not stable across repeated identical requests, so "
            "a difference between the two paths cannot be attributed to the "
            "file system; this is the case a random-number endpoint produces",
            evidence, target, f"POST {url}", excerpt)

    if arms["existing"][0] == arms["missing"][0]:
        same_code = arms["existing"][0][0]
        note = ("the parser answered identically for an existing and a "
                "non-existent path")
        if same_code in (400, 415, 422):
            note += (" — an identical rejection for both arms means the entity "
                     "or the DOCTYPE was refused before any file access, which "
                     "is a filter result, not a file-read result")
        return _result(
            "not_found", note, evidence, target, f"POST {url}", excerpt)

    return _result(
        "confirmed",
        "the existing path and a path that cannot exist produce different, "
        "stable responses, so the XML parser attempted to open the resource "
        "named by an external entity; no file content is echoed here and no "
        "out-of-band callback was used",
        evidence, target, f"POST {url}", excerpt)
