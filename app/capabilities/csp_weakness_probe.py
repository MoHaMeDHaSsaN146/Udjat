"""Does the page's Content-Security-Policy actually stop script injection?

Presence of a CSP header is measured elsewhere; this probe reads the policy and
reports the directives that make it bypassable.  The shapes are the Academy's
own taxonomy, not guesses:

* ``'unsafe-inline'`` without a nonce or hash — inline script runs;
* ``'unsafe-eval'`` — string evaluation runs;
* a wildcard, ``http:``, ``https:`` or ``data:`` in the script policy — any
  host the policy trusts can serve a JSONP endpoint or an open redirect, which
  is the classic allowlist bypass;
* ``'strict-dynamic'`` without a nonce or hash — modern browsers ignore the
  whole allowlist and the directive grants nothing;
* a nonce/hash policy with no ``base-uri`` — an injected ``<base>`` changes
  every relative script URL (the base-tag bypass).

A policy that is absent is not reported here: an absent header is not a
bypass, and the transport-hygiene check already reports it.  ``Report-Only``
is recorded as unenforced and never counted as protection.

One GET, no body stored; the evidence names directives, never origins.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "csp_weakness_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_NONCE = re.compile(r"'nonce-[A-Za-z0-9+/=_-]+'")
_HASH = re.compile(r"'sha(?:256|384|512)-[A-Za-z0-9+/=_-]+'")
_BROAD = ("*", "http:", "https:", "data:")


def _page(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("csp")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path:
            return path
    return "/"


def _directives(policy: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        out[tokens[0].lower()] = [token.strip() for token in tokens[1:]]
    return out


def _script_policy(directives: dict[str, list[str]]) -> tuple[str, list[str]]:
    for key in ("script-src-elem", "script-src", "default-src"):
        if key in directives:
            return key, directives[key]
    return "", []


def run(ctx: Context) -> list[Result]:
    page = _page(ctx)
    url = ctx.url(page)
    response = ctx.get(url, headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The page could not be fetched",
            f"{page}: {response.get('error') or 'no response'}", url=url)]
    if not 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page answered without a document to inspect",
            f"{page}: status={status}", url=url, status=status)]

    headers = {str(k).lower(): str(v) for k, v in
               (response.get("headers") or {}).items()}
    policy = headers.get("content-security-policy", "").strip()
    report_only = headers.get("content-security-policy-report-only", "").strip()
    if not policy:
        note = ("; a Report-Only policy exists but is not enforced"
                if report_only else "")
        return [Result(
            NAME, CATEGORY, "negative",
            "There is no enforced Content-Security-Policy to bypass",
            f"{page}: status={status}; content-security-policy absent{note}",
            url=url, status=status)]

    directives = _directives(policy)
    source, tokens = _script_policy(directives)
    lowered = [token.lower() for token in tokens]
    has_nonce = any(_NONCE.search(token) for token in tokens) or \
        any(_HASH.search(token) for token in tokens)
    weaknesses: list[str] = []
    if source and "'unsafe-inline'" in lowered and not has_nonce:
        weaknesses.append(f"{source} allows 'unsafe-inline'")
    if source and "'unsafe-eval'" in lowered:
        weaknesses.append(f"{source} allows 'unsafe-eval'")
    broad = [token for token in lowered if token in _BROAD]
    if source and broad and not has_nonce:
        weaknesses.append(f"{source} trusts {', '.join(broad)}")
    if source and "'strict-dynamic'" in lowered and not has_nonce:
        weaknesses.append("'strict-dynamic' without a nonce/hash is ignored, "
                          "so the allowlist is the policy that runs")
    if source and has_nonce and "base-uri" not in directives:
        weaknesses.append("a nonce/hash policy has no base-uri, so an injected "
                          "<base> can repoint relative scripts")

    evidence = (f"{page}: status={status}; directives={len(directives)}; "
                f"script_policy={source or '-'}; "
                f"nonce_or_hash={bool(has_nonce)}; "
                f"report_only={'yes' if report_only else 'no'}")
    if not source:
        return [Result(
            NAME, CATEGORY, "negative",
            "The policy does not set a script or default source",
            evidence + "; script loading is unrestricted, which the transport "
            "check reports as a missing policy, not as a bypass",
            url=url, status=status)]
    if not weaknesses:
        return [Result(
            NAME, CATEGORY, "negative",
            "The script policy has no known bypass shape",
            evidence, url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "candidate",
        "The CSP has a directive that does not stop script injection",
        evidence + "; " + "; ".join(weaknesses), url=url, status=status,
        raw={"script_policy": source, "weaknesses": weaknesses,
             "nonce_or_hash": bool(has_nonce)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
