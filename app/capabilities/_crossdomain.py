"""One verdict for a cross-domain policy, shared by both entry points.

``/crossdomain.xml`` (Flash) and ``/clientaccesspolicy.xml`` (Silverlight) are
two names for the same standing permission: ``<allow-access-from domain="*"/>``
or ``<domain uri="*"/>`` lets any origin read this host's responses.

The transport stays with the caller -- the playbook check has a scope gate and
a login-gate helper, the capability has a request budget -- while this module
owns the request order and the judgement, so the two cannot drift apart.

* a known policy root (``cross-domain-policy`` or ``access-policy``) plus a
  wildcard grant -> ``confirmed``;
* a known root that names its origins, or carries no recognisable rule ->
  ``not_found`` (the file is served, but it does not open the host);
* a wildcard outside a known root, an unrecognisable document, or a gate ->
  ``inconclusive`` -- never a finding on a guess;
* neither file served -> ``not_found``;
* no response at all -> ``blocked``.

GET only, at most two requests (the second is a fallback), no body stored.
"""
from __future__ import annotations

import re

FILES = ("/crossdomain.xml", "/clientaccesspolicy.xml")

_FLASH_ROOT = "<cross-domain-policy"
_SILVERLIGHT_ROOT = "<access-policy"
_WILDCARD = re.compile(
    r"""allow-access-from[^>]*domain\s*=\s*["']\s*\*\s*["']""", re.I)
_ANY_DOMAIN = re.compile(
    r"""<domain[^>]*uri\s*=\s*["']\s*\*\s*["']""", re.I)
_ALLOW = re.compile(r"allow-access-from|<domain", re.I)


def judge(body: str) -> dict:
    """The verdict for one served policy body. Pure: no request, no state."""
    text = body or ""
    lower = text.lower()
    if _FLASH_ROOT in lower:
        root = "cross-domain-policy"
    elif _SILVERLIGHT_ROOT in lower:
        root = "access-policy"
    else:
        root = ""
    wildcard = bool(_WILDCARD.search(text) or _ANY_DOMAIN.search(text))
    rules = len(_ALLOW.findall(text))
    if root and wildcard:
        return {"verdict": "confirmed", "root": root, "wildcard": True,
                "allow_rules": rules,
                "reason": f"the {root} root grants a wildcard domain"}
    if root and rules:
        return {"verdict": "not_found", "root": root, "wildcard": False,
                "allow_rules": rules,
                "reason": "the policy names its allowed origins"}
    if root:
        return {"verdict": "not_found", "root": root, "wildcard": False,
                "allow_rules": rules,
                "reason": "the file is served but carries no recognisable "
                          "policy rule"}
    if not text.strip():
        return {"verdict": "not_found", "root": "", "wildcard": False,
                "allow_rules": rules,
                "reason": "the file is served but is empty"}
    if wildcard:
        return {"verdict": "inconclusive", "root": "", "wildcard": True,
                "allow_rules": rules,
                "reason": "a wildcard appears in a file whose root is not a "
                          "known policy element"}
    return {"verdict": "inconclusive", "root": "", "wildcard": False,
            "allow_rules": rules,
            "reason": "the file is served but is not a recognisable policy "
                      "document"}


def probe(fetch, base_url: str, gate=None) -> dict:
    """Try the two policy paths in order and judge the first document served.

    ``fetch(url) -> {"status", "headers", "body", "error"?}``.  ``gate(code,
    headers, body)`` is the caller's login/redirect-gate predicate; 404 and 403
    always fall through to the second path, as do transport failures of the
    first only when they are not the only answer.
    """
    tried: list[str] = []
    last: dict = {}
    for path in FILES:
        url = base_url.rstrip("/") + path
        response = fetch(url) or {}
        status = int(response.get("status") or 0)
        headers = response.get("headers") or {}
        body = response.get("body") or ""
        tried.append(f"{path}={status or 'error'}")
        if status == 0:
            return {"verdict": "blocked",
                    "title": "The policy file could not be reached",
                    "evidence": f"{path}: {response.get('error') or 'no response'} "
                                f"({'; '.join(tried)})",
                    "url": url, "status": 0, "path": path}
        if status in (404, 403):
            last = {"url": url, "status": status}
            continue
        if gate is not None and gate(status, headers, body):
            return {"verdict": "inconclusive",
                    "title": "The policy path answered with a login/redirect gate",
                    "evidence": f"{path}: status={status}; {', '.join(tried)}",
                    "url": url, "status": status, "path": path}
        if not 200 <= status < 300:
            return {"verdict": "inconclusive",
                    "title": "The policy path answered with a status that is "
                             "not a document",
                    "evidence": f"{path}: status={status}; {', '.join(tried)}",
                    "url": url, "status": status, "path": path}
        verdict = judge(body)
        evidence = (f"{path}: status={status}, bytes={len(body)}, "
                    f"root={verdict['root'] or 'unknown'}, "
                    f"wildcard={verdict['wildcard']}, "
                    f"allow_rules={verdict['allow_rules']}")
        return {"verdict": verdict["verdict"], "title": verdict["reason"],
                "evidence": evidence, "url": url, "status": status,
                "path": path, "root": verdict["root"],
                "wildcard": verdict["wildcard"],
                "allow_rules": verdict["allow_rules"]}
    return {"verdict": "not_found",
            "title": "No cross-domain policy file is served",
            "evidence": "; ".join(tried) or "no policy path answered",
            "url": last.get("url", ""), "status": int(last.get("status") or 0)}
