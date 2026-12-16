"""An HTML page without XCTO/CSP/Referrer-Policy trusts the browser too much.

Not a vulnerability on its own, but the missing headers are the precondition
for sniffing, framing and referrer leaks.  The probe reads one response and
reports the missing names; it never changes the request.  HSTS is only judged
over https, because a plain-http answer cannot carry it.
"""
from __future__ import annotations

from app.capabilities.base import Context, Result, text

NAME = "security_headers_probe"
CATEGORY = "CONFIG"
MODE = "probe"
ANONYMOUS = True

_REQUIRED = ("x-content-type-options", "referrer-policy", "content-security-policy")
# WSTG v5 06/12.  Only COOP gets a verdict: it is the header whose absence lets a
# page that opens a window be reverse-tabnabbed, and the trigger is visible in
# the body.  COEP/CORP/Permissions-Policy are reported as context, because most
# pages legitimately do not set them.
_POPUP = ("window.open(", 'target="_blank"', "target='_blank'")


def run(ctx: Context) -> list[Result]:
    response = ctx.get(ctx.base_url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be read",
                       f"{ctx.base_url}: {response.get('error') or 'no response'}")]
    headers = {str(k).lower(): str(v) for k, v in (response.get("headers") or {}).items()}
    body = text(response)[:2000].lower()
    if "<html" not in body and "text/html" not in headers.get("content-type", ""):
        return [Result(NAME, CATEGORY, "negative",
                       "The response is not an HTML document",
                       f"{ctx.base_url}: status={status}, "
                       f"content-type={headers.get('content-type', '-')}")]
    missing = [name for name in _REQUIRED if name not in headers]
    if ctx.base_url.startswith("https://") and "strict-transport-security" not in headers:
        missing.append("strict-transport-security")
    evidence = (f"{ctx.base_url}: status={status}; present="
                + (", ".join(sorted(set(headers) & set(_REQUIRED))) or "none")
                + f"; missing={', '.join(missing) or 'none'}")
    findings = [Result(NAME, CATEGORY, "negative",
                       "The page carries the hardening headers",
                       evidence, url=ctx.base_url, status=status)] if not missing else []
    if missing:
        findings = [Result(NAME, CATEGORY, "candidate",
                           "The page omits browser-hardening headers",
                           evidence + "; each missing header is a precondition "
                           "for sniffing, framing or a referrer leak, not a "
                           "finding by itself",
                           url=ctx.base_url, status=status,
                           raw={"missing": missing})]

    opens_window = next((marker for marker in _POPUP if marker in body), "")
    if opens_window and "cross-origin-opener-policy" not in headers:
        context_headers = [name for name in ("cross-origin-embedder-policy",
                                             "cross-origin-resource-policy",
                                             "permissions-policy")
                           if name not in headers]
        findings.append(Result(
            NAME, CATEGORY, "candidate",
            "A page that opens a window sends no Cross-Origin-Opener-Policy",
            evidence + f"; trigger={opens_window.strip()}; also_absent="
            f"{', '.join(context_headers) or 'none'} — without COOP the opened "
            "document keeps a window reference back to this one",
            url=ctx.base_url, status=status,
            raw={"trigger": opens_window.strip(),
                 "also_absent": context_headers}))
    return findings
