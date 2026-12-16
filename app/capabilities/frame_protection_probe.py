"""Can another site put this page in a frame?

Clickjacking needs one thing: the page renders inside a frame the attacker
controls.  Two headers stop it — ``X-Frame-Options`` and the CSP
``frame-ancestors`` directive — and either is enough.  This probe reads one
HTML page and reports which one is present:

* neither header -> ``candidate`` (the page can be framed);
* ``X-Frame-Options: ALLOW-FROM`` (obsolete, ignored by every current browser)
  without ``frame-ancestors`` -> ``candidate``;
* either a DENY/SAMEORIGIN value or a ``frame-ancestors`` directive ->
  ``negative``.

GET only, one request.  The finding is the missing protection, not a working
overlay: a clickjacking proof needs a victim and a decoy page.
"""
from __future__ import annotations

from app.capabilities.base import Context, Result

NAME = "frame_protection_probe"
CATEGORY = "CONFIG"
MODE = "probe"
ANONYMOUS = True

_HINTS = (r"login|account|admin|settings|checkout|pay",)


def run(ctx: Context) -> list[Result]:
    path = (ctx.profile.get("routes") or {}).get("frame")
    if not path:
        path = ctx.route("frame", _HINTS) or "/"
    base = ctx.base_url.rstrip("/")
    if not base.endswith(str(path).rstrip("/")):
        base = ctx.url(path)
    response = ctx.get(base, headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page could not be read",
            f"GET {path}: {response.get('error') or 'no response'}", url=base)]
    if status >= 400:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The declared page does not exist",
            f"GET {path}: status={status}", url=base, status=status)]
    if "text/html" not in str((response.get("headers") or {}).get("content-type") or "text/html"):
        return [Result(
            NAME, CATEGORY, "negative",
            "The answer is not an HTML document",
            f"GET {path}: content-type is not text/html, so framing does not "
            "apply", url=base, status=status)]

    headers = {str(k).lower(): str(v) for k, v in (response.get("headers") or {}).items()}
    xfo = headers.get("x-frame-options", "").strip().lower()
    csp = headers.get("content-security-policy", "").lower()
    has_frame_ancestors = "frame-ancestors" in csp
    modern_xfo = xfo in ("deny", "sameorigin")
    legacy = xfo.startswith("allow-from")

    evidence = (f"GET {path}: status={status}; x-frame-options={xfo or 'absent'}; "
                f"frame-ancestors={'present' if has_frame_ancestors else 'absent'}")
    if modern_xfo or has_frame_ancestors:
        return [Result(
            NAME, CATEGORY, "negative",
            "The page declares a frame policy",
            evidence, url=base, status=status)]
    if legacy:
        return [Result(
            NAME, CATEGORY, "candidate",
            "Only the obsolete ALLOW-FROM form is present",
            evidence + "; no current browser enforces ALLOW-FROM, so the page "
            "is framable in practice", url=base, status=status,
            raw={"x_frame_options": xfo})]
    return [Result(
        NAME, CATEGORY, "candidate",
        "The page can be framed by another site",
        evidence + "; clickjacking needs a victim and a decoy page, so this is "
        "the precondition, not a working overlay", url=base, status=status,
        raw={"csp": bool(csp)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
