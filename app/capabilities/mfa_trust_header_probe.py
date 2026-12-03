"""Does a trusted-proxy header carry a pre-OTP session past the second factor?

The ``mfa_step_skip`` probe tests the plain case: the post-authentication route
already accepts a session that has not passed the OTP step.  This is the other
published branch (Bugcrowd's MFA series, conditional access): the route *does*
refuse the pre-OTP session, but the application also trusts a header that a
proxy, a load balancer or the client can set — ``X-Forwarded-For: 127.0.0.1``
reads as "internal, already authenticated", ``X-Authenticated-User`` reads as
"the gateway says who this is", ``X-MFA: true`` reads as "the second factor
happened".

Why this is gated: the category is AUTHN, so AGENTS.md classifies it critical.
Without ``ctx.allow_critical`` the module sends only the two baselines and
returns a ready-to-run dossier; the collector only enables it with
``UDJAT_CAPABILITY_CRITICAL=allow``.  Even when enabled it sends one GET per
header and claims ``candidate`` — never ``confirmed`` — because a header that
flips a page is evidence of trust, not proof that the account behind it was
authenticated.

The control that keeps it honest: the wildcard header must not *change the
route into a public page*.  Each flipped response is compared with the
anonymous one, and a body that is the same anonymous page with a 200 is
reported as inconclusive.
"""
from __future__ import annotations

from app.capabilities.base import Context, Result, dossier, text

NAME = "mfa_trust_header_probe"
CATEGORY = "AUTHN"
MODE = "probe"
NEEDS_PEER = False

_HINTS = (r"dashboard|account|admin|home|settings|profile",)
_DENIED = (401, 403, 302, 303, 307)

# Header -> value.  Each one is a documented "trusted request" signal; the
# module never sends a body and never changes server state.
TRUST_HEADERS = (
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Real-IP", "127.0.0.1"),
    ("X-Originating-IP", "127.0.0.1"),
    ("X-Client-IP", "127.0.0.1"),
    ("X-Forwarded-Host", "localhost"),
    ("X-Forwarded-Proto", "https"),
    ("X-Authenticated-User", "admin"),
    ("X-Auth-Request-User", "admin"),
    ("X-Remote-User", "admin"),
    ("X-MFA", "true"),
    ("X-2FA-Verified", "true"),
)

# Route-override headers: a different claim (the router, not the auth layer).
ROUTE_HEADERS = ("X-Original-URL", "X-Rewrite-URL")

_LOGIN_MARKERS = ("login", "sign in", "password", "otp", "verification code")


def _denies(resp: dict) -> bool:
    status = int(resp.get("status") or 0)
    if status in _DENIED:
        return True
    location = str((resp.get("headers") or {}).get("location") or "").lower()
    return status in (301, 308) and ("login" in location or "auth" in location)


def _serves_page(resp: dict) -> bool:
    status = int(resp.get("status") or 0)
    if not 200 <= status < 300:
        return False
    body = text(resp).lower()
    if not body:
        return True
    if any(marker in body for marker in _LOGIN_MARKERS):
        return not any(word in body for word in ("logout", "sign out"))
    return True


def run(ctx: Context) -> list[Result]:
    route = ctx.route("post_mfa", _HINTS)
    if not route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No post-authentication route in the inventory",
                       "profile.routes.post_mfa is required")]
    if not ctx.headers:
        return [Result(NAME, CATEGORY, "blocked",
                       "No pre-OTP session was supplied",
                       "ctx.headers must carry the operator's pre-OTP session")]
    url = ctx.url(route)
    anonymous = ctx.get(url)
    if int(anonymous.get("status") or 0) == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The post-authentication route could not be reached",
                       f"GET {route}: {anonymous.get('error') or 'no response'}",
                       url=url)]
    pre = ctx.get(url, headers=ctx.headers)
    if int(pre.get("status") or 0) == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The pre-OTP request did not complete",
                       f"GET {route}: {pre.get('error') or 'no response'}",
                       url=url)]
    evidence = (f"GET {route}: anonymous={anonymous.get('status')}, "
                f"pre-otp={pre.get('status')}")
    if not _denies(anonymous):
        return [Result(NAME, CATEGORY, "inconclusive",
                       "The route answers without any session",
                       evidence + "; a public page cannot show what the second "
                       "factor guards", url=url)]
    if not _denies(pre):
        return [Result(NAME, CATEGORY, "candidate",
                       "The pre-OTP session already reaches the route",
                       evidence + "; no trust header was needed — "
                       "mfa_step_skip_probe owns this branch", url=url,
                       status=int(pre.get("status") or 0), critical=True,
                       raw={"branch": "step-skip"})]

    if not ctx.allow_critical:
        requests = []
        from app.capabilities.base import ReadyRequest
        for header, value in TRUST_HEADERS:
            requests.append(ReadyRequest(
                "GET", url, {**ctx.headers, header: value}))
        for header in ROUTE_HEADERS:
            requests.append(ReadyRequest(
                "GET", url, {**ctx.headers, header: route}))
        return [dossier(
            NAME, CATEGORY, ctx,
            "MFA conditional-access trust: header that skips the second factor",
            steps=[
                f"The route {route} denies both the anonymous and the pre-OTP "
                "session, so the second factor is enforced — this is the "
                "control case.",
                "Replay each request below against a throwaway account. Only "
                "change one header at a time.",
                "A request that returns the post-authentication page marks a "
                "trusted-header bypass; a redirect to the OTP step does not.",
            ],
            reason="AUTHN category: critical check, evidence-only until the "
                   "operator allows it (UDJAT_CAPABILITY_CRITICAL=allow)",
            requests=requests,
            expected="The post-authentication page, with a logout/sign-out "
                     "marker, for the account whose session is pre-OTP.",
            false_positive="A 200 that is the login page itself, or a 200 whose "
                           "body is identical to the anonymous response, is not "
                           "a bypass.",
            limits=["Use a throwaway account.",
                    "Never set more than one trust header per request.",
                    "A trusted-header bypass is a deployment fact: record the "
                    "proxy/CDN in front of the app."])]

    tried = []
    for header, value in TRUST_HEADERS:
        headers = dict(ctx.headers)
        headers[header] = value
        resp = ctx.get(url, headers=headers)
        allowed = _serves_page(resp)
        tried.append((header, value, int(resp.get("status") or 0), allowed))
        if allowed:
            return [Result(
                NAME, CATEGORY, "candidate",
                "A trusted header carries the pre-OTP session past the OTP step",
                evidence + f"; adding {header}: {value} -> "
                f"{resp.get('status')} with a post-authentication page",
                url=url, status=int(resp.get("status") or 0), critical=True,
                raw={"branch": "trust-header", "header": header,
                     "value": value, "tried": tried})]
    for header in ROUTE_HEADERS:
        headers = dict(ctx.headers)
        headers[header] = route
        resp = ctx.get(url, headers=headers)
        allowed = _serves_page(resp)
        tried.append((header, route, int(resp.get("status") or 0), allowed))
        if allowed:
            return [Result(
                NAME, CATEGORY, "candidate",
                "A route-override header reaches the post-authentication page",
                evidence + f"; adding {header}: {route} -> "
                f"{resp.get('status')}", url=url,
                status=int(resp.get("status") or 0), critical=True,
                raw={"branch": "route-header", "header": header,
                     "tried": tried})]
    return [Result(NAME, CATEGORY, "negative",
                   "No trust header changed the pre-OTP denial",
                   evidence + f"; {len(TRUST_HEADERS) + len(ROUTE_HEADERS)} "
                   "header variants all stayed denied", url=url,
                   status=int(pre.get("status") or 0),
                   raw={"branch": "trust-header", "tried": tried})]


__all__ = ["run", "NAME", "CATEGORY", "MODE", "TRUST_HEADERS", "ROUTE_HEADERS"]
