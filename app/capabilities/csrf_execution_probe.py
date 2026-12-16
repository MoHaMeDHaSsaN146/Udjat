"""Does a state-changing request from another origin actually succeed?

A form without a token is a *surface*; this probe asks the behavioural question.
It sends the configured state-changing request with a foreign ``Referer`` and
``Origin``, then sends the same request with the page's own origin as a control.
Three outcomes are distinguishable:

* foreign succeeds -> ``confirmed``: the endpoint accepted a cross-site request;
* foreign is rejected and the same-origin control succeeds -> ``negative``: an
  origin/referer check stands between the two;
* both are rejected -> ``negative``: a token or another guard rejected the
  request before the origin check mattered.

The profile describes the endpoint, never the detection rule::

    settings.csrf_execution = {
        "path": "/account/password",
        "method": "GET",                 # GET or POST (default POST)
        "params": {"password_new": "{marker}",
                    "password_conf": "{marker}",
                    "Change": "Change"},
        "success": ["password changed"], # required; the target's own phrase
        "foreign_referer": "https://udjat-csrf.invalid/",
        "foreign_referers": ["https://other.invalid/"],  # optional extras
        "referer_needles": ["canonical-name"],  # optional substring forgeries
        "control": true                  # send the same-origin control
    }

A server that compares the Referer with a substring instead of the exact
origin can be fooled by a foreign URL whose path contains the expected name;
`_foreign_referers()` adds that shape automatically from the target hostname
and from any `referer_needles` the profile declares.

The marker is a random throw-away value, never a real credential.  The module
is critical because the request changes account state, so it is gated: without
``ctx.allow_critical`` it returns a ready-to-run dossier and sends nothing.
The caller is responsible for restoring the account after an approved run; the
dossier says so explicitly.
"""
from __future__ import annotations

import urllib.parse
import uuid

from app.capabilities.base import (
    Context,
    ReadyRequest,
    Result,
    STATE_CHANGING,
    dossier,
    text,
)

NAME = "csrf_execution_probe"
CATEGORY = "AUTHN"
MODE = "gated"
CRITICAL = True

_FOREIGN = "https://udjat-csrf.invalid/"


def _spec(ctx: Context) -> dict:
    raw = ctx.setting("csrf_execution") or {}
    return raw if isinstance(raw, dict) else {}


def _method(spec: dict) -> str:
    return str(spec.get("method") or "POST").upper()


def _params(ctx: Context, spec: dict, marker: str) -> dict[str, str]:
    raw = spec.get("params") or {}
    if not isinstance(raw, dict):
        return {}
    return {str(key): str(value).replace("{marker}", marker)
            for key, value in raw.items()}


def _foreign_referers(spec: dict, page: str) -> list[str]:
    """Foreign origins to try, including a generic substring-check forgery.

    A Referer check that uses ``strpos``/``stripos`` instead of an exact
    origin comparison accepts any foreign URL that merely contains the
    expected server name somewhere in its path.  The generated variant puts
    the target hostname in a foreign URL's path; a profile can add the
    server's canonical name via ``referer_needles`` when it differs from the
    hostname the client used (for example, a bind address).
    """
    raw = spec.get("foreign_referers") or []
    if isinstance(raw, str):
        raw = [raw]
    referers = [str(spec.get("foreign_referer") or _FOREIGN)]
    referers.extend(str(item) for item in raw if str(item).strip())
    host = urllib.parse.urlsplit(page).hostname or ""
    needles = ([host] if host else []) + list(spec.get("referer_needles") or [])
    for needle in needles:
        if str(needle).strip():
            referers.append("https://udjat-csrf.invalid/" +
                            urllib.parse.quote(str(needle).strip()) + "/")
    return list(dict.fromkeys(referers))


def _markers(ctx: Context, spec: dict) -> list[str]:
    raw = spec.get("success") or ctx.setting("csrf_success") or []
    if isinstance(raw, str):
        raw = [raw]
    return [str(item).lower() for item in raw if str(item).strip()]


def _send(ctx: Context, url: str, method: str, params: dict[str, str],
          referer: str) -> dict:
    headers = {**ctx.headers, "Referer": referer}
    if method == "GET":
        parts = urllib.parse.urlsplit(url)
        query = urllib.parse.urlencode(list(params.items()))
        target = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, query, parts.fragment))
        return ctx.get(target, headers=headers)
    headers["Origin"] = urllib.parse.urlunsplit(
        (urllib.parse.urlsplit(referer).scheme,
         urllib.parse.urlsplit(referer).netloc, "", "", ""))
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    return ctx.send("POST", url, body=urllib.parse.urlencode(params).encode(),
                    headers=headers, intent=STATE_CHANGING)


def _url_with_params(url: str, method: str, params: dict[str, str]) -> str:
    if method != "GET":
        return url
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path,
         urllib.parse.urlencode(list(params.items())), parts.fragment))


def _curl_request(ctx: Context, url: str, method: str,
                  params: dict[str, str], referer: str) -> ReadyRequest:
    headers = {"Referer": referer}
    if method != "GET":
        headers["Origin"] = _FOREIGN
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    return ReadyRequest(
        method, _url_with_params(url, method, params), headers=headers,
        body=None if method == "GET" else urllib.parse.urlencode(params))


def _short(body: str) -> str:
    return " ".join(body.split())[:180]


def _control_referer(spec: dict, page: str) -> str:
    """The same-origin control's Referer, when the target's own name differs.

    A server may compare ``HTTP_REFERER`` with its canonical ``SERVER_NAME``
    rather than with the Host the client used.  ``settings.csrf_execution.
    control_referer`` lets the profile name that origin; without it the page
    URL is the honest same-origin control.
    """
    value = str(spec.get("control_referer") or "").strip()
    return value or page


def run(ctx: Context) -> list[Result]:
    spec = _spec(ctx)
    path = str(spec.get("path") or ctx.route("csrf") or "")
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No state-changing endpoint is configured",
            "settings.csrf_execution.path is required; the probe does not "
            "guess an action from a form it has not read", url="")]
    page = ctx.url(path)
    method = _method(spec)
    marker = "Udjat" + uuid.uuid4().hex[:12]
    params = _params(ctx, spec, marker)
    if not params:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No form parameters are configured for the CSRF request",
            "settings.csrf_execution.params must name the state-changing "
            "fields; the marker replaces {marker}", url=page)]
    success = _markers(ctx, spec)
    if not success:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The target's success phrase is not configured",
            "settings.csrf_execution.success must name the page text that "
            "only appears after the state change; without it a status code "
            "cannot distinguish success from a rejected request", url=page)]
    foreign_referers = _foreign_referers(spec, page)
    control_referer = _control_referer(spec, page)

    if not ctx.allow_critical:
        return [dossier(
            NAME, CATEGORY, ctx,
            "A cross-site request changes account state",
            [
                "send the request with a foreign Referer and Origin",
                "send the same request with the page's own origin as control",
                "confirm the success phrase appears only for the accepted request",
                "restore the account state after the test",
            ],
            "the request changes account state (password or equivalent), which "
            "is critical; explicit operator approval is required before it is sent",
            requests=[_curl_request(ctx, page, method, params,
                                    foreign_referers[0])],
            expected=("The target's success phrase appears for the foreign-origin "
                      "request; the same-origin control also succeeds."),
            false_positive=("A success phrase that is already in the baseline "
                            "page, or a generic 'OK' with no state change, is not "
                            "a confirmation. The control proves the endpoint works."),
            limits=[
                "The marker is a random throw-away value, not a real credential.",
                "The account state must be restored after the test.",
                "Use a disposable test account; do not point this at production data.",
            ])]

    baseline = ctx.get(page, headers=ctx.headers)
    baseline_status = int(baseline.get("status") or 0)
    if baseline_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The state-changing page could not be fetched",
            f"GET {page}: {baseline.get('error') or 'no response'}", url=page)]
    baseline_text = text(baseline).lower()
    if any(item in baseline_text for item in success):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The success phrase is already present before the request",
            f"GET {page}: status={baseline_status}; the phrase is in the "
            "baseline, so it cannot prove a state change", url=page,
            status=baseline_status)]

    attempts: list[dict] = []
    foreign_status = 0
    foreign_text = ""
    accepted_referer = ""
    matched = ""
    for foreign_referer in foreign_referers:
        foreign = _send(ctx, page, method, params, foreign_referer)
        status = int(foreign.get("status") or 0)
        body = text(foreign).lower()
        hit = next((item for item in success if item in body), "")
        attempts.append({"referer": foreign_referer, "status": status,
                         "success": bool(hit)})
        foreign_status = status
        foreign_text = body
        if hit:
            accepted_referer = foreign_referer
            matched = hit
            break

    if foreign_status == 0 and not accepted_referer:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The cross-origin request could not be sent",
            f"{method} {page}: tried {len(attempts)} foreign Referers; "
            f"last error={foreign.get('error') or 'no response'}",
            url=page)]

    accepted = bool(matched)
    if accepted:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "A cross-site request changed account state",
            f"{method} {page} with Referer={accepted_referer!r}: "
            f"status={foreign_status}; the target's success phrase "
            f"{matched!r} appeared after the request and was absent from the "
            f"baseline; {len(attempts)} foreign Referer(s) tried; no token "
            f"or origin check rejected the foreign request "
            f"({_short(foreign_text)!r})", url=page, status=foreign_status,
            critical=True,
            raw={"method": method, "parameter_names": sorted(params),
                 "foreign_referer": accepted_referer,
                 "foreign_referers": attempts, "control": False,
                 "matched_phrase": matched})]

    if not spec.get("control", True):
        return [Result(
            NAME, CATEGORY, "negative",
            "The foreign-origin request did not reach the success phrase",
            f"{method} {page}: status={foreign_status}; no control was "
            "requested, so a broken endpoint cannot be distinguished from a "
            "rejected cross-site request", url=page, status=foreign_status,
            critical=True,
            raw={"method": method, "parameter_names": sorted(params),
                 "control": False})]

    control = _send(ctx, page, method, params, control_referer)
    control_status = int(control.get("status") or 0)
    control_text = text(control).lower()
    control_matched = next((item for item in success if item in control_text), "")
    control_accepted = bool(control_matched)
    evidence = (f"{method} {page}: foreign_status={foreign_status}, "
                f"control_status={control_status}, "
                f"foreign_success={accepted}, control_success="
                f"{control_accepted}; control_referer={control_referer!r}")
    if control_accepted:
        return [Result(
            NAME, CATEGORY, "negative",
            "The endpoint rejects a foreign origin and accepts its own",
            evidence + "; the same request succeeds with the page's own "
            "Referer, so an origin/referer check is the guard",
            url=page, status=control_status, critical=True,
            raw={"method": method, "parameter_names": sorted(params),
                 "foreign_referers": attempts, "control": True})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The endpoint rejected both the foreign and same-origin requests",
        evidence + f"; foreign_body={_short(foreign_text)!r}, "
        f"control_body={_short(control_text)!r}; a token or another guard "
        "rejected the request before the origin check",
        url=page, status=control_status, critical=True,
        raw={"method": method, "parameter_names": sorted(params),
             "control": True})]


__all__ = ["run", "NAME", "CATEGORY", "MODE", "CRITICAL"]
