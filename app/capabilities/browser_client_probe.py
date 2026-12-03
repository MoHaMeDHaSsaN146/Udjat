"""Client-side classes that only a browser can prove.

Four sub-types share one browser layer because they answer the same question
from different angles: did attacker-controlled data reach an *executable* sink
in the page, not merely the markup?

* ``dom_xss`` — a URL parameter reached a markup/code sink and the canary ran;
* ``reflected_xss`` — the server echoed the parameter and the browser ran the
  echoed handler (the response body must contain the token, so a client-side
  sink cannot be mistaken for a server reflection);
* ``prototype_pollution`` — a URL key wrote a per-run property to
  ``Object.prototype``, read back from a fresh object;
* ``postmessage`` — a listener accepted a message whose origin was a foreign
  host and executed its payload;
* ``dom_clobbering`` — injected markup became ``window[token]``, shadowing a
  named global.

Each detector gets its own page budget.  One shared budget would let the five
DOM-XSS payloads for the first parameter consume every page before the other
three detectors ran, which reads as "no finding" when the truth is "never
observed".  A separate budget keeps each verdict attributable.

The module is opt-in: a scan that has not asked for browser verification must
not pay for a Chromium launch on every target.  Enable it with
``settings.browser_verify: true`` in the target profile.  When Playwright is
absent the module reports ``blocked`` with the interpreter's own error, never a
guess about the environment.
"""
from __future__ import annotations

import importlib.util
from urllib.parse import parse_qsl, urlsplit

from app.capabilities.base import Context, Result

NAME = "browser_client_probe"
CATEGORY = "CLIENT"
MODE = "probe"

_DETECTORS = ("dom_xss", "reflected_xss", "prototype_pollution", "postmessage",
              "dom_clobbering")

#: Detectors that inject through an existing parameter.  The other two have a
#: surface even on a page with no query string: a message listener or a
#: client-side parser that merges query keys.
_NEEDS_PARAMS = {"dom_xss", "reflected_xss", "dom_clobbering"}

_TITLES = {
    "dom_xss": "DOM XSS: a URL parameter reached an executable sink and ran",
    "reflected_xss": (
        "Reflected XSS: the server echoed the parameter and the browser ran it"),
    "prototype_pollution": (
        "Client-side prototype pollution: a URL key wrote Object.prototype"),
    "postmessage": (
        "postMessage: a foreign-origin message reached an executable sink"),
    "dom_clobbering": (
        "DOM clobbering: injected markup shadowed a named global"),
}


def _playwright_error() -> str:
    """Return the real import failure, or an empty string when it is present."""
    if importlib.util.find_spec("playwright") is None:
        return "ModuleNotFoundError: No module named 'playwright'"
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except Exception as exc:  # a broken install is not the same as a missing one
        return f"{type(exc).__name__}: {exc}"
    return ""


def _enabled(ctx: Context) -> bool:
    value = ctx.setting("browser_verify", False)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _params(ctx: Context) -> list[str]:
    raw = ctx.setting("browser_params") or []
    if isinstance(raw, str):
        raw = [raw]
    params = [str(p) for p in raw if str(p)]
    if not params:
        for row in ctx.routes:
            method = str(row.get("method") or "GET").upper()
            if method == "GET" and row.get("param"):
                params.append(str(row["param"]))
    for name, _ in parse_qsl(urlsplit(ctx.base_url).query, keep_blank_values=True):
        params.append(name)
    return list(dict.fromkeys(params))[:2]


def _declared_routes(ctx: Context) -> list[tuple[str, tuple[str, ...]]]:
    """Routes the profile names explicitly, with optional per-route params.

    A target can keep its clickable DOM sinks on a page that is not linked from
    the root and is not in the discovered route table yet (a lab page reached
    by its menu is the common case).  ``browser_routes`` lets the profile name
    that page without pretending the crawler found it; the browser guard still
    limits every request to the profile host.
    """
    raw = ctx.setting("browser_routes") or []
    if isinstance(raw, str):
        raw = [raw]
    default = tuple(_params(ctx))
    out: list[tuple[str, tuple[str, ...]]] = []
    for item in raw:
        if isinstance(item, str):
            path, params = item, default
        elif isinstance(item, dict):
            path = str(item.get("path") or "")
            many = item.get("params")
            one = item.get("param")
            if isinstance(many, (list, tuple)):
                params = tuple(str(p) for p in many if str(p))
            elif one:
                params = (str(one),)
            else:
                params = default
        else:
            continue
        if path:
            out.append((ctx.url(path), params))
    return out


def _candidates(ctx: Context):
    from app.browser.detectors import Candidate

    params = tuple(_params(ctx))
    entries: list[tuple[str, tuple[str, ...]]] = [(ctx.base_url, params)]
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path:
            entries.append((ctx.url(path), params))
    entries.extend(_declared_routes(ctx))
    unique = list(dict.fromkeys(entries))[:3]
    return [Candidate(url=url, params=route_params, source="capability")
            for url, route_params in unique]


def _evidence(row: dict) -> str:
    parts = list(row.get("evidence") or [])
    parts.append(
        f"confidence={row.get('confidence', '-')}; "
        f"runs_ok={row.get('runs_ok', '-')}/{row.get('runs_total', '-')}"
    )
    if row.get("param"):
        parts.append(f"parameter={row['param']!r}")
    return "; ".join(str(p) for p in parts)


def _session(ctx: Context) -> tuple[list[dict[str, str]], dict[str, str]]:
    """Split the context's session into Playwright cookies and extra headers.

    A capability receives the operator's host-locked session as headers.  A
    cookie header has to reach the browser as cookies; sending it as an extra
    request header makes Playwright ignore it for the document request.  Other
    headers (Authorization, a custom token) stay headers.
    """
    headers = dict(ctx.headers or {})
    raw = ""
    for name in list(headers):
        if name.lower() == "cookie":
            raw = str(headers.pop(name) or "")
    cookies: list[dict[str, str]] = []
    for part in raw.split(";"):
        name, separator, value = part.strip().partition("=")
        if name and separator:
            cookies.append({"name": name, "value": value, "url": ctx.base_url})
    return cookies, headers


def _config(detector: str, netloc: str):
    from app.browser.config import load_config
    from app.browser.detectors import DETECTOR_NAMES

    overrides = [
        # DOM XSS emits five payload shapes per parameter; a six-page budget
        # stops before the last shapes are observed and reads as "blocked",
        # not as a negative.  The budget bounds work, it must not hide probes.
        "pacing.max_pages=16",
        "pacing.delay_ms=0",
        "pacing.max_rps=5",
        "runs.confirmations=1",
        "timeouts.settle_ms=1500",
        "logging.level=ERROR",
    ]
    for name in DETECTOR_NAMES:
        overrides.append(f"detectors.{name}={'true' if name == detector else 'false'}")
    return load_config(overrides=overrides, allow_hosts=[netloc])


def _map(detector: str, report: dict) -> list[Result]:
    results: list[Result] = []
    for row in report.get("findings") or []:
        verdict = "confirmed" if row.get("confidence") == "high" else "candidate"
        results.append(Result(
            NAME, CATEGORY, verdict,
            _TITLES.get(detector, f"{detector}: client-side sink executed"),
            _evidence(row),
            url=str(row.get("url") or ""),
            raw={**(row if isinstance(row, dict) else {}),
                 "detector": detector},
        ))

    for row in report.get("unconfirmed") or []:
        results.append(Result(
            NAME, CATEGORY, "candidate",
            f"{_TITLES.get(detector, detector)} (not reproduced in every run)",
            _evidence(row),
            url=str(row.get("url") or ""),
            raw={**(row if isinstance(row, dict) else {}),
                 "detector": detector},
        ))

    if report.get("stopped"):
        results.append(Result(
            NAME, CATEGORY, "blocked",
            f"{detector}: the browser run stopped before every probe was observed",
            str(report["stopped"])))

    seen_notes: set[str] = set()
    for note in report.get("notes") or []:
        if detector in seen_notes:
            continue
        seen_notes.add(detector)
        results.append(Result(
            NAME, CATEGORY, "inconclusive",
            f"{detector}: the browser observed the surface but proved no sink",
            f"{note.get('note')}; occurrences={note.get('count', 1)}; "
            f"url={note.get('url', '-')}",
            url=str(note.get("url") or ""),
            raw={**(note if isinstance(note, dict) else {}),
                 "detector": detector}))

    if not results:
        stats = report.get("stats") or {}
        results.append(Result(
            NAME, CATEGORY, "negative",
            f"{detector}: no sink executed for the tested pages and parameters",
            f"candidates={stats.get('candidates', 0)}; "
            f"probes={stats.get('probes', 0)}; pages={stats.get('pages', 0)}; "
            f"findings=0; notes=0; "
            f"blocked_requests={len(report.get('guard', {}).get('blocked', []))}",
            raw={"detector": detector, "stats": stats,
                 "guard": report.get("guard") or {}}))
    return results


def run(ctx: Context) -> list[Result]:
    if not _enabled(ctx):
        # Not an obstacle: this module is opt-in, so an unasked scan simply has
        # no browser result to report.
        return []

    parts = urlsplit(ctx.base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return [Result(
            NAME, CATEGORY, "blocked",
            "Browser verification needs an absolute http(s) base URL",
            f"base_url={ctx.base_url!r}")]

    missing = _playwright_error()
    if missing:
        return [Result(
            NAME, CATEGORY, "blocked",
            "Playwright is not available to this interpreter",
            f"{missing}; install playwright and its Chromium build on the "
            f"machine that runs the scan (the Kali lab has it)")]

    try:
        from app.browser.config import ConfigError
        from app.browser.guard import NetworkGuard
        from app.browser.runner import Runner
    except Exception as exc:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The browser layer could not be imported",
            f"{type(exc).__name__}: {exc}")]

    candidates = _candidates(ctx)
    has_params = bool(candidates and candidates[0].params)
    results: list[Result] = []
    for detector in _DETECTORS:
        if detector in _NEEDS_PARAMS and not has_params:
            results.append(Result(
                NAME, CATEGORY, "blocked",
                f"{detector}: no parameterized GET route to inject into",
                "settings.browser_params, a discovered route.param, or a query "
                "key on the base URL is required for this detector"))
            continue
        try:
            config = _config(detector, parts.netloc.lower())
            cookies, headers = _session(ctx)
            report = Runner(config, NetworkGuard(config),
                            cookies=cookies, headers=headers).run(candidates)
        except (ConfigError, OSError, ValueError) as exc:
            results.append(Result(
                NAME, CATEGORY, "blocked",
                f"{detector}: the browser verifier configuration was refused",
                f"{type(exc).__name__}: {exc}"))
            continue
        except Exception as exc:  # a browser crash is an obstacle with a reason
            results.append(Result(
                NAME, CATEGORY, "blocked",
                f"{detector}: the browser run could not start",
                f"{type(exc).__name__}: {exc}"))
            continue
        results.extend(_map(detector, report))
    return results
