"""Does a malformed request buy the caller a stack trace?

A generic error is a message and a correlation id.  A verbose one names a
file path, a SQL fragment, a framework frame or a library version — and that is
what turns a blind endpoint into a map.  The probe sends the same route three
malformed shapes (a non-numeric value, a negative page, an oversized value) and
reads the bodies for markers that only a trace produces.

* two or more distinct markers in one response -> ``confirmed``;
* exactly one marker -> ``candidate`` (a single word can be a coincidence);
* no marker, or the same generic body for every shape -> ``negative``.

GET only, at most four requests (one baseline, three malformed).
"""
from __future__ import annotations

from app.capabilities.base import Context, Result, text

NAME = "verbose_error_probe"
CATEGORY = "INFO"
MODE = "probe"

MARKERS = (
    "traceback (most recent call last)",
    "at java.",
    "at org.springframework",
    "system.nullreferenceexception",
    "you have an error in your sql syntax",
    "warning: mysql",
    "org.hibernate",
    "django.core.exceptions",
    "/var/www/",
    "/srv/app/",
    "valueerror:",
    ".php on line",
    "stack trace:",
    "at microsoft.entityframeworkcore",
    "syntax error at or near",
)


def _shapes(base: str, param: str) -> list[str]:
    separator = "&" if "?" in base else "?"
    return [
        f"{base}{separator}{param}=udjat-non-numeric",
        f"{base}{separator}{param}=-1",
        f"{base}{separator}{param}=" + "9" * 400,
    ]


def run(ctx: Context) -> list[Result]:
    routes = ctx.profile.get("routes") or {}
    path = str(routes.get("verbose_error") or "")
    if not path:
        for row in ctx.routes:
            if str(row.get("method") or "GET").upper() == "GET":
                candidate = str(row.get("path") or row.get("route") or "")
                if candidate and "{" not in candidate:
                    path = candidate
                    break
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No GET route is available to provoke an error",
            "profile.routes.verbose_error or one discovered GET route is required")]
    param = ctx.field("param", "id")
    base = ctx.url(path)
    baseline = ctx.get(base)
    baseline_body = text(baseline)
    seen: list[str] = []
    for probe_url in _shapes(base, param):
        response = ctx.get(probe_url)
        status = int(response.get("status") or 0)
        body = text(response).lower()
        hits = [marker for marker in MARKERS if marker in body]
        seen.append(f"{probe_url.rsplit('=', 1)[-1][:12]}={status}/{len(hits)}")
        if not hits:
            continue
        if body == baseline_body.lower():
            continue
        evidence = (f"{path}: status={status}, markers={hits[:3]}, "
                    f"baseline_markers="
                    f"{[m for m in MARKERS if m in baseline_body.lower()]}, "
                    f"bytes={len(body)}")
        if len(hits) >= 2:
            return [Result(
                NAME, CATEGORY, "confirmed",
                "A malformed request returns a stack trace",
                evidence + "; the body names internals that a generic error "
                "never carries",
                url=probe_url, status=status, raw={"markers": hits})]
        return [Result(
            NAME, CATEGORY, "candidate",
            "A malformed request returns a single trace-like marker",
            evidence + "; one marker can be a coincidence, two or more cannot",
            url=probe_url, status=status, raw={"markers": hits})]
    return [Result(
        NAME, CATEGORY, "negative",
        "Every malformed shape returned a generic error",
        f"{path}: " + "; ".join(seen) + f"; baseline={int(baseline.get('status') or 0)}",
        url=base)]
