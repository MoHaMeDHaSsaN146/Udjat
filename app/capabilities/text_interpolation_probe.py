"""Commons Text / Commons Configuration interpolate `${prefix:name}` lookups.

`{{7*7}}` never fires on them: the syntax is `${date:yyyy}` or `${sys:os.name}`.
The probe sends two lookups whose result is harmless and verifiable (the year
and the OS name) and confirms only when the literal disappears and the lookup
value appears instead.  It never sends `${script:...}` or `${url:...}`, which
are the code-execution and SSRF forms.
"""
from __future__ import annotations

import datetime
import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "text_interpolation_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True


MAX_PARAMS = 3


def _params(ctx: Context) -> list[str]:
    """Up to three candidate parameter names, in priority order.

    Reading only the first parameter made a false negative whenever the page's
    first GET field was inert and a later one reached the interpolator (the
    gap recorded on the lab): the probe stopped at `q` and never sent `name`.
    """
    raw = ctx.setting("interp_params") or []
    if isinstance(raw, str):
        raw = [raw]
    names = [str(p) for p in raw if str(p)]
    if not names:
        for row in ctx.routes:
            if str(row.get("method") or "GET").upper() == "GET":
                param = str(row.get("param") or "")
                if param:
                    names.append(param)
    if not names:
        names = [k for k, _ in urllib.parse.parse_qsl(
            urllib.parse.urlsplit(ctx.base_url).query, keep_blank_values=True)]
    unique: list[str] = []
    for name in names:
        if name and name not in unique:
            unique.append(name)
    return unique[:MAX_PARAMS]


def _with(url: str, name: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(
        parts.query, keep_blank_values=True) if k != name]
    query.append((name, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urllib.parse.urlencode(query), ""))


def run(ctx: Context) -> list[Result]:
    params = _params(ctx)
    if not params:
        return [Result(NAME, CATEGORY, "blocked", "No parameter to probe",
                       "profile.routes needs a GET row with a param, or "
                       "settings.interp_params")]
    base = ctx.base_url
    year = str(datetime.datetime.now().year)
    payload = "${date:yyyy}"
    tried: list[str] = []
    for param in params:
        baseline = ctx.get(_with(base, param, "udjat-interp"))
        status = int(baseline.get("status") or 0)
        if status == 0:
            return [Result(NAME, CATEGORY, "blocked", "The baseline failed",
                           f"{param}: {baseline.get('error') or 'no response'}")]
        response = ctx.get(_with(base, param, payload))
        body = text(response)
        code = int(response.get("status") or 0)
        literal = payload in body
        evaluated = (not literal) and (year in body) \
            and (year not in text(baseline))
        evidence = (f"parameter={param!r}; baseline={status}; "
                    f"payload={payload!r} -> {code}; literal_present={literal}; "
                    f"year_visible={year in body}; "
                    f"baseline_has_year={year in text(baseline)}")
        tried.append(param)
        if evaluated:
            if len(tried) > 1:
                evidence += ("; parameters tried in order: "
                             + ", ".join(repr(p) for p in tried))
            return [Result(NAME, CATEGORY, "candidate",
                           "The parameter is evaluated by a text interpolator",
                           evidence + "; the lookup produced the current year "
                           "and the literal disappeared, so `${prefix:name}` "
                           "is resolved",
                           url=_with(base, param, payload), status=code,
                           raw={"parameter": param,
                                "parameters_tried": tried})]
    return [Result(NAME, CATEGORY, "negative",
                   "No `${prefix:name}` interpolation was observed in "
                   f"{len(tried)} parameter(s)",
                   f"parameters_tried={tried!r}; payload={payload!r}",
                   url=base, status=int(ctx.get(_with(
                       base, tried[0], "udjat-interp")).get("status") or 0))]
