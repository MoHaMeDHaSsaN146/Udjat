"""Pilot: Dockerfile served from the web root.

ONE request (GET <base>/Dockerfile). Confirmed when the response is
HTTP 200, the first non-empty line is a FROM instruction, and the body
contains at least one further build instruction (RUN, COPY, ADD,
WORKDIR, EXPOSE, ENV, ARG). Soft-404 200s are not_found; 401/403
access-controlled; 404/410 absent; redirects and 5xx/429 inconclusive.
Instruction contents are never quoted — instruction verbs only.
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

_INSTRUCTION_RE = re.compile(
    r"(?im)^\s*(RUN|COPY|ADD|WORKDIR|EXPOSE|ENV|ARG|CMD|ENTRYPOINT)\b")


def check_dockerfile_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/Dockerfile"
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code, _hdrs, body = c._http("GET", url, follow_redirects=False,
                                    capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    lines = (body or "").splitlines()
    first = next((ln.strip() for ln in lines if ln.strip()), "")
    from_line = first.upper().startswith("FROM ")
    instructions = len(_INSTRUCTION_RE.findall(body or ""))
    evidence = (f"url={url}; status={code}; first_line_from="
                f"{'yes' if from_line else 'no'}; instructions="
                f"{instructions}; instruction contents not quoted")
    if code == 200 and from_line and instructions:
        return result(finding, "confirmed",
                      "Dockerfile served: FROM first line plus "
                      f"{instructions} further build instruction(s); "
                      "contents not read further",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without Dockerfile structure — soft-404 "
                      "or unrelated text",
                      exchanges, evidence)
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — path access-controlled", exchanges,
                      evidence)
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such path served", exchanges,
                      evidence)
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually", exchanges, evidence)
    return result(finding, "inconclusive",
                  f"HTTP {code}; failed probes are not evidence — rerun",
                  exchanges, evidence)
