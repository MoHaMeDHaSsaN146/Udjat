"""Shared helpers for the Opencode pilot checks (confirmation-only).

Each pilot module mirrors the app.checks.CheckResult convention without
touching checks.py: lazy-import the module (detection_probes style) so the
budgeted/scoped transport and the audit runner stay the single HTTP spine.
Verdicts are the four-value Literal in checks.Verdict. No pilot module is
wired into CHECK_FUNCS — merging is a later, deliberate operator step.
"""
from __future__ import annotations

from dataclasses import replace


def _c():
    from app import checks
    return checks


def checked_url(url: str, project, finding_host: str):
    """Scope-gate a URL. Returns (host, None) or (None, CheckResult-error)."""
    c = _c()
    try:
        return c._checked_host(url, project, finding_host), None
    except PermissionError as exc:
        return None, c.CheckResult("error", f"scope refusal: {exc}", "",
                                   finding_host, c._now())
    except ValueError as exc:
        return None, c.CheckResult("error", f"bad URL: {exc}", "",
                                   finding_host, c._now())


def result(finding: dict, verdict: str, summary: str, exchanges,
           evidence: str = ""):
    """CheckResult with the tail exchange's request line + excerpt attached."""
    c = _c()
    tail = exchanges[-1] if exchanges else None
    return replace(
        c.CheckResult(verdict, summary, evidence, finding["hostname"],
                      c._now()),
        request_line=tail.request_line if tail else "",
        response_excerpt=tail.response_excerpt if tail else "")


def gate_unavailable(code: int) -> bool:
    """Login/redirect/rate-limit/5xx cannot prove a negative."""
    return code in (401, 403, 429) or code >= 500 or 300 <= code < 400
