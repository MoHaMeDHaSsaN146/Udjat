"""Shared spec constructor for pilot batch 4."""
from __future__ import annotations

INFO = "https://portswigger.net/web-security/information-disclosure"
CONFIG = "https://portswigger.net/web-security"
CORS = "https://portswigger.net/web-security/cors"
ACCESS = "https://portswigger.net/web-security/access-control"
GRAPHQL = "https://portswigger.net/web-security/graphql"
API = "https://portswigger.net/web-security/api-testing"
CSRF = "https://portswigger.net/web-security/csrf"


def S(slug: str, title: str, category: str, severity: str, source: str,
      summary: str, tp: str, fp: str, keywords: list[str],
      confirm: dict, **kw) -> dict:
    mode = kw.pop("mode", "get")
    path = kw.pop("path", "/")
    if mode == "get":
        steps = [f"GET {path} with the configured headers or parameters.",
                 f"Confirm only when {tp}.",
                 "Stop after the marker check; do not exploit or extract data."]
        tool = "One bounded GET; status, headers, and fixed markers only."
    elif mode == "options":
        steps = [f"OPTIONS {path} with the configured CORS request headers.",
                 f"Confirm only when {tp}.",
                 "Stop after the CORS header check; no follow-up request."]
        tool = "One OPTIONS request; CORS response headers only."
    elif mode == "post":
        steps = [f"POST {path} with the fixed body and content type.",
                 f"Confirm only when {tp}.",
                 "Stop after the response check; do not exploit or extract data."]
        tool = "One bounded POST; status and fixed markers only."
    elif mode == "diff_path":
        steps = [f"GET {kw.get('base_path', '/admin')} and record the denied status.",
                 f"GET {kw.get('probe_path', '/ADMIN')} without changing data.",
                 f"Confirm only when {tp}.",
                 "Stop after the status comparison; do not modify data."]
        tool = "Two GETs; status and account/admin marker only."
    elif mode == "diff_method":
        steps = [f"Send {kw.get('base_method', 'POST')} {path} as the denied baseline.",
                 f"Repeat with {kw.get('probe_method', 'POST')} plus the override header.",
                 f"Confirm only when {tp}.",
                 "Stop after the status comparison; do not modify data."]
        tool = "Two requests; status and marker only."
    elif mode == "diff_post":
        steps = [f"POST {path} with the baseline body and record the status.",
                 "POST the probe body with the same path.",
                 f"Confirm only when {tp}.",
                 "Stop after the differential; do not modify account data."]
        tool = "Two bounded POSTs; status and fixed markers only."
    else:
        steps = [f"Send the bounded {mode} request to {path}.",
                 f"Confirm only when {tp}.",
                 "Stop after the response check; do not exploit."]
        tool = f"One bounded {mode} request; status and markers only."
    spec = {
        "id": "opencode4-" + slug.replace("_", "-"),
        "slug": slug,
        "title": title,
        "category": category,
        "severity": severity,
        "source": source,
        "topic": source,
        "summary": summary,
        "indicator": title,
        "context": summary[:240],
        "steps": steps,
        "tp": tp,
        "fp": fp,
        "keywords": keywords,
        "confirm": confirm,
        "mode": mode,
        "path": path,
        "tool_hint": tool,
        "requires_second_confirmation": kw.pop(
            "requires_second_confirmation", False),
    }
    for key in ("headers", "body", "content_type", "base_path", "probe_path",
                "base_method", "probe_method", "base_headers", "probe_headers",
                "base_body", "probe_body", "base_content_type",
                "probe_content_type", "param", "value", "defaults",
                "requires", "query"):
        if key in kw:
            spec[key] = kw.pop(key)
    spec["review"] = (
        "Reviewed for the fourth pilot: bounded confirmation-only request(s), "
        "fixed markers, and no exploitation or data extraction.")
    return spec
