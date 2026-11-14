"""Shared confirmation-only engine for pilot batch 4 specs."""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line,
        response_excerpt=response_excerpt[:checks.EXCERPT_CAP],
    )


def _absolute(url: str) -> str:
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must be absolute http(s)")
    return url.strip()


def _endpoint(base: str, path: str) -> str:
    if path.startswith("//"):
        return base.rstrip("/") + path
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


class _Vars(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def _fmt(value: str, variables: dict) -> str:
    return str(value).format_map(_Vars(variables))


def _headers(raw: dict | None, variables: dict) -> dict[str, str]:
    return {key: _fmt(value, variables) for key, value in (raw or {}).items()}


def _with_query(url: str, values: dict, variables: dict) -> str:
    parts = urllib.parse.urlsplit(url)
    query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    query.update({key: _fmt(value, variables) for key, value in values.items()})
    return urllib.parse.urlunsplit((
        parts.scheme, parts.netloc, parts.path,
        urllib.parse.urlencode(query), parts.fragment))


def _single_request(spec: dict, base: str, variables: dict):
    mode = spec.get("mode", "get")
    path = spec.get("path", "/")
    url = _endpoint(base, path)
    if "param" in spec:
        url = checks._with_param(
            url, str(spec["param"]), _fmt(spec.get("value", ""), variables))
    if "query" in spec:
        url = _with_query(url, spec["query"], variables)
    method = spec.get("method") or {
        "post": "POST", "options": "OPTIONS"}.get(mode, "GET")
    headers = _headers(spec.get("headers"), variables)
    body = None
    if spec.get("body") is not None:
        body = str(spec["body"]).encode()
        if spec.get("content_type"):
            headers["Content-Type"] = spec["content_type"]
    return method, url, headers, body


def _diff_requests(spec: dict, base: str, variables: dict):
    mode = spec.get("mode")
    common = _headers(spec.get("headers"), variables)
    if mode == "diff_path":
        base_url = _endpoint(base, spec["base_path"])
        probe_url = _endpoint(base, spec["probe_path"])
        base_headers = {**common, **_headers(spec.get("base_headers"), variables)}
        probe_headers = {**common, **_headers(spec.get("probe_headers"), variables)}
        return [("GET", base_url, base_headers, None),
                ("GET", probe_url, probe_headers, None)]
    url = _endpoint(base, spec.get("path", "/"))
    if mode == "diff_method":
        base_headers = {**common, **_headers(spec.get("base_headers"), variables)}
        probe_headers = {**common, **_headers(spec.get("probe_headers"), variables)}
        base_body = (str(spec["base_body"]).encode()
                     if spec.get("base_body") is not None else None)
        probe_body = (str(spec["probe_body"]).encode()
                      if spec.get("probe_body") is not None else None)
        if spec.get("base_content_type"):
            base_headers["Content-Type"] = spec["base_content_type"]
        if spec.get("probe_content_type"):
            probe_headers["Content-Type"] = spec["probe_content_type"]
        return [(spec.get("base_method", "POST"), url, base_headers, base_body),
                (spec.get("probe_method", "GET"), url, probe_headers, probe_body)]
    base_headers = dict(common)
    probe_headers = dict(common)
    if spec.get("base_content_type"):
        base_headers["Content-Type"] = spec["base_content_type"]
    if spec.get("probe_content_type"):
        probe_headers["Content-Type"] = spec["probe_content_type"]
    base_body = (str(spec["base_body"]).encode()
                 if spec.get("base_body") is not None else None)
    probe_body = (str(spec["probe_body"]).encode()
                  if spec.get("probe_body") is not None else None)
    return [("POST", url, base_headers, base_body),
            ("POST", url, probe_headers, probe_body)]


def _header_match(headers: dict[str, str], condition: str,
                  variables: dict) -> bool:
    low = condition.lower()
    if "!" in condition:
        name, sub = condition.split("!", 1)
        value = headers.get(name.strip().lower(), "")
        return sub.lower() not in value.lower()
    if "~" in condition:
        name, sub = condition.split("~", 1)
        value = headers.get(name.strip().lower(), "")
        return sub.lower() in value.lower()
    if "=" in condition:
        name, value = condition.split("=", 1)
        return headers.get(name.strip().lower(), "").strip() == _fmt(
            value.strip(), variables)
    return low in headers


def _matches(code: int, headers: dict[str, str], body: str,
             rules: dict, variables: dict) -> bool:
    if "status" in rules and code not in rules["status"]:
        return False
    low = body.lower()
    for marker in rules.get("body_all", []):
        if marker.lower() not in low:
            return False
    if rules.get("body_any") and not any(
            marker.lower() in low for marker in rules["body_any"]):
        return False
    for marker in rules.get("body_none", []):
        if marker.lower() in low:
            return False
    for condition in rules.get("header_all", []):
        if not _header_match(headers, condition, variables):
            return False
    for name in rules.get("header_none", []):
        if name.lower() in headers:
            return False
    return True


def _evidence(label: str, response) -> str:
    code, headers, body = response
    return (f"{label}: status={code}; bytes={len(body)}; "
            f"header-count={len(headers)}")


def _excerpt(label: str, response) -> str:
    code, headers, body = response
    return (f"{label}: HTTP {code}\n"
            f"header-count={len(headers)}\nbody-bytes={len(body)}")


def run_check(spec: dict, finding: dict, inputs: dict,
              project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    variables = dict(spec.get("defaults", {}))
    variables.update({key: value for key, value in inputs.items()
                      if value not in (None, "")})
    for key in spec.get("requires", []):
        if not variables.get(key):
            return _result("error", f"missing input: {key}", "", target)
    mode = spec.get("mode", "get")
    try:
        if mode in ("get", "post", "options"):
            method, url, headers, body = _single_request(spec, base, variables)
            response = checks._http(
                method, url, headers=headers, body=body,
                follow_redirects=False)
            ok = _matches(response[0], response[1], response[2],
                          spec.get("confirm", {}), variables)
            evidence = _evidence("single", response)
            excerpt = _excerpt("single", response)
            request_line = f"{method} {url}"
        else:
            requests = _diff_requests(spec, base, variables)
            base_resp = checks._http(
                *requests[0][:2], headers=requests[0][2],
                body=requests[0][3], follow_redirects=False)
            probe_resp = checks._http(
                *requests[1][:2], headers=requests[1][2],
                body=requests[1][3], follow_redirects=False)
            confirm = spec.get("confirm", {})
            ok = (_matches(base_resp[0], base_resp[1], base_resp[2],
                           confirm.get("base", {}), variables)
                  and _matches(probe_resp[0], probe_resp[1], probe_resp[2],
                               confirm.get("probe", {}), variables))
            if "length_delta_min" in confirm:
                ok = ok and abs(len(base_resp[2]) - len(probe_resp[2])) >= int(
                    confirm["length_delta_min"])
            evidence = (_evidence("base", base_resp) + "; "
                        + _evidence("probe", probe_resp))
            excerpt = (_excerpt("base", base_resp) + "\n"
                       + _excerpt("probe", probe_resp))
            request_line = f"{requests[1][0]} {requests[1][1]}"
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)
    if ok:
        return _result(
            "confirmed",
            spec.get("summary", "confirmation-only marker matched"),
            evidence, target, request_line, excerpt)
    return _result(
        "not_found",
        "the confirmation marker or status transition was not observed",
        evidence, target, request_line, excerpt)
