"""Deterministic write-up prefill: text in, card form fields out (no model).

This is the "extractor" for operators without an LLM.  It does not write a
card and does not claim to understand the write-up: it finds the first request
(raw HTTP block or curl), reads the vocabulary the text actually uses
(category keywords, expected/control sentences) and fills the same form the
manual path uses.  The operator reviews everything before saving; nothing here
guesses a probe value, a header value or a credential.
"""

from __future__ import annotations

import re
from typing import Any

from app.techniques import manual

_CATEGORY_HINTS = (
    ("INPVAL", ("injection", "xss", "sqli", "ssti", "xxe", "template",
                "command injection", "deserial")),
    ("AUTHZ", ("idor", "authoriz", "access control", "privilege", "bola")),
    ("AUTHN", ("authentication", "login bypass", "jwt", "oauth", "saml",
               "password reset")),
    ("SESS", ("session", "cookie fixation", "logout")),
    ("CRYPST", ("tls", "ssl", "cipher", "certificate")),
    ("CLIENT", ("dom", "postmessage", "csp", "clickjack", "prototype pollution")),
    ("CONFIG", ("cors", "header", "misconfigur", "directory listing", "trace",
                "etag", "method")),
    ("ERR", ("stack trace", "error message", "debug")),
    ("BUSLOGIC", ("price", "coupon", "race condition", "workflow")),
)

_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*$", re.M)
_CURL_RE = re.compile(r"\bcurl\b[^\n]*", re.I)
_REQUEST_LINE_RE = re.compile(r"^\s*([A-Z]{3,10})\s+(\S+)\s+HTTP/\d", re.M)
_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
_EXPECT_RE = re.compile(
    r"(?i)^\s*(?:expected|expect|should|vulnerable if|proof|oracle|"
    r"confirmed if|negative control|control)\b[:\-]?\s*(.+)$", re.M)
_STATUS_RE = re.compile(r"\b([1-5]\d{2})\b")


def _category(text: str) -> str:
    low = text.lower()
    best, score = "CONFIG", 0
    for category, words in _CATEGORY_HINTS:
        hits = sum(low.count(word) for word in words)
        if hits > score:
            best, score = category, hits
    return best


def _title(text: str) -> str:
    match = _HEADING_RE.search(text)
    if match:
        return match.group(1).strip()[:160]
    for line in text.splitlines():
        line = line.strip().strip("#*` ")
        if line:
            return line[:160]
    return ""


def _slug(text: str) -> str:
    words = re.findall(r"[a-z0-9]+", (text or "").lower())[:6]
    return "-".join(words)[:60] or "imported-card"


def _curl_values(line: str) -> dict[str, Any]:
    """Method, mutate rows and URL from one curl command (names only)."""
    method = ""
    match = re.search(r"(?:-X|--request)\s+([A-Za-z]+)", line)
    if match:
        method = match.group(1).upper()
    mutates: dict[str, str] = {}
    for header in re.findall(r"(?:-H|--header)\s+['\"]([^'\"]+)['\"]", line):
        name = header.split(":", 1)[0].strip()
        if name and name.lower() in manual.MUTABLE_HEADERS:
            mutates[f"header.{name}"] = ""
    body = re.search(r"(?:-d|--data|--data-raw)\s+['\"]([^'\"]*)['\"]", line)
    if body:
        for name in re.findall(r"([A-Za-z0-9_.\-\[\]]+)\s*=", body.group(1)):
            mutates[f"body.{name}"] = ""
    url = _URL_RE.search(line)
    return {"method": method, "mutates": mutates,
            "url": url.group(0) if url else ""}


def extract(text: str) -> dict[str, Any]:
    """Return prefilled form values plus warnings; never raises on prose."""
    raw = (text or "").strip()
    warnings: list[str] = []
    values = manual.blank_values()
    if not raw:
        return {"values": values, "warnings": ["paste a write-up first"],
                "found": {}}
    title = _title(raw)
    values["title"] = title
    values["id"] = _slug(title)
    values["category"] = _category(raw)

    method = ""
    path = ""
    mutates: dict[str, str] = {}
    raw_match = _REQUEST_LINE_RE.search(raw)
    if raw_match:
        block = raw[raw_match.start():]
        try:
            parsed = manual.parse_http_request(block)
        except ValueError as exc:
            warnings.append(f"raw request found but not parsed: {exc}")
        else:
            method, path = parsed.method, parsed.path
            mutates = parsed.mutate_candidates()
    else:
        curl = _CURL_RE.search(raw)
        if curl:
            found = _curl_values(curl.group(0))
            method = found["method"]
            mutates = found["mutates"]
            url = found["url"]
            if url:
                path = "/" + url.split("://", 1)[1].split("/", 1)[-1] \
                    if "/" in url.split("://", 1)[1] else "/"
    if not method:
        warnings.append("no request found; fill the probe by hand")
    else:
        values["probe_method"] = method
        values["mutates"] = ([{"key": key, "value": ""} for key in mutates]
                             or values["mutates"])
        if path:
            warnings.append(
                f"request target observed: {path} (cards store no path; put "
                "the route in the project's scope/seed instead)")
    if mutates and any(key.startswith("header.") for key in mutates):
        values["oracle_type"] = "header_delta"
        first = next(key for key in mutates if key.startswith("header."))
        values["oracle_header"] = first.split(".", 1)[1]
        values["oracle_header_expected"] = "present"
        warnings.append("header oracle guessed: confirm present/absent and "
                        "the expected value before saving")

    lines = [match.group(1).strip() for match in _EXPECT_RE.finditer(raw)]
    if lines:
        values["oracle_expect"] = lines[0][:500]
        values["oracle_control"] = (lines[1][:500] if len(lines) > 1 else "")
    statuses = sorted({int(value) for value in _STATUS_RE.findall(raw)})
    if statuses and values["oracle_type"] == "status_delta":
        values["oracle_expect_status"] = ",".join(str(s) for s in statuses[:4])
    if not values["oracle_expect"]:
        warnings.append("no expected/control sentence found; write the oracle "
                        "yourself — the card cannot run without it")
    if not values["preconditions"]:
        warnings.append("pick at least one precondition the target must prove")
    return {"values": values, "warnings": warnings,
            "found": {"method": method, "path": path,
                      "mutates": sorted(mutates), "title": title}}


__all__ = ["extract"]
