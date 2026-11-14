"""Scope-neutral HTTP probe primitives used by the dashboard route.

The caller keeps ownership of authorization: the route still enforces the
project origin, the scope file and the mutation gate before it calls in here.
Keeping the mechanics separate makes the exact same request/burst engine
available to tests and to future callers (playbooks, CLI) instead of being
buried in one HTML handler.

Design notes:
- headers are an ordinary JSON object, validated for CRLF and for names the
  transport must own (Host, Content-Length, ...);
- binary bodies are accepted as base64 so a ZIP or PDF is not mangled by the
  form encoder;
- a burst sends N identical requests concurrently for race-condition checks
  and returns every result independently.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

MAX_BODY = int(os.environ.get("UDJAT_PROBE_MAX_BODY", str(512 * 1024)))
MAX_URL = 4096
MAX_CONCURRENCY = 20
DEFAULT_TIMEOUT = 15.0
MAX_TIMEOUT = 60.0
MAX_READ = 200_000

BLOCKED_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "expect",
    "te",
    "trailer",
    "proxy-connection",
}
SAFE_RESPONSE_HEADERS = {"content-type", "content-length", "location"}
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


class ProbeInputError(ValueError):
    """The operator-supplied probe request is malformed or too large."""


def parse_headers(raw) -> dict[str, str]:
    """Parse a header object from JSON text (or a dict) into a plain dict.

    Custom headers are deliberate in a lab probe, so the only refusals are
    headers the HTTP stack must calculate itself and values that would split
    the request (CR/LF).  Names are sent as supplied but compared lower-case.
    """
    if raw in (None, "", {}):
        return {}
    if isinstance(raw, str):
        try:
            doc = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise ProbeInputError("headers must be a JSON object") from exc
    elif isinstance(raw, dict):
        doc = raw
    else:
        raise ProbeInputError("headers must be a JSON object")
    if not isinstance(doc, dict):
        raise ProbeInputError("headers must be a JSON object")

    out: dict[str, str] = {}
    for name, value in doc.items():
        name = str(name).strip()
        value = str(value)
        if not name or ":" in name or any(c in name for c in "\r\n"):
            raise ProbeInputError(f"invalid header name: {name!r}")
        if any(c in value for c in "\r\n"):
            raise ProbeInputError(f"header {name!r} contains a newline")
        if name.lower() in BLOCKED_HEADERS:
            raise ProbeInputError(
                f"header {name!r} is managed by the transport, not the probe")
        out[name] = value
    return out


def decode_body(body: str, body_base64: str = "") -> bytes | None:
    """Return the request body, preferring base64 when it is supplied."""
    if body_base64:
        try:
            data = base64.b64decode(body_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ProbeInputError("body_base64 is not valid base64") from exc
        if len(data) > MAX_BODY:
            raise ProbeInputError(
                f"decoded body is too large (max {MAX_BODY} bytes)")
        return data or None
    if body:
        data = body.encode("utf-8")
        if len(data) > MAX_BODY:
            raise ProbeInputError(
                f"request body is too long (max {MAX_BODY} bytes)")
        return data
    return None


def normalise_timeout(raw) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = DEFAULT_TIMEOUT
    return min(MAX_TIMEOUT, max(1.0, value))


def normalise_count(raw) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = 1
    return min(MAX_CONCURRENCY, max(1, value))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None


def _opener():
    return urllib.request.build_opener(_NoRedirect)


def request_once(url: str, method: str = "GET", body: bytes | None = None,
                 headers: dict[str, str] | None = None,
                 timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Send exactly one request and describe the response without raising."""
    method = method.upper()
    merged = {"User-Agent": "Udjat manual probe", **(headers or {})}
    req = urllib.request.Request(url, data=body, method=method, headers=merged)
    started = time.monotonic()
    status = None
    raw = ""
    response_headers: dict[str, str] = {}
    error = ""
    try:
        with _opener().open(req, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read(MAX_READ).decode("utf-8", "replace")
            response_headers = dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            raw = exc.read(MAX_READ).decode("utf-8", "replace")
        except OSError:
            raw = ""
        response_headers = dict(exc.headers.items()) if exc.headers else {}
        exc.close()
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        error = str(getattr(exc, "reason", exc))
    elapsed_ms = int((time.monotonic() - started) * 1000)
    safe_headers = {k: str(v) for k, v in response_headers.items()
                    if k.lower() in SAFE_RESPONSE_HEADERS}
    return {
        "method": method,
        "url": url,
        "status": status,
        "body_len": len(raw.encode("utf-8")),
        "headers": safe_headers,
        "body": raw,
        "error": error,
        "elapsed_ms": elapsed_ms,
    }


def request_burst(url: str, method: str = "GET", body: bytes | None = None,
                  headers: dict[str, str] | None = None,
                  timeout: float = DEFAULT_TIMEOUT, count: int = 1,
                  permit=None) -> dict:
    """Send ``count`` identical requests concurrently.

    ``permit`` is called once per request and may raise PermissionError; a
    refusal is reported in that slot instead of aborting the whole burst.
    """
    count = min(MAX_CONCURRENCY, max(1, int(count)))

    def one(index: int) -> dict:
        if permit is not None:
            try:
                permit()
            except Exception as exc:  # permission/scope refusal per slot
                return {"method": method.upper(), "url": url, "status": None,
                        "body_len": 0, "headers": {}, "body": "",
                        "error": str(exc), "elapsed_ms": 0, "index": index}
        result = request_once(url, method, body, headers, timeout)
        result["index"] = index
        return result

    started = time.monotonic()
    if count == 1:
        results = [one(0)]
    else:
        with ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(one, range(count)))
    return {
        "count": count,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "results": results,
    }


def same_origin(url: str, base_url: str) -> bool:
    """True when ``url`` is the exact scheme/host/port of the project base."""
    parsed = urllib.parse.urlsplit(url)
    base = urllib.parse.urlsplit(base_url)
    return (parsed.scheme in ("http", "https") and bool(parsed.hostname)
            and parsed.netloc == base.netloc and parsed.scheme == base.scheme)
