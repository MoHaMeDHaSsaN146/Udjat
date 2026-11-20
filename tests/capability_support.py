"""Shared fixture transport for capability regression tests.

The fake opener mimics the urllib context-manager shape used by the scanner,
records method/URL/headers, and serves a per-path handler map. No test in this
file talks to a network.
"""
from __future__ import annotations

import json
import urllib.parse


class Response:
    def __init__(self, status: int, payload=None, ctype: str = "application/json",
                 body: bytes | None = None, headers: dict | None = None):
        self.status = status
        self.headers = {"Content-Type": ctype, **(headers or {})}
        if body is not None:
            self._body = body
        elif isinstance(payload, bytes):
            self._body = payload
        elif payload is None:
            self._body = b""
        else:
            self._body = json.dumps(payload).encode()

    def read(self, *_args):
        return self._body

    def geturl(self):
        return ""

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class Fixture:
    """Callable opener: ``routes[(method, path)] -> Response | callable``."""

    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.calls: list[dict] = []

    def __call__(self, req, timeout=10):
        parts = urllib.parse.urlsplit(req.full_url)
        method = req.get_method().upper()
        self.calls.append({
            "method": method,
            "url": req.full_url,
            "path": parts.path,
            "query": parts.query,
            "headers": dict(req.header_items()),
            "body": req.data,
        })
        handler = self.routes.get((method, parts.path))
        if handler is None:
            handler = self.routes.get(parts.path)
        if handler is None:
            return Response(404, {"error": "not found"})
        if callable(handler):
            return handler(req, parts)
        return handler

    def methods(self):
        return [call["method"] for call in self.calls]

    def header(self, name: str) -> list[str]:
        low = name.lower()
        return [str({k.lower(): v for k, v in call["headers"].items()}.get(low, ""))
                for call in self.calls]
