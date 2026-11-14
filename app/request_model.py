"""Request shape for one injectable parameter.

A finding can place the tested value in a query string, an urlencoded body,
or a JSON body.  Keeping the method, carrier, content type and headers
together prevents checks from assuming that every POST body is a form and
lets JSON/auth endpoints use the same scope- and budget-aware transport as
ordinary GET parameters.
"""
from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass


class RequestModelError(ValueError):
    """The operator-supplied request shape is ambiguous or unsafe."""


_MAX_BODY = 4000
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
_BLOCKED_HEADERS = {"host", "content-length", "transfer-encoding", "connection"}
_JSON = "application/json"
_FORM = "application/x-www-form-urlencoded"


def _parse_headers(raw) -> tuple[tuple[str, str], ...]:
    if not raw:
        return ()
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise RequestModelError("headers must be a JSON object") from exc
    if not isinstance(raw, dict):
        raise RequestModelError("headers must be a JSON object")
    out: list[tuple[str, str]] = []
    for name, value in raw.items():
        name = str(name).strip()
        value = str(value)
        if not name or ":" in name or any(c in name for c in "\r\n"):
            raise RequestModelError(f"invalid header name: {name!r}")
        if any(c in value for c in "\r\n"):
            raise RequestModelError(f"header {name!r} contains a newline")
        out.append((name, value))
    return tuple(out)


def _json_get(doc: dict, path: str):
    current = doc
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None, False
        current = current[part]
    return current, True


def _json_set(doc: dict, path: str, value: str) -> None:
    parts = path.split(".")
    current = doc
    for part in parts[:-1]:
        nxt = current.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            current[part] = nxt
        current = nxt
    current[parts[-1]] = value


def _pair_value(pairs, param: str):
    for key, value in pairs:
        if key == param:
            return value, True
    return None, False


def _looks_json(body: str) -> bool:
    text = body.lstrip()
    if not text.startswith(("{", "[")):
        return False
    try:
        json.loads(text)
    except (TypeError, ValueError):
        return False
    return True


@dataclass(frozen=True)
class RequestSpec:
    """One request plus the single parameter that will carry a probe value."""

    method: str
    url: str
    param: str
    value: str
    body: str = ""
    content_type: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    param_in: str = "query"

    @classmethod
    def from_inputs(cls, inputs: dict) -> "RequestSpec":
        if not isinstance(inputs, dict):
            raise RequestModelError("request inputs must be an object")
        url = str(inputs.get("url") or "").strip()
        param = str(inputs.get("param") or "").strip()
        if not url:
            raise RequestModelError("the target URL is required")
        if not param:
            raise RequestModelError("the parameter to test is required")
        parts = urllib.parse.urlsplit(url)
        if not parts.scheme or not parts.netloc:
            raise RequestModelError("the target URL must be absolute")
        body = str(inputs.get("data") or inputs.get("body") or "").strip()
        if len(body) > _MAX_BODY:
            raise RequestModelError(
                f"request body is too long (max {_MAX_BODY} characters)")
        method = str(inputs.get("method") or
                     ("POST" if body else "GET")).strip().upper()
        if method not in _METHODS:
            raise RequestModelError("method must be GET, POST, PUT, PATCH or DELETE")
        if body and method == "GET":
            raise RequestModelError("a GET request cannot carry a body")
        content_type = str(inputs.get("content_type") or "").strip()
        if any(c in content_type for c in "\r\n"):
            raise RequestModelError("content type contains a newline")
        if body and not content_type:
            content_type = _JSON if _looks_json(body) else _FORM
        carrier = str(inputs.get("param_in") or "").strip().lower()
        if carrier not in ("", "query", "body"):
            raise RequestModelError("param_in must be 'query' or 'body'")
        if not carrier:
            carrier = "body" if body else "query"
        if carrier == "body" and not body:
            raise RequestModelError("the parameter is marked as a body value but the body is empty")

        raw_value = None
        found = False
        fmt = cls(method=method, url=url, param=param, value="",
                  body=body, content_type=content_type,
                  headers=_parse_headers(inputs.get("headers")),
                  param_in=carrier).body_format
        if carrier == "body":
            if fmt == "json":
                try:
                    parsed = json.loads(body)
                except (TypeError, ValueError) as exc:
                    raise RequestModelError("body is not valid JSON") from exc
                if not isinstance(parsed, dict):
                    raise RequestModelError("JSON body must be an object")
                raw_value, found = _json_get(parsed, param)
            else:
                pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
                raw_value, found = _pair_value(pairs, param)
        else:
            pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            raw_value, found = _pair_value(pairs, param)
        value = str(raw_value) if found and raw_value is not None else ""
        return cls(method=method, url=url, param=param, value=value,
                   body=body, content_type=content_type,
                   headers=_parse_headers(inputs.get("headers")),
                   param_in=carrier)

    @property
    def body_format(self) -> str:
        if not self.body:
            return "none"
        low = self.content_type.lower()
        if "json" in low:
            return "json"
        if "x-www-form-urlencoded" in low:
            return "form"
        return "json" if _looks_json(self.body) else "form"

    def with_value(self, payload: str) -> tuple[str, bytes | None, tuple[tuple[str, str], ...]]:
        """Return (url, body, headers) with only the tested parameter changed."""
        url = self.url
        body = self.body
        if self.param_in == "query":
            url = self._replace_query(payload)
        elif self.body_format == "json":
            try:
                parsed = json.loads(body)
            except (TypeError, ValueError) as exc:
                raise RequestModelError("body is not valid JSON") from exc
            if not isinstance(parsed, dict):
                raise RequestModelError("JSON body must be an object")
            _json_set(parsed, self.param, payload)
            body = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
        else:
            pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
            replaced = [(k, payload if k == self.param else v) for k, v in pairs]
            if not any(k == self.param for k, _ in pairs):
                replaced.append((self.param, payload))
            body = urllib.parse.urlencode(replaced)
        headers = self._effective_headers()
        return url, body.encode("utf-8") if body else None, headers

    def raw_request(self, cookie_header: str = "",
                    user_agent: str = "Udjat check") -> str:
        """Render a raw HTTP/1.1 request for tools such as `sqlmap -r`."""
        parts = urllib.parse.urlsplit(self.url)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        body = self.body
        headers: list[tuple[str, str]] = [
            ("Host", parts.netloc),
            ("User-Agent", user_agent),
            ("Accept", "*/*"),
            ("Connection", "close"),
        ]
        for name, value in self.headers:
            if name.lower() in _BLOCKED_HEADERS or name.lower() == "cookie":
                continue
            headers.append((name, value))
        if body and not any(name.lower() == "content-type" for name, _ in headers):
            headers.append(("Content-Type",
                            self.content_type or (_JSON if self.body_format == "json"
                                                  else _FORM)))
        cookie = cookie_header.strip()
        if not cookie:
            cookie = next((value for name, value in self.headers
                           if name.lower() == "cookie"), "")
        if any(c in cookie for c in "\r\n"):
            raise RequestModelError("cookie contains a newline")
        if cookie:
            headers.append(("Cookie", cookie))
        encoded = body.encode("utf-8")
        if body:
            headers.append(("Content-Length", str(len(encoded))))
        lines = [f"{self.method} {target} HTTP/1.1"]
        lines.extend(f"{name}: {value}" for name, value in headers)
        head = "\r\n".join(lines) + "\r\n\r\n"
        return head + (body if body else "")

    def _replace_query(self, payload: str) -> str:
        parts = urllib.parse.urlsplit(self.url)
        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        replaced = [(k, payload if k == self.param else v) for k, v in pairs]
        if not any(k == self.param for k, _ in pairs):
            replaced.append((self.param, payload))
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path,
             urllib.parse.urlencode(replaced), ""))

    def _effective_headers(self) -> tuple[tuple[str, str], ...]:
        headers = list(self.headers)
        if self.body and not any(name.lower() == "content-type" for name, _ in headers):
            headers.append(("Content-Type",
                            self.content_type or (_JSON if self.body_format == "json"
                                                  else _FORM)))
        return tuple(headers)
