"""Does the endpoint complete a WebSocket handshake?

A WebSocket surface is a second protocol on the same host: it usually bypasses
the HTML layer, so any authorization decision the page made has to be made
again on the socket. This probe only *opens and closes* the handshake: one GET
with the upgrade headers, read the status, verify the accept digest, stop. No
frame is sent, so nothing is subscribed to and no message is written.

* 101 with the correct ``Sec-WebSocket-Accept`` digest -> ``confirmed`` (the
  surface exists; it says nothing about the messages carried on it);
* 101 with a digest that does not match -> ``inconclusive``;
* 400/426 mentioning an upgrade -> ``inconclusive`` (the path exists, the
  handshake shape was rejected);
* a gate (3xx/401/403/429/5xx) -> ``inconclusive``;
* anything else -> ``not_found``.

GET only, one request, connection closed without a frame.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import os
import ssl
import urllib.parse
from pathlib import Path

from app.capabilities.base import Context, Result, text

NAME = "websocket_upgrade_probe"
CATEGORY = "CONFIG"
MODE = "probe"

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
UPGRADE_STATUS = (400, 426)


def _handshake(url: str, headers: dict, timeout: int) -> tuple[int, dict, bytes]:
    """One raw HTTP/1.1 request.

    ``urllib`` cannot be used here: it overwrites ``Connection`` with ``close``
    and drops ``Upgrade`` from the outgoing request, so the handshake it sends
    is a plain GET that every WebSocket endpoint answers with 400.  The probe
    has to write the request itself.  Scope is enforced explicitly below before
    this function is reached, because the scoped opener is bypassed.
    """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"unsupported URL {url!r}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(
            parts.hostname, port, timeout=timeout,
            context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(parts.hostname, port,
                                                timeout=timeout)
    try:
        connection.putrequest("GET", path, skip_accept_encoding=True)
        for key, value in headers.items():
            connection.putheader(str(key), str(value))
        connection.endheaders()
        response = connection.getresponse()
        received = {str(k).lower(): str(v) for k, v in response.getheaders()}
        body = response.read(4096)
        return int(response.status), received, body
    finally:
        connection.close()


def _target(ctx: Context) -> str:
    spec = (ctx.profile.get("routes") or {}).get("websocket")
    if isinstance(spec, str) and spec.strip():
        return spec.strip()
    if isinstance(spec, dict) and spec.get("path"):
        return str(spec["path"])
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path:
            return path
    return "/"


def _accept_for(key: str) -> str:
    digest = hashlib.sha1((key + GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def run(ctx: Context) -> list[Result]:
    path = _target(ctx)
    url = ctx.url(path)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    headers = dict(ctx.headers)
    headers.update({"Connection": "Upgrade", "Upgrade": "websocket",
                    "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": key})
    if ctx.requests >= ctx.max_requests:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The request budget is exhausted",
            f"{path}: {ctx.requests}/{ctx.max_requests} requests used", url=url)]
    project = getattr(ctx, "project", None)
    if project is not None:
        from app import scope as _scope
        try:
            _scope.check_or_raise(url, Path(project.project_dir))
        except Exception as exc:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The endpoint is outside the project scope",
                f"{path}: {exc}", url=url)]
    ctx.requests += 1
    try:
        status, received, raw_body = _handshake(url, headers, ctx.timeout)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The endpoint could not be reached",
            f"{path}: {type(exc).__name__}: {exc}", url=url)]
    response = {"headers": received, "body": raw_body}
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The endpoint could not be reached",
            f"{path}: no response", url=url)]
    received_accept = received.get("sec-websocket-accept", "")
    expected = _accept_for(key)
    evidence = (f"path={path}, status={status}, upgrade="
                f"{(response.get('headers') or {}).get('upgrade') or 'absent'}, "
                f"accept={'ok' if received_accept == expected else ('mismatch' if received_accept else 'absent')}")
    if status == 101 and received_accept == expected:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "The endpoint completes a WebSocket handshake",
            evidence + "; the handshake only proves the surface exists — the "
            "messages on it are not read and no frame was sent",
            url=url, status=status, raw={"path": path, "accept": "ok"})]
    if status == 101:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The endpoint answered 101 but not with the expected accept digest",
            evidence, url=url, status=status)]
    if status in (301, 302, 303, 307, 308, 401, 403, 429) or status >= 500:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The endpoint answered a redirect or a gate",
            evidence, url=url, status=status)]
    if status in UPGRADE_STATUS:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The path exists and rejected the handshake shape",
            evidence + f"; body={text(response)[:120]!r}", url=url,
            status=status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "The endpoint did not upgrade to WebSocket",
        evidence, url=url, status=status)]
