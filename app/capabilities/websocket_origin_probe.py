"""Does the WebSocket handshake validate Origin? (CSWSH precondition)

A WebSocket handshake is a GET that the browser sends with the victim's
cookies.  If the server completes it for an Origin it does not own, any page
the victim visits can open an authenticated socket and read or write on their
behalf.  This is the cross-site WebSocket hijacking (CSWSH) precondition.

The probe performs two handshakes and nothing else: one with a foreign Origin,
one with the target's own Origin as a control.  It sends no frame, subscribes
to nothing and closes both connections.  A `confirmed` verdict means both
handshakes completed with a valid `Sec-WebSocket-Accept` digest, so the server
is not making the Origin decision at all — not that a message was read.

Verdicts:
  * foreign 101 + control 101, both digests valid -> ``confirmed``;
  * foreign 101 + control 101 with a bad digest -> ``inconclusive``;
  * foreign 403/401 + control 101 -> ``negative`` (Origin is enforced);
  * both 403/401 -> ``blocked`` (a gate, not an Origin decision);
  * no WebSocket route -> ``blocked``.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import os
import ssl
import urllib.parse
from pathlib import Path

from app.capabilities.base import Context, Result

NAME = "websocket_origin_probe"
CATEGORY = "SERVER"
MODE = "probe"

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
FOREIGN_ORIGIN = "https://udjat-invalid.example"


def _handshake(url: str, headers: dict, timeout: int) -> tuple[int, dict, bytes]:
    """One raw HTTP/1.1 upgrade request; urllib drops Upgrade/Connection."""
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
        # A 101 switches protocols: reading a body would wait for frames that
        # this probe deliberately never requests.
        body = b"" if response.status == 101 else response.read(2048)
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
    return ""


def _accept_for(key: str) -> str:
    digest = hashlib.sha1((key + GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _headers(ctx: Context, origin: str, key: str) -> dict:
    headers = dict(ctx.headers)
    headers.update({
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": key,
        "Origin": origin,
    })
    return headers


def _one(url: str, ctx: Context, origin: str) -> tuple[int, dict, str]:
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    status, received, _body = _handshake(url, _headers(ctx, origin, key),
                                         ctx.timeout)
    accept = received.get("sec-websocket-accept", "")
    return status, received, ("ok" if accept == _accept_for(key) else
                              "mismatch" if accept else "absent")


def run(ctx: Context) -> list[Result]:
    path = _target(ctx)
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No WebSocket route available for the Origin test",
            "profile.routes.websocket or a discovered GET route is required; "
            "the probe never guesses a socket path")]
    url = ctx.url(path)
    if ctx.requests + 2 > ctx.max_requests:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The request budget cannot cover two handshakes",
            f"{path}: {ctx.requests}/{ctx.max_requests} requests used", url=url)]
    project = getattr(ctx, "project", None)
    if project is not None:
        try:
            from app import scope as _scope

            _scope.check_or_raise(url, Path(project.project_dir))
        except Exception as exc:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The endpoint is outside the project scope",
                f"{path}: {exc}", url=url)]

    parts = urllib.parse.urlsplit(url)
    own_origin = f"{parts.scheme}://{parts.netloc}"
    ctx.requests += 2
    try:
        foreign_status, _foreign_headers, foreign_accept = _one(
            url, ctx, FOREIGN_ORIGIN)
        control_status, _control_headers, control_accept = _one(
            url, ctx, own_origin)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The WebSocket endpoint could not be reached",
            f"{path}: {type(exc).__name__}: {exc}", url=url)]

    evidence = (f"path={path}; foreign Origin={FOREIGN_ORIGIN!r} -> "
                f"status={foreign_status}, accept={foreign_accept}; "
                f"control Origin={own_origin!r} -> status={control_status}, "
                f"accept={control_accept}; no frame was sent")

    if foreign_status == 101 and foreign_accept == "ok":
        if control_status == 101 and control_accept == "ok":
            return [Result(
                NAME, CATEGORY, "confirmed",
                "The WebSocket handshake completes for a foreign Origin",
                evidence + "; the server does not enforce Origin, so a page on "
                "another site can open an authenticated socket (CSWSH "
                "precondition). No message was read or written.",
                url=url, status=101,
                raw={"foreign_status": foreign_status,
                     "control_status": control_status,
                     "foreign_origin": FOREIGN_ORIGIN})]
        if control_status == 101:
            return [Result(
                NAME, CATEGORY, "inconclusive",
                "The foreign handshake completed but a digest did not match",
                evidence, url=url, status=101)]
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "A foreign Origin was accepted but the target Origin was not",
            evidence + "; this is not a normal Origin allowlist — verify the "
            "route and session manually", url=url, status=101)]

    if foreign_status == 101:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The endpoint answered 101 without the expected accept digest",
            evidence, url=url, status=101)]

    if foreign_status in (401, 403, 429) or foreign_status >= 500:
        if control_status == 101 and control_accept == "ok":
            return [Result(
                NAME, CATEGORY, "negative",
                "The foreign Origin was rejected while the target Origin upgraded",
                evidence + "; Origin is enforced at the handshake",
                url=url, status=foreign_status)]
        return [Result(
            NAME, CATEGORY, "blocked",
            "Both origins were rejected before the socket opened",
            evidence + "; a gate (auth, path or rate limit) hides the Origin "
            "decision, so this is not a negative", url=url,
            status=foreign_status)]

    if foreign_status in (400, 426):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The path exists but rejected the upgrade shape",
            evidence, url=url, status=foreign_status)]

    return [Result(
        NAME, CATEGORY, "negative",
        "The endpoint did not complete a WebSocket handshake",
        evidence, url=url, status=foreign_status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
