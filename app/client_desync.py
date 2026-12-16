"""Client-side desync and request-queue poisoning, measured on one connection.

The framing differential in ``app/desync.py`` proves that a front end and a back
end disagree about where a request ends.  This module proves the *consequence*
that matters to a browser: a request the client sent behind a malformed one is
swallowed or answered with the previous response.

Two modes, one mechanism:

* ``client-side-desync`` — a ``POST`` whose body is shorter than its
  ``Content-Length``, followed on the *same* connection by a normal ``GET``.
  If the GET never gets its own response (the connection closes after the POST),
  the server read the GET as body.
* ``queue-poison`` — the same framing, but the fixture reports whether the
  victim's response carried the poison canary, which is the queue-poisoning
  signature rather than a swallowed request.

Safety is the same shape as ``desync.py``: the path must be the isolated
``/udjat-queue/`` fixture endpoint, the run needs ``isolated=on``, a
non-loopback service needs explicit dedicated/impact approval, the audited
context must carry a request cap, and the exact plan digest must be confirmed.
A connection is closed after each attempt so a poisoned queue is never reused.

Without the fixture contract the verdict is ``candidate`` at best: a lost
response can also be a timeout or a server crash, and this module never turns
that into a confirmed claim.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import ssl
import time
from urllib.parse import urlsplit

from app import runtime, scope, services

MODES = ("client-side-desync", "queue-poison")
CANARY = "Udjat-Queue-Canary"
MAX_RESPONSE = 65536
POISON_BODY = b"CANARY"
POISON_LENGTH = 60          # deliberately longer than the 6 bytes sent


def _connect(url: str, timeout: float):
    host, port, scheme = services.identity(url)
    plain = socket.create_connection((host, port), timeout=timeout)
    if scheme != "https":
        return plain
    context = ssl.create_default_context()
    return context.wrap_socket(plain, server_hostname=host)


def _authority(url: str) -> str:
    host, port, scheme = services.identity(url)
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _poison_request(url: str, mode: str) -> bytes:
    path = urlsplit(url).path.rstrip("/") + "/poison"
    return (f"POST {path} HTTP/1.1\r\nHost: {_authority(url)}\r\n"
            f"Content-Length: {POISON_LENGTH}\r\n"
            f"Connection: keep-alive\r\nX-Udjat-Mode: {mode}\r\n"
            f"X-Udjat-Canary: {CANARY}\r\n\r\n").encode("ascii") + POISON_BODY


def _victim_request(url: str) -> bytes:
    path = urlsplit(url).path.rstrip("/") + "/victim"
    return (f"GET {path} HTTP/1.1\r\nHost: {_authority(url)}\r\n"
            f"Connection: close\r\n\r\n").encode("ascii")


def _read_all(connection, deadline: float) -> bytes:
    data = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("response deadline exceeded")
        connection.settimeout(remaining)
        block = connection.recv(4096)
        if not block:
            return bytes(data)
        data.extend(block)
        if len(data) > MAX_RESPONSE:
            raise OSError("response exceeds cap")


def _status(raw: bytes) -> int:
    head = raw.split(b"\r\n", 1)[0].split()
    if len(head) >= 2 and head[1].isdigit():
        return int(head[1])
    return 0


def _record(raw: bytes) -> dict:
    body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
    try:
        payload = json.loads(body.decode() or "{}")
    except (ValueError, UnicodeError):
        payload = {}
    return {"status": _status(raw), "contract": payload.get("contract"),
            "poisoned": payload.get("poisoned"),
            "victim_cut": payload.get("victim_cut"),
            "victim": payload.get("victim"),
            "responses": raw.count(b"HTTP/1.")}


def _baseline(url: str, timeout: float) -> dict:
    connection = _connect(url, timeout)
    try:
        connection.sendall(_victim_request(url))
        return _record(_read_all(connection, time.monotonic() + timeout))
    finally:
        connection.close()


def _probe(url: str, mode: str, timeout: float) -> tuple[dict, dict]:
    """Send poison then victim on one connection; return (poison, victim)."""
    connection = _connect(url, timeout)
    try:
        connection.sendall(_poison_request(url, mode) + _victim_request(url))
        raw = _read_all(connection, time.monotonic() + timeout)
    finally:
        connection.close()
    parts = raw.split(b"HTTP/1.", 1)
    if len(parts) < 2:
        return {"status": 0, "error": "no response"}, {"status": 0}
    first = b"HTTP/1." + parts[1]
    if b"HTTP/1." in parts[1]:
        index = parts[1].find(b"HTTP/1.")
        first, second = b"HTTP/1." + parts[1][:index], b"HTTP/1." + parts[1][index:]
        return _record(first), _record(second)
    return _record(first), {"status": 0}


def plan(project, inputs: dict) -> dict:
    url = str(inputs.get("url") or "")
    scope.check_or_raise(url, project.project_dir)
    parts = urlsplit(url)
    if parts.query or parts.fragment or not parts.path.startswith("/udjat-queue/"):
        raise ValueError("use the isolated /udjat-queue/ fixture endpoint "
                         "without query or fragment")
    mode = str(inputs.get("mode") or "")
    if mode not in MODES:
        raise ValueError("unknown desync mode")
    if inputs.get("isolated") != "on":
        raise PermissionError("isolated instrumented fixture acknowledgement required")
    host, _port, _scheme = services.identity(url)
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback and (inputs.get("dedicated_service") != "on"
                         or inputs.get("impact_approved") != "on"):
        raise PermissionError(
            "non-loopback service requires explicit dedicated/no-user-traffic "
            "and impact approval")
    digest = hashlib.sha256(json.dumps(
        {"inputs": {k: v for k, v in inputs.items()
                    if k not in ("confirm", "preview_digest")},
         "scope": scope.load_scope_lines(project.project_dir)},
        sort_keys=True).encode()).hexdigest()
    return {"kind": "client-desync", "digest": digest, "mode": mode,
            "service_url": url,
            "summary": ("one baseline connection and one poison+victim "
                        "connection; the queue is never reused"),
            "requests": [{"method": "POST + GET", "url": url, "mode": mode}]}


def execute(project, inputs: dict) -> dict:
    prepared = plan(project, inputs)
    if inputs.get("confirm") != "on" or inputs.get("preview_digest") != prepared["digest"]:
        raise PermissionError("review exact plan and separately confirm")
    context = runtime.current.get()
    if context is None:
        raise PermissionError("audited context required")
    if int(context.get("request_cap") or 0) < 6:
        raise PermissionError("audited request cap does not cover this run")
    context.update(request_count=0)
    timeout = float(inputs.get("timeout") or 5)
    try:
        baseline = _baseline(prepared["service_url"], timeout)
        poison, victim = _probe(prepared["service_url"], prepared["mode"],
                                timeout)
        context["request_count"] = 2
        if baseline.get("status") in (None, 0):
            raise ValueError("the baseline victim got no response")
        if baseline.get("pending"):
            raise OSError("fixture disturbance")
        contract = poison.get("contract") == "udjat-queue-v1"
        stolen = victim.get("status") in (0, None) or victim.get("status") == 0
        if contract and poison.get("poisoned") is True:
            verdict = "confirmed"
            summary = ("The fixture reports the victim request inside the "
                       "poison body: client-side desync reached the queue. "
                       "Exploitability against a real deployment is not "
                       "established.")
        elif stolen and baseline.get("status"):
            verdict = "candidate"
            summary = ("The victim's own response never arrived on the shared "
                       "connection while the standalone baseline answered; "
                       "that is the desync signature without fixture proof.")
        else:
            verdict = "not_found"
            summary = ("The victim received its own response after the "
                       "malformed framing; no desync observed.")
        evidence = {"mode": prepared["mode"], "baseline": baseline,
                    "poison": poison, "victim": victim,
                    "coverage": "isolated fixture only; no production queue "
                                "or third-party traffic"}
    except (OSError, ValueError, PermissionError, TimeoutError) as exc:
        verdict = "inconclusive"
        summary = (f"Stopped: {type(exc).__name__}: {exc}. A lost connection "
                   "alone is not a desync claim.")
        evidence = {"mode": prepared["mode"]}
    return {"verdict": verdict, "summary": summary, "evidence": evidence}


__all__ = ["plan", "execute", "MODES"]
