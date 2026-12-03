"""HTTP/2 header injection: a CRLF in a value that becomes a second header.

HTTP/2 forbids CR/LF in a header value, but the *sender* library does not have
to enforce it (RFC 9113 makes it the sender's job) and the receiving converter
often does not either.  When an h2→h1 gateway joins each header pair as
``name: value`` and parses the result as HTTP/1, a value such as::

    X-Udjat-Probe: value\\r\\nX-Udjat-Injected: 1

becomes two header lines at the backend.  That is the whole class: request
smuggling into the backend's header parser, cache poisoning when the injected
header is ``X-Forwarded-Host``, and auth bypass when it is a trust header.

The runner never guesses: the target must be the isolated ``/udjat-h2/``
fixture, the plan digest must be confirmed, an audited context is required, and
the fixture's own contract lists the header names the backend parser saw.  A
``confirmed`` verdict therefore means "this client can express the injection
and this converter propagated it" — not that a particular CDN is vulnerable.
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

MODES = ("naive", "strict")
MAX_RESPONSE = 65536
INJECTED = "X-Udjat-Injected"


def _connect(url: str, timeout: float):
    host, port, scheme = services.identity(url)
    plain = socket.create_connection((host, port), timeout=timeout)
    if scheme != "https":
        return plain, scheme
    context = ssl.create_default_context()
    context.set_alpn_protocols(["h2"])
    wrapped = context.wrap_socket(plain, server_hostname=host)
    if wrapped.selected_alpn_protocol() != "h2":
        wrapped.close()
        raise OSError("server did not negotiate h2")
    return wrapped, scheme


def _exchange(url: str, headers: list[tuple[str, str]],
              timeout: float = 5) -> dict:
    """One h2 request; return the fixture's JSON body."""
    from h2.connection import H2Connection
    from h2.config import H2Configuration
    from h2 import events

    parts = urlsplit(url)
    host, port, scheme = services.identity(url)
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    connection, scheme = _connect(url, timeout)
    try:
        # The default configuration validates outbound header values and would
        # refuse the CRLF this probe exists to send; the RFC puts that check on
        # the sender, and a scanner that wants to test a converter must be able
        # to emit the byte sequence.
        protocol = H2Connection(config=H2Configuration(
            client_side=True, header_encoding="utf-8",
            validate_outbound_headers=False,
            normalize_outbound_headers=False))
        protocol.initiate_connection()
        protocol.send_headers(1, [
            (":method", "GET"), (":scheme", scheme), (":authority", authority),
            (":path", parts.path or "/"),
        ] + [(name.lower(), value) for name, value in headers],
            end_stream=True)
        connection.sendall(protocol.data_to_send())
        deadline = time.monotonic() + timeout
        body = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("h2 response deadline exceeded")
            connection.settimeout(remaining)
            block = connection.recv(4096)
            if not block:
                raise OSError("h2 connection closed")
            for event in protocol.receive_data(block):
                if isinstance(event, events.DataReceived):
                    body.extend(event.data)
                    protocol.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id)
                elif isinstance(event, events.StreamEnded):
                    try:
                        return json.loads(bytes(body).decode() or "{}")
                    except (ValueError, UnicodeError):
                        return {}
                elif isinstance(event, (events.StreamReset,
                                        events.ConnectionTerminated)):
                    raise OSError("h2 stream refused")
            pending = protocol.data_to_send()
            if pending:
                connection.sendall(pending)
            if len(body) > MAX_RESPONSE:
                raise OSError("h2 response exceeds cap")
    finally:
        connection.close()


def _received(url: str, mode: str, inject: bool) -> dict:
    headers = [("X-Udjat-Probe", "baseline")]
    if inject:
        headers = [("X-Udjat-Probe", f"value\r\n{INJECTED}: 1")]
    return _exchange(url.rstrip("/") + "/" + mode, headers)


def plan(project, inputs: dict) -> dict:
    url = str(inputs.get("url") or "")
    scope.check_or_raise(url, project.project_dir)
    parts = urlsplit(url)
    if parts.query or parts.fragment or not parts.path.startswith("/udjat-h2/"):
        raise ValueError("use the isolated /udjat-h2/ fixture endpoint without "
                         "query or fragment")
    mode = str(inputs.get("mode") or "")
    if mode not in MODES:
        raise ValueError("mode must be naive or strict")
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
    return {"kind": "h2-header", "digest": digest, "mode": mode,
            "service_url": url,
            "summary": ("one baseline and one CRLF-bearing header value; the "
                        "fixture reports the header names its h1 parser saw"),
            "requests": [{"method": "h2 GET", "url": url, "mode": mode}]}


def execute(project, inputs: dict) -> dict:
    prepared = plan(project, inputs)
    if inputs.get("confirm") != "on" or inputs.get("preview_digest") != prepared["digest"]:
        raise PermissionError("review exact plan and separately confirm")
    context = runtime.current.get()
    if context is None:
        raise PermissionError("audited context required")
    if int(context.get("request_cap") or 0) < 4:
        raise PermissionError("audited request cap does not cover this run")
    context.update(request_count=0)
    try:
        baseline = _received(prepared["service_url"], prepared["mode"], False)
        injected = _received(prepared["service_url"], prepared["mode"], True)
        context["request_count"] = 2
        if baseline.get("contract") != "udjat-h2-inject-v1" or \
                injected.get("contract") != "udjat-h2-inject-v1":
            raise ValueError("fixture contract missing")
        before = [str(name).lower() for name in baseline.get("received") or []]
        after = [str(name).lower() for name in injected.get("received") or []]
        if INJECTED.lower() in after and INJECTED.lower() not in before:
            verdict = "confirmed"
            summary = (f"The h2→h1 converter in {prepared['mode']} mode emitted "
                       "the injected header as its own line; the backend "
                       "parser saw it. Production converter compatibility is "
                       "unverified.")
        else:
            verdict = "not_found"
            summary = ("The injected header did not reach the backend parser "
                       f"in {prepared['mode']} mode.")
        evidence = {"mode": prepared["mode"], "baseline": baseline,
                    "injected": injected,
                    "coverage": "isolated converter only; no CDN or production "
                                "proxy claim"}
    except (OSError, ValueError, PermissionError, TimeoutError) as exc:
        verdict = "inconclusive"
        summary = f"Stopped: {type(exc).__name__}: {exc}"
        evidence = {"mode": prepared["mode"]}
    return {"verdict": verdict, "summary": summary, "evidence": evidence}


__all__ = ["plan", "execute", "MODES"]
