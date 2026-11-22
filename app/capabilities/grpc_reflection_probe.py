"""gRPC server reflection: the service catalogue answered without auth.

The HTTP transport in :class:`~app.capabilities.base.Context` is HTTP/1.1 and
cannot carry a gRPC call.  This module speaks HTTP/2 directly with ``h2`` (the
same library the browser layer already depends on) and sends one read-only
reflection request: ``list_services``.  It does not call any application
method, does not send a message and does not open a stream beyond the single
request/response pair.

The endpoint is explicit (``settings.grpc_url``), because a gRPC listener is
usually not on the web origin and guessing a port would be a scan of the host,
not a test of the service.  No URL means the module does not apply and returns
no result.

Verdicts:
  * service names returned -> ``confirmed`` (the catalogue is public);
  * gRPC status 12 / error_response -> ``negative`` (reflection disabled);
  * TCP/TLS/HTTP2 failure -> ``inconclusive`` or ``blocked`` with the reason.
"""
from __future__ import annotations

import socket
import ssl
import struct
import time
from urllib.parse import urlsplit

from app.capabilities.base import Context, READ_ONLY, Result

NAME = "grpc_reflection_probe"
CATEGORY = "API"
MODE = "probe"
# Speaks HTTP/2 directly rather than through Context; the declaration records
# that the single list_services call is a read.
INTENT = READ_ONLY

_V1ALPHA = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"
_V1 = "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"


# -- protobuf ------------------------------------------------------------
def _varint(buf: bytes, i: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if i >= len(buf):
            raise ValueError("truncated varint")
        byte = buf[i]
        i += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, i
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def _fields(buf: bytes):
    i = 0
    while i < len(buf):
        key, i = _varint(buf, i)
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, i = _varint(buf, i)
            yield field, wire, value
        elif wire == 2:
            size, i = _varint(buf, i)
            if i + size > len(buf):
                raise ValueError("truncated length-delimited field")
            yield field, wire, buf[i:i + size]
            i += size
        elif wire == 5:
            yield field, wire, buf[i:i + 4]
            i += 4
        elif wire == 1:
            yield field, wire, buf[i:i + 8]
            i += 8
        else:
            raise ValueError(f"unsupported wire type {wire}")


def _service_names(message: bytes) -> list[str]:
    """Extract list_services_response.service[].name from a response."""
    names: list[str] = []
    for field, wire, value in _fields(message):
        if field != 6 or wire != 2:
            continue
        for inner_field, inner_wire, service in _fields(value):
            if inner_field != 1 or inner_wire != 2:
                continue
            for name_field, name_wire, name in _fields(service):
                if name_field == 1 and name_wire == 2:
                    try:
                        names.append(name.decode("utf-8", "replace"))
                    except Exception:
                        pass
    return names


def _reflection_error(message: bytes) -> str:
    for field, wire, value in _fields(message):
        if field == 7 and wire == 2:
            code = 0
            text = ""
            for inner_field, inner_wire, inner in _fields(value):
                if inner_field == 1 and inner_wire == 0:
                    code = int(inner)
                elif inner_field == 2 and inner_wire == 2:
                    text = inner.decode("utf-8", "replace")
            return f"error_response code={code} message={text!r}"
    return ""


# -- HTTP/2 transport ----------------------------------------------------
def _header_text(value) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _connect(parts, host: str, port: int, timeout: float):
    import h2.config
    import h2.connection

    raw = socket.create_connection((host, port), timeout=timeout)
    sock = raw
    try:
        if parts.scheme == "https":
            context = ssl.create_default_context()
            context.set_alpn_protocols(["h2"])
            sock = context.wrap_socket(raw, server_hostname=host)
            if sock.selected_alpn_protocol() != "h2":
                raise ValueError(
                    f"TLS completed without HTTP/2 (ALPN="
                    f"{sock.selected_alpn_protocol()!r})")
        config = h2.config.H2Configuration(client_side=True,
                                           header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=config)
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())
        return sock, conn
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _read_stream(sock, conn, stream_id: int,
                 timeout: float) -> tuple[bytes, dict, dict, bool]:
    body = b""
    headers: dict[str, str] = {}
    trailers: dict[str, str] = {}
    ended = False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            data = sock.recv(65535)
        except socket.timeout:
            break
        if not data:
            break
        events = conn.receive_data(data)
        for event in events:
            name = type(event).__name__
            if name == "ResponseReceived":
                headers = {_header_text(k): _header_text(v)
                           for k, v in event.headers}
            elif name == "DataReceived":
                body += event.data
                conn.acknowledge_received_data(
                    event.flow_controlled_length, stream_id)
            elif name == "TrailersReceived":
                trailers = {_header_text(k): _header_text(v)
                            for k, v in event.headers}
            elif name in ("StreamEnded", "StreamReset"):
                ended = True
        pending = conn.data_to_send()
        if pending:
            sock.sendall(pending)
        if ended:
            break
    return body, headers, trailers, ended


def _one_call(sock, conn, scheme: str, authority: str, path: str,
              timeout: float) -> tuple[bytes, dict, dict, bool]:
    stream_id = conn.get_next_available_stream_id()
    conn.send_headers(stream_id, [
        (":method", "POST"),
        (":scheme", scheme),
        (":authority", authority),
        (":path", path),
        ("content-type", "application/grpc"),
        ("te", "trailers"),
        ("grpc-accept-encoding", "identity"),
        ("user-agent", "udjat-grpc-reflection/1.0"),
    ], end_stream=False)
    # ServerReflectionRequest{list_services: ""} -> field 7, wire type 2.
    request = b"\x3a\x00"
    frame = b"\x00" + struct.pack(">I", len(request)) + request
    conn.send_data(stream_id, frame, end_stream=True)
    sock.sendall(conn.data_to_send())
    return _read_stream(sock, conn, stream_id, timeout)


def _grpc_messages(body: bytes) -> list[bytes]:
    out = []
    i = 0
    while i + 5 <= len(body):
        compressed = body[i]
        size = struct.unpack(">I", body[i + 1:i + 5])[0]
        i += 5
        if i + size > len(body):
            break
        if compressed == 0:
            out.append(body[i:i + size])
        i += size
    return out


def run(ctx: Context) -> list[Result]:
    target = str(ctx.setting("grpc_url") or "").strip()
    if not target:
        return []

    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return [Result(
            NAME, CATEGORY, "blocked",
            "settings.grpc_url must be an absolute http(s) endpoint",
            f"grpc_url={target!r}")]

    if ctx.project is not None:
        try:
            from app import scope

            scope.check_or_raise(target, ctx.project.project_dir)
        except Exception as exc:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The gRPC endpoint is outside the authorised scope",
                f"{type(exc).__name__}: {exc}", url=target)]

    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    authority = parts.netloc

    try:
        import h2.connection  # noqa: F401
    except Exception as exc:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The h2 library is required for a gRPC reflection request",
            f"{type(exc).__name__}: {exc}")]

    attempts: list[str] = []
    for path in (_V1ALPHA, _V1):
        sock = None
        try:
            sock, conn = _connect(parts, host, port, ctx.timeout)
            body, headers, trailers, _ended = _one_call(
                sock, conn, parts.scheme, authority, path, ctx.timeout)
        except ValueError as exc:  # TLS negotiated something other than h2
            return [Result(
                NAME, CATEGORY, "inconclusive",
                "TLS completed without negotiating HTTP/2",
                f"{host}:{port}: {exc}", url=target)]
        except OSError as exc:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The gRPC endpoint did not accept a connection",
                f"{host}:{port}: {type(exc).__name__}: {exc}", url=target)]
        except Exception as exc:
            return [Result(
                NAME, CATEGORY, "inconclusive",
                "The HTTP/2 gRPC exchange failed",
                f"{path}: {type(exc).__name__}: {exc}", url=target)]
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

        status = str(trailers.get("grpc-status", ""))
        messages = _grpc_messages(body)
        names: list[str] = []
        error = ""
        for message in messages:
            try:
                names.extend(_service_names(message))
                error = error or _reflection_error(message)
            except ValueError:
                # A malformed frame is not a finding and must not stop the
                # second service name from being tried.
                continue
        attempts.append(
            f"{path}: http={headers.get(':status', '-')} "
            f"grpc-status={status or '-'} bytes={len(body)} names={len(names)}")
        if names:
            return [Result(
                NAME, CATEGORY, "confirmed",
                "gRPC server reflection lists the service catalogue anonymously",
                "; ".join(attempts) + f"; services={sorted(set(names))[:20]}",
                url=target,
                raw={"services": sorted(set(names)), "path": path})]
        if error:
            return [Result(
                NAME, CATEGORY, "negative",
                "Reflection is enabled but returned an error response",
                "; ".join(attempts) + f"; {error}", url=target)]
        if status not in ("", "0", "12"):
            return [Result(
                NAME, CATEGORY, "inconclusive",
                "The reflection call returned a non-zero gRPC status",
                "; ".join(attempts), url=target)]
        # status 12 = UNIMPLEMENTED: try the newer service name once.
    return [Result(
        NAME, CATEGORY, "negative",
        "The endpoint answered HTTP/2 but does not serve reflection",
        "; ".join(attempts) or "no response frames", url=target)]
