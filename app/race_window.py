"""Precise-timing request races, measured against an isolated fixture only.

Two published techniques, one measurement:

* **single-packet** — all requests are written to one connection in a single
  ``sendall``, so they arrive inside one TCP segment and the server's accept
  loop sees them back to back;
* **last-byte-sync** — one connection per request, every request is written
  except its final byte, and a barrier releases the last byte on all
  connections at once.

The verdict never comes from "it felt simultaneous".  The fixture contract
(``udjat-framing``-style) answers with the counter value it *read* before the
delay and the value it *accepted* after it.  Two requests that read the same
value inside the window are a limit-overrun observation; the sequential
baseline sent in the same run must show none, which is what rules out a bad
fixture.  A race window is a timing fact, not an exploitation claim: nothing here
proves what a real application would do with two accepted writes.

Safety: loopback only unless the operator acknowledges a dedicated service and
impact; the path must be the isolated ``/udjat-race/`` fixture endpoint; the
batch is capped at 30 requests; an audited runtime context with a matching
``request_cap`` is mandatory.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from app import runtime, scope, services

MODES = ("single-packet", "last-byte-sync")
MAX_BATCH = 30
MAX_RESPONSE = 65536


def _socket_for(url: str, timeout: float):
    host, port, scheme = services.identity(url)
    plain = socket.create_connection((host, port), timeout=timeout)
    if scheme != "https":
        return plain
    context = ssl.create_default_context()
    return context.wrap_socket(plain, server_hostname=host)


def _request(url: str, index: int, run: str, keep_alive: bool) -> bytes:
    parts = urlsplit(url)
    host, port, scheme = services.identity(url)
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    path = (parts.path or "/").rstrip("/") + f"/{index}"
    connection = "keep-alive" if keep_alive else "close"
    return (f"GET {path} HTTP/1.1\r\nHost: {authority}\r\n"
            f"Connection: {connection}\r\nX-Udjat-Race: {run}\r\n"
            f"Accept: application/json\r\n\r\n").encode("ascii")


class _Reader:
    """One connection's byte stream, so pipelined responses are not lost.

    A single-packet batch puts several responses on one socket; a per-response
    ``recv`` that discards the tail of the first read would parse the second
    response as the third one's header.  The buffer lives here, is consumed by
    exactly ``Content-Length`` bytes each time, and everything after it stays
    for the next call.
    """

    def __init__(self, connection, deadline: float):
        self.connection = connection
        self.deadline = deadline
        self.buffer = bytearray()

    def _fill(self) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("race response deadline exceeded")
        self.connection.settimeout(remaining)
        block = self.connection.recv(4096)
        if not block:
            raise OSError("connection closed before a full response")
        self.buffer.extend(block)
        if len(self.buffer) > MAX_RESPONSE:
            raise OSError("race response exceeds cap")

    def response(self) -> dict:
        while b"\r\n\r\n" not in self.buffer:
            self._fill()
        head, _, rest = bytes(self.buffer).partition(b"\r\n\r\n")
        self.buffer = bytearray(rest)
        lines = head.decode("iso-8859-1").split("\r\n")
        status_line = lines[0].split()
        if len(status_line) < 2 or not status_line[1].isdigit():
            raise OSError("invalid status line")
        headers = {}
        for line in lines[1:]:
            key, sep, value = line.partition(":")
            if sep:
                headers[key.strip().lower()] = value.strip()
        length = int(headers.get("content-length", "0") or 0)
        while len(self.buffer) < length:
            self._fill()
        body = bytes(self.buffer[:length])
        del self.buffer[:length]
        return {"status": int(status_line[1]), "headers": headers,
                "body": body}


def _read_one(connection, deadline: float) -> dict:
    return _Reader(connection, deadline).response()


def _record(response: dict) -> dict:
    try:
        payload = json.loads(response["body"].decode() or "{}")
    except (ValueError, UnicodeError):
        payload = {}
    return {"status": response["status"],
            "read": payload.get("read"),
            "accepted": payload.get("accepted"),
            "contract": payload.get("contract")}


def _single_packet(url: str, count: int, run: str, timeout: float) -> list[dict]:
    connection = _socket_for(url, timeout)
    try:
        wire = b"".join(_request(url, index, run, True) for index in range(count))
        started = time.monotonic()
        connection.sendall(wire)          # one segment, one syscall
        reader = _Reader(connection, started + timeout)
        rows = []
        for _ in range(count):
            row = _record(reader.response())
            row["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
            rows.append(row)
        return rows
    finally:
        connection.close()


def _last_byte_sync(url: str, count: int, run: str,
                    timeout: float) -> list[dict]:
    sockets, pending, rows = [], [], []
    barrier = threading.Barrier(count)
    lock = threading.Lock()
    started = time.monotonic()

    def worker(index: int) -> None:
        connection = _socket_for(url, timeout)
        try:
            wire = _request(url, index, run, False)
            connection.sendall(wire[:-1])          # everything but the last byte
            barrier.wait(timeout=timeout)
            connection.sendall(wire[-1:])
            response = _read_one(connection, started + timeout)
            row = _record(response)
            row["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
            with lock:
                rows.append(row)
        except Exception as exc:                    # one socket must not stop the batch
            with lock:
                rows.append({"status": 0, "error": f"{type(exc).__name__}: {exc}"})
        finally:
            connection.close()

    for index in range(count):
        sockets.append(None)
        thread = threading.Thread(target=worker, args=(index,), daemon=True)
        pending.append(thread)
        thread.start()
    for thread in pending:
        thread.join(timeout=timeout + 5)
    del sockets
    return rows


def _sequential(url: str, count: int, run: str, timeout: float) -> list[dict]:
    rows = []
    for index in range(count):
        connection = _socket_for(url, timeout)
        try:
            connection.sendall(_request(url, index, run, False))
            rows.append(_record(_read_one(connection, time.monotonic() + timeout)))
        finally:
            connection.close()
        time.sleep(0.01)                     # decisively outside the window
    return rows


def plan(project, inputs: dict) -> dict:
    url = str(inputs.get("url") or "")
    scope.check_or_raise(url, project.project_dir)
    host, _port, _scheme = services.identity(url)
    parts = urlsplit(url)
    if parts.query or parts.fragment or not parts.path.startswith("/udjat-race/"):
        raise ValueError("use the isolated /udjat-race/ fixture endpoint "
                         "without query or fragment")
    mode = str(inputs.get("mode") or "")
    if mode not in MODES:
        raise ValueError("unknown race mode")
    try:
        count = int(inputs.get("count") or 10)
    except (TypeError, ValueError):
        raise ValueError("count must be an integer")
    if not 2 <= count <= MAX_BATCH:
        raise ValueError(f"count must be 2..{MAX_BATCH}")
    if inputs.get("isolated") != "on":
        raise PermissionError("isolated instrumented fixture acknowledgement required")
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
    return {"kind": "race_window", "digest": digest, "mode": mode, "count": count,
            "service_url": url,
            "summary": (f"{mode}: one batch of {count} and a sequential "
                        "baseline; confirmation means two requests read the "
                        "same pre-state, not that a write was exploitable."),
            "requests": [{"method": f"GET x{count}", "url": url,
                          "mode": mode}]}


def execute(project, inputs: dict) -> dict:
    prepared = plan(project, inputs)
    if inputs.get("confirm") != "on" or inputs.get("preview_digest") != prepared["digest"]:
        raise PermissionError("review exact plan and separately confirm")
    context = runtime.current.get()
    if context is None:
        raise PermissionError("audited context required")
    if int(context.get("request_cap") or 0) < prepared["count"] * 2 + 2:
        raise PermissionError("audited request cap does not cover this batch")
    context.update(request_count=0)
    run = hashlib.sha256(f"{time.time()}:{prepared['digest']}".encode()).hexdigest()[:16]
    timeout = float(inputs.get("timeout") or 5)
    rows: list[dict] = []
    try:
        baseline = _sequential(prepared["service_url"], prepared["count"], run,
                               timeout)
        if prepared["mode"] == "single-packet":
            batch = _single_packet(prepared["service_url"], prepared["count"],
                                   run, timeout)
        else:
            batch = _last_byte_sync(prepared["service_url"], prepared["count"],
                                    run, timeout)
        row_list = [row for row in batch]
        rows = baseline + row_list
        for row in rows:
            context["request_count"] = int(context.get("request_count") or 0) + 1
            if row.get("status") in (429,) or int(row.get("status") or 0) >= 500:
                raise OSError("service disturbance")
        def reads(window: list[dict]) -> list[int]:
            return [int(row["read"]) for row in window
                    if isinstance(row.get("read"), int)]
        baseline_reads, batch_reads = reads(baseline), reads(row_list)
        if len(baseline_reads) != prepared["count"] or \
                len(batch_reads) != prepared["count"]:
            raise ValueError("fixture did not report a read value for every request")
        baseline_dupes = len(baseline_reads) - len(set(baseline_reads))
        batch_dupes = len(batch_reads) - len(set(batch_reads))
        elapsed = [row["elapsed_ms"] for row in row_list
                   if isinstance(row.get("elapsed_ms"), (int, float))]
        spread = round(max(elapsed) - min(elapsed), 2) if elapsed else 0.0
        if baseline_dupes:
            verdict = "inconclusive"
            summary = ("The sequential baseline already saw duplicate reads; the "
                       "fixture window is too wide to attribute anything to timing.")
        elif batch_dupes:
            verdict = "confirmed"
            summary = (f"{batch_dupes} of {prepared['count']} requests in the "
                       f"{prepared['mode']} batch read the same pre-state "
                       f"(spread {spread} ms); the sequential baseline saw none. "
                       "This is a limit-overrun observation, not an exploit.")
        else:
            verdict = "not_found"
            summary = ("No two requests in the batch read the same pre-state; "
                       "the endpoint did not show a race window with this batch.")
    except (OSError, ValueError, PermissionError, TimeoutError) as exc:
        verdict = "inconclusive"
        summary = f"Stopped: {type(exc).__name__}: {exc}. Timing alone is never confirmation."
    return {"verdict": verdict, "summary": summary,
            "evidence": {"mode": prepared["mode"], "count": prepared["count"],
                         "observations": rows,
                         "coverage": "isolated fixture only; no production "
                                     "timing or exploitability claim"}}


__all__ = ["plan", "execute", "MODES", "MAX_BATCH"]
