"""Generic WebSocket / Socket.IO probe.

Raw frames cover plain WebSocket endpoints.  ``socketio`` mode performs the
minimal Engine.IO/Socket.IO v4 handshake and turns ``{"event": ..., "data":
...}`` entries into ``42["event",data]`` frames, which is how browser clients
emit events.  The caller is responsible for scope, origin and the mutation
gate; this module only speaks the protocol.
"""
from __future__ import annotations

import json
import time

MAX_FRAMES = 200
MAX_FRAME_CHARS = 8000


class WsProbeError(ValueError):
    """Messages or mode are malformed."""


def parse_messages(raw) -> list[str]:
    """Parse a JSON array of raw strings or {event, data} objects."""
    if raw in (None, "", []):
        return []
    if isinstance(raw, str):
        try:
            doc = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise WsProbeError("messages must be a JSON array") from exc
    else:
        doc = raw
    if not isinstance(doc, list):
        raise WsProbeError("messages must be a JSON array")
    frames: list[str] = []
    for item in doc:
        if isinstance(item, str):
            frames.append(item)
        elif isinstance(item, dict) and item.get("event"):
            payload = item.get("data")
            frames.append("42" + json.dumps(
                [str(item["event"]), payload], separators=(",", ":"),
                ensure_ascii=False))
        else:
            raise WsProbeError(
                "each message must be a string or an object with an event")
    if len(frames) > MAX_FRAMES:
        raise WsProbeError(f"at most {MAX_FRAMES} messages per probe")
    return frames


def _text(frame) -> str:
    if isinstance(frame, bytes):
        return frame.decode("utf-8", "replace")[:MAX_FRAME_CHARS]
    return str(frame)[:MAX_FRAME_CHARS]


def run(url: str, messages, mode: str = "raw",
        headers: dict[str, str] | None = None, wait: float = 1.5,
        timeout: float = 10.0) -> dict:
    """Connect, send frames, collect replies for ``wait`` seconds."""
    mode = (mode or "raw").lower()
    if mode not in ("raw", "socketio"):
        raise WsProbeError("mode must be 'raw' or 'socketio'")
    frames = parse_messages(messages)
    received: list[str] = []
    error = ""
    started = time.monotonic()
    try:
        from websockets.sync.client import connect
    except ImportError:  # pragma: no cover - dependency is in requirements
        return {"ok": False, "url": url, "mode": mode, "sent": frames,
                "received": [], "error": "websockets is not installed",
                "elapsed_ms": 0}

    try:
        with connect(url, additional_headers=headers or {},
                     open_timeout=timeout, close_timeout=2) as socket:
            if mode == "socketio":
                received.append(_text(socket.recv(timeout=timeout)))
                socket.send("40")
                received.append(_text(socket.recv(timeout=timeout)))
            for frame in frames:
                socket.send(frame)
            deadline = time.monotonic() + max(0.0, wait)
            while time.monotonic() < deadline:
                remaining = max(0.05, deadline - time.monotonic())
                try:
                    received.append(_text(socket.recv(timeout=remaining)))
                except TimeoutError:
                    break
    except Exception as exc:  # connection/protocol errors are a result
        error = f"{type(exc).__name__}: {exc}"
    return {
        "ok": not error,
        "url": url,
        "mode": mode,
        "sent": frames,
        "received": received,
        "error": error,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
    }
