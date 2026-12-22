"""mitmproxy addon for Udjat's local MITM proxy.

Loaded by ``mitmdump -s app/proxy_addon.py`` (see ``app/proxy.py`` for the
spawn command).  The addon is deliberately dependency-free beyond mitmproxy
and the Python standard library: it reports every request and response to the
local dashboard over HTTP, waits for the operator's decision when the server
says to intercept, and applies edits only from that decision.

If the dashboard callback is unreachable, requests fail closed (synthetic
503); responses already received from the target pass through unchanged
unless a decision was requested (then the wait fails closed as a 502).  The
server is the only place that evaluates .scope, the mutation gate and the
intercept rules.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

try:  # imported without mitmproxy in the dashboard's unit-test venv
    from mitmproxy import http
except Exception:  # pragma: no cover - exercised only with mitmproxy installed
    http = None

MAX_EDIT_BODY = 2 * 1024 * 1024
POLL_INTERVAL = 0.25
APPLY_STRIP_HEADERS = frozenset({
    "content-length", "transfer-encoding", "proxy-connection",
    "proxy-authorization",
})


class CallbackError(RuntimeError):
    """The dashboard callback failed or returned an error."""


def _project() -> str:
    return os.environ.get("UDJAT_PROXY_PROJECT", "")


def _callback_base() -> str:
    return os.environ.get(
        "UDJAT_PROXY_CALLBACK", "http://127.0.0.1:8000").rstrip("/")


def _callback_headers() -> dict:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Udjat-Proxy-Token": os.environ.get("UDJAT_PROXY_TOKEN", ""),
        "Origin": _callback_base(),
        "Sec-Fetch-Site": "same-origin",
    }
    access = os.environ.get("UDJAT_ACCESS_TOKEN", "")
    if access:
        raw = base64.b64encode(("operator:" + access).encode("utf-8")).decode("ascii")
        headers["Authorization"] = "Basic " + raw
    return headers


def _call(path: str, payload=None, method: str | None = None,
          timeout: float = 15.0) -> dict:
    url = _callback_base() + path
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, headers=_callback_headers(),
        method=method or ("POST" if data is not None else "GET"))
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
            return json.loads(body.decode("utf-8")) if body else {}
    except urllib.error.HTTPError as exc:
        parsed = {}
        try:
            parsed = json.loads(exc.read().decode("utf-8"))
        except Exception:
            parsed = {}
        finally:
            try:
                exc.close()
            except Exception:
                pass
        message = parsed.get("error") if isinstance(parsed, dict) else ""
        raise CallbackError(str(message or f"dashboard HTTP {exc.code}")) from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise CallbackError(f"dashboard callback failed: {exc}") from exc


def _pairs(headers) -> list:
    try:
        return [[str(name), str(value)] for name, value in headers.items(multi=True)]
    except Exception:
        return [[str(name), str(value)] for name, value in headers.items()]


def _b64(data: bytes | None) -> str:
    return base64.b64encode(data or b"").decode("ascii")


def _block_response(flow, status: int, message: str) -> None:
    if http is None:  # unit tests patch the reaction, not the response class
        raise RuntimeError("mitmproxy is not available")
    flow.response = http.Response.make(
        int(status), str(message).encode("utf-8"),
        {"Content-Type": "text/plain; charset=utf-8",
         "Cache-Control": "no-store", "X-Udjat-Proxy": "blocked"})
    flow.metadata["udjat_skip_response"] = True


def _apply_request_edits(flow, edits: dict) -> None:
    old_host = flow.request.headers.get("host", "") or ""
    method = str(edits.get("method") or flow.request.method).upper()
    url = str(edits.get("url") or flow.request.pretty_url)
    flow.request.method = method
    flow.request.url = url
    new_host = urllib.parse.urlsplit(url).netloc
    headers = edits.get("headers") or []
    flow.request.headers.clear()
    have_host = False
    for pair in headers:
        name, value = str(pair[0]), str(pair[1])
        lname = name.lower()
        if lname in APPLY_STRIP_HEADERS:
            continue
        if lname == "host":
            have_host = True
            # A URL edit updates Host unless the operator typed a custom Host.
            if value == old_host:
                value = new_host
        flow.request.headers.add(name, value)
    if not have_host:
        flow.request.headers["host"] = new_host
    body = base64.b64decode(edits.get("body_b64") or "") \
        if edits.get("body_b64") else b""
    if body:
        flow.request.content = body
    elif method in ("POST", "PUT", "PATCH"):
        flow.request.headers["content-length"] = "0"
        flow.request.raw_content = b""
    else:
        flow.request.raw_content = b""
    flow.metadata["udjat_intercepted"] = True


def _apply_response_edits(flow, edits: dict) -> None:
    flow.response.status_code = int(edits.get("status") or flow.response.status_code)
    headers = edits.get("headers") or []
    flow.response.headers.clear()
    for pair in headers:
        name, value = str(pair[0]), str(pair[1])
        if name.lower() in ("content-length", "transfer-encoding"):
            continue
        flow.response.headers.add(name, value)
    body = base64.b64decode(edits.get("body_b64") or "") \
        if edits.get("body_b64") else b""
    # mitmproxy's content setter re-applies Content-Encoding if it is present
    # and always recalculates Content-Length.
    flow.response.content = body


def _response_block(flow, status: int, message: str) -> None:
    if http is None:
        raise RuntimeError("mitmproxy is not available")
    flow.response = http.Response.make(
        int(status), str(message).encode("utf-8"),
        {"Content-Type": "text/plain; charset=utf-8",
         "Cache-Control": "no-store", "X-Udjat-Proxy": "blocked"})


class UdjatProxyAddon:
    async def _wait(self, tx_id: str, wait_seconds: float) -> dict:
        project = _project()
        deadline = time.monotonic() + max(1.0, float(wait_seconds or 300.0))
        while True:
            if time.monotonic() >= deadline:
                try:
                    return await asyncio.to_thread(
                        _call,
                        f"/api/proxy/{project}/tx/{tx_id}/timeout",
                        {}, "POST")
                except Exception:
                    return {"state": "timeout"}
            try:
                state = await asyncio.to_thread(
                    _call, f"/api/proxy/{project}/tx/{tx_id}", None, "GET")
            except Exception as exc:
                return {"state": "drop",
                        "note": f"dashboard unreachable while waiting: {exc}"}
            if state.get("state") != "pending":
                return state
            await asyncio.sleep(POLL_INTERVAL)

    async def request(self, flow) -> None:
        payload = {
            "kind": "request",
            "method": flow.request.method.upper(),
            "url": flow.request.pretty_url,
            "headers": _pairs(flow.request.headers),
        }
        try:
            body = flow.request.content or b""
        except Exception:
            body = flow.request.raw_content or b""
        if len(body) > MAX_EDIT_BODY:
            payload["body_omitted"] = True
            payload["body_b64"] = ""
        else:
            payload["body_b64"] = _b64(body)
        try:
            decision = await asyncio.to_thread(
                _call, f"/api/proxy/{_project()}/incoming", payload)
        except Exception as exc:
            _block_response(
                flow, 503,
                f"Udjat MITM proxy blocked this request: dashboard "
                f"unreachable ({exc})")
            return
        action = decision.get("action") if isinstance(decision, dict) else ""
        if action == "continue":
            return
        if action == "block":
            _block_response(
                flow, int(decision.get("status") or 403),
                str(decision.get("body") or decision.get("message")
                    or "Blocked by Udjat MITM proxy."))
            return
        if action != "intercept":
            _block_response(flow, 502, "Udjat proxy returned an unknown action.")
            return
        state = await self._wait(
            str(decision.get("tx_id") or ""),
            float(decision.get("wait_seconds") or 300.0))
        outcome = state.get("state") if isinstance(state, dict) else ""
        if outcome == "forward":
            _apply_request_edits(flow, state.get("edits") or {})
            return
        if outcome == "drop":
            _block_response(flow, 502, "Dropped in Udjat Intercept.")
            return
        if outcome == "timeout":
            _block_response(
                flow, 504,
                "Udjat Intercept timed out waiting for the operator.")
            return
        _block_response(flow, 502, "Udjat Intercept returned an unknown decision.")

    async def response(self, flow) -> None:
        if flow.metadata.get("udjat_skip_response"):
            return
        if flow.response is None:
            return
        if flow.response.status_code == 101:
            return
        try:
            body = flow.response.get_content(strict=False) or b""
        except Exception:
            body = flow.response.raw_content or b""
        try:
            req_body = flow.request.content or b""
            if len(req_body) > MAX_EDIT_BODY:
                req_body = None
        except Exception:
            req_body = None
        payload = {
            "kind": "response",
            "method": flow.request.method.upper(),
            "url": flow.request.pretty_url,
            "request_headers": _pairs(flow.request.headers),
            "request_body_b64": _b64(req_body) if req_body is not None else "",
            "status": int(flow.response.status_code),
            "headers": _pairs(flow.response.headers),
        }
        if len(body) > MAX_EDIT_BODY:
            payload["body_omitted"] = True
            payload["body_b64"] = ""
        else:
            payload["body_b64"] = _b64(body)
        try:
            decision = await asyncio.to_thread(
                _call, f"/api/proxy/{_project()}/incoming", payload)
        except Exception:
            # The request was already authorised and sent; leave its response
            # untouched when the dashboard disappears during response handling.
            return
        action = decision.get("action") if isinstance(decision, dict) else ""
        if action == "continue":
            return
        if action == "block":
            _response_block(
                flow, int(decision.get("status") or 403),
                str(decision.get("body") or decision.get("message")
                    or "Blocked by Udjat MITM proxy."))
            return
        if action != "intercept":
            _response_block(flow, 502, "Udjat proxy returned an unknown action.")
            return
        state = await self._wait(
            str(decision.get("tx_id") or ""),
            float(decision.get("wait_seconds") or 300.0))
        outcome = state.get("state") if isinstance(state, dict) else ""
        if outcome == "forward":
            _apply_response_edits(flow, state.get("edits") or {})
            return
        if outcome == "drop":
            _response_block(flow, 502, "Response dropped in Udjat Intercept.")
            return
        if outcome == "timeout":
            _response_block(
                flow, 504,
                "Udjat Intercept timed out waiting for the operator.")
            return
        _response_block(flow, 502, "Udjat Intercept returned an unknown decision.")


addons = [UdjatProxyAddon()]
