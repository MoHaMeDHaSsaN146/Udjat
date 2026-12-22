"""Burp-style MITM proxy: local mitmdump child, project CA, intercept queue.

The proxy engine is mitmproxy's ``mitmdump``, started on demand as a child
process bound to ``127.0.0.1`` only.  ``app/proxy_addon.py`` (loaded with
``-s``) reports every request and response to this module through the local
dashboard before it is forwarded.  The dashboard is the single policy point:

* **scope** — ``scope.check_or_raise`` runs before any request is queued or
  forwarded; an out-of-scope host gets a synthetic 403 and mitmproxy's lazy
  connection strategy means the target is never contacted;
* **mutation gate** — non-safe methods (anything except GET/HEAD/OPTIONS) must
  pass ``mutation.permit`` before the request is queued and again when the
  operator forwards it, including when an edit turns a safe request into a
  state-changing one.  The proxy's ``allow_unsafe_methods`` setting (on by
  default) gives the gate an explicit operator approval for in-scope hosts, so
  manual work does not need a System-policy change for every host; the gate
  still audits every decision.  Turn the setting off to fall back to the
  System policy;
* **intercept** — requests and/or responses pause in a bounded in-memory queue
  until the operator forwards them (with optional method/URL/headers/body or
  status/headers/body edits), drops them, or the wait timeout expires;
* **Repeater hand-off** — a paused or finished capture can be opened in the
  existing manual Interceptor; Cookie/Authorization and hop-by-hop headers are
  kept server-side and are not copied into the Repeater form.

Bodies of up to ``MAX_BODY`` bytes can be intercepted and edited.  Larger
bodies are refused for requests (413) and passed through untouched for
responses.  All state is per project and lives in process memory, except the
CA directory (``<project>/proxy-ca``) and the pid/log files.  Raw pending
headers are shown only to the local dashboard operator; history rows are
redacted at the render boundary like every other dashboard surface.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
import urllib.parse
from collections import OrderedDict, deque
from pathlib import Path

from app import mutation, probe_http, scope, sessions

log = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PORT = 8081
DEFAULT_TIMEOUT = 300.0
MIN_TIMEOUT = 5.0
MAX_TIMEOUT = 3600.0
MAX_BODY = 2 * 1024 * 1024
MAX_HEADER_BYTES = 64 * 1024
MAX_HEADERS = 100
MAX_QUEUE = 100
MAX_HISTORY = 100
MAX_DECISIONS = 200
DECISION_TTL = 600.0
MAX_CAPTURES = 50
CA_CERT_FILES = {
    "mitmproxy-ca-cert.cer": "application/x-x509-ca-cert",
    "mitmproxy-ca-cert.pem": "application/x-pem-file",
}
STATIC_EXTENSIONS = frozenset({
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".avif", ".bmp", ".woff", ".woff2", ".ttf", ".otf",
    ".eot", ".mp4", ".webm", ".mp3", ".ogg", ".wav", ".wasm",
})
STATIC_CONTENT_TYPES = frozenset({
    "text/css", "text/javascript", "application/javascript",
    "application/x-javascript", "application/ecmascript", "text/ecmascript",
    "application/font-woff", "application/font-woff2",
    "application/vnd.ms-fontobject", "application/wasm",
})
STATIC_CONTENT_PREFIXES = ("image/", "font/", "video/", "audio/")
REPEATER_OMIT_HEADERS = frozenset({
    "cookie", "authorization", "proxy-authorization", "set-cookie", "host",
    "content-length", "connection", "accept-encoding", "transfer-encoding",
    "proxy-connection", "expect",
})
PROXY_APPROVAL = "MITM proxy: operator enabled non-safe methods for in-scope hosts"
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_LOCK = threading.RLock()
_SESSIONS: dict[str, dict] = {}


class ProxyError(ValueError):
    """A proxy action is invalid, out of scope or refused by the gate."""


class ProxyAuthError(PermissionError):
    """The mitmdump addon supplied a missing, stale or wrong session token."""


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _default_config() -> dict:
    return {
        "port": DEFAULT_PORT,
        "intercept_requests": True,
        "intercept_responses": False,
        "skip_static": True,
        "allow_unsafe_methods": True,
        "timeout": DEFAULT_TIMEOUT,
    }


def _new_session(project) -> dict:
    return {
        "project_dir": str(project.project_dir),
        "config": _default_config(),
        "process": None,
        "token": "",
        "pid": None,
        "started_at": "",
        "callback": "",
        "last_error": "",
        "pending": OrderedDict(),
        "decisions": OrderedDict(),
        "captures": OrderedDict(),
        "history": deque(maxlen=MAX_HISTORY),
    }


def _peek(project) -> dict | None:
    sess = _SESSIONS.get(project.name)
    if sess is not None and sess.get("project_dir") != str(project.project_dir):
        proc = sess.get("process")
        if proc is not None and proc.poll() is None:
            return None
        _SESSIONS.pop(project.name, None)
        return None
    return sess


def _session(project) -> dict:
    sess = _peek(project)
    if sess is None:
        sess = _new_session(project)
        _SESSIONS[project.name] = sess
    return sess


def _is_running(sess: dict | None) -> bool:
    if not sess:
        return False
    proc = sess.get("process")
    return proc is not None and proc.poll() is None


def _refresh(sess: dict) -> None:
    proc = sess.get("process")
    if proc is not None:
        code = proc.poll()
        if code is not None:
            sess["process"] = None
            sess["pid"] = None
            sess["token"] = ""
            sess["last_error"] = f"mitmdump exited (code {code})"
            for tx in list(sess["pending"].values()):
                _finish_tx(sess, tx, "drop", "drop",
                           note="the proxy process exited")
            sess["pending"].clear()


def _terminate_process(proc) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
    except OSError:
        pass


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _looks_like_mitmdump(pid: int) -> bool:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return b"mitmdump" in raw and b"proxy_addon.py" in raw


def _kill_stale(project) -> None:
    """Terminate a mitmdump left behind by a hard server exit, if any."""
    pid_path = Path(project.project_dir) / "proxy.pid"
    pid = 0
    try:
        data = json.loads(pid_path.read_text(encoding="utf-8"))
        pid = int(data.get("pid") or 0)
    except (OSError, ValueError, TypeError):
        pid = 0
    if pid and pid != os.getpid() and _looks_like_mitmdump(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and _pid_alive(pid):
            time.sleep(0.05)
        if _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    try:
        pid_path.unlink()
    except OSError:
        pass


def _wait_ready(proc, port: int, log_path: Path, timeout: float = 6.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        code = proc.poll()
        if code is not None:
            raise ProxyError(
                f"mitmdump exited early (code {code}); see {Path(log_path).name}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                pass
        except OSError:
            time.sleep(0.1)
            continue
        ca_cert = Path(log_path).parent / "proxy-ca" / "mitmproxy-ca-cert.cer"
        ca_deadline = time.monotonic() + 1.5
        while time.monotonic() < ca_deadline and not ca_cert.is_file():
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        return
    raise ProxyError(
        f"mitmdump did not listen on 127.0.0.1:{port} within {timeout:.0f}s; "
        f"see {Path(log_path).name}")


def engine_available() -> bool:
    return shutil.which("mitmdump") is not None


def ca_dir_for(project) -> Path:
    return Path(project.project_dir) / "proxy-ca"


def ca_ready(project) -> bool:
    return (ca_dir_for(project) / "mitmproxy-ca-cert.cer").is_file()


def ca_file(project, filename: str):
    """Return (path, media_type) for a safe, whitelisted public CA cert file.

    Only the certificate files are downloadable; ``mitmproxy-ca.pem`` and the
    p12 bundle contain the private key and are never served.
    """
    media = CA_CERT_FILES.get(str(filename))
    if not media:
        return None
    path = ca_dir_for(project) / str(filename)
    if not path.is_file():
        return None
    return path, media


def ca_urls(project) -> dict:
    base = f"/projects/{project.name}/proxy/ca/"
    return {
        "cer": base + "mitmproxy-ca-cert.cer",
        "pem": base + "mitmproxy-ca-cert.pem",
    }


def _log_tail(project, max_bytes: int = 4000) -> str:
    path = Path(project.project_dir) / "proxy.log"
    try:
        with path.open("rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            data = fh.read()
    except OSError:
        return ""
    lines = [sessions.redact_text(line) for line in
             data.decode("utf-8", errors="replace").splitlines()[-15:]]
    return "\n".join(lines)


def configure(project, *, intercept_requests=None, intercept_responses=None,
              skip_static=None, allow_unsafe_methods=None,
              timeout=None) -> dict:
    """Update intercept/policy rules for the next request (no restart)."""
    value = None
    if timeout is not None:
        try:
            value = float(timeout)
        except (TypeError, ValueError) as exc:
            raise ProxyError("timeout must be a number of seconds") from exc
        if not MIN_TIMEOUT <= value <= MAX_TIMEOUT:
            raise ProxyError(
                f"timeout must be between {MIN_TIMEOUT:.0f} and "
                f"{MAX_TIMEOUT:.0f} seconds")
    with _LOCK:
        sess = _session(project)
        cfg = sess["config"]
        if intercept_requests is not None:
            cfg["intercept_requests"] = bool(intercept_requests)
        if intercept_responses is not None:
            cfg["intercept_responses"] = bool(intercept_responses)
        if skip_static is not None:
            cfg["skip_static"] = bool(skip_static)
        if allow_unsafe_methods is not None:
            cfg["allow_unsafe_methods"] = bool(allow_unsafe_methods)
        if value is not None:
            cfg["timeout"] = value
        return dict(cfg)


def start(project, port=None, callback: str | None = None) -> dict:
    """Spawn mitmdump on 127.0.0.1 with the addon and wait until it listens."""
    with _LOCK:
        sess = _session(project)
        _refresh(sess)
        if _is_running(sess):
            raise ProxyError(
                f"proxy is already running on 127.0.0.1:{sess['config']['port']}")
        _terminate_process(sess.get("process"))
        sess["process"] = None
        sess["pid"] = None
        sess["token"] = ""
        sess["last_error"] = ""
        _kill_stale(project)
        if port not in (None, ""):
            try:
                chosen = int(port)
            except (TypeError, ValueError) as exc:
                raise ProxyError("port must be a number between 1024 and 65535") from exc
            if not 1024 <= chosen <= 65535:
                raise ProxyError("port must be between 1024 and 65535")
        else:
            chosen = int(sess["config"].get("port") or DEFAULT_PORT)
        binary = shutil.which("mitmdump")
        if not binary:
            raise ProxyError(
                "mitmdump is not installed; the MITM proxy needs mitmproxy "
                "on the server")
        token = secrets.token_urlsafe(24)
        callback_base = str(
            callback or os.environ.get("UDJAT_PROXY_CALLBACK")
            or "http://127.0.0.1:8000").rstrip("/")
        addon_path = Path(__file__).resolve().with_name("proxy_addon.py")
        ca_dir = ca_dir_for(project)
        ca_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(ca_dir, 0o700)
        except OSError:
            pass
        log_path = Path(project.project_dir) / "proxy.log"
        env = os.environ.copy()
        env.update({
            "UDJAT_PROXY_PROJECT": project.name,
            "UDJAT_PROXY_CALLBACK": callback_base,
            "UDJAT_PROXY_TOKEN": token,
        })
        cmd = [
            binary, "-q",
            "--set", f"confdir={ca_dir}",
            "--set", "connection_strategy=lazy",
            "--listen-host", "127.0.0.1",
            "--listen-port", str(chosen),
            "-s", str(addon_path),
        ]
        # Optional private CA bundle for upstream HTTPS verification (internal
        # targets); verification stays enabled.  Never disables verification.
        upstream_ca = os.environ.get("UDJAT_PROXY_UPSTREAM_CA", "").strip()
        if upstream_ca:
            cmd += ["--set", f"ssl_verify_upstream_trusted_ca={upstream_ca}"]
        try:
            with log_path.open("ab") as log_fh:
                proc = subprocess.Popen(
                    cmd, cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL,
                    stdout=log_fh, stderr=subprocess.STDOUT,
                    start_new_session=True)
        except OSError as exc:
            raise ProxyError(f"could not start mitmdump: {exc}") from exc
        sess["config"]["port"] = chosen
        sess["token"] = token
        sess["callback"] = callback_base
        try:
            _wait_ready(proc, chosen, log_path)
        except ProxyError as exc:
            _terminate_process(proc)
            sess["token"] = ""
            sess["last_error"] = str(exc)
            raise
        sess["process"] = proc
        sess["pid"] = proc.pid
        sess["started_at"] = _utc_now()
        try:
            (Path(project.project_dir) / "proxy.pid").write_text(
                json.dumps({"pid": proc.pid, "port": chosen}), encoding="utf-8")
        except OSError:
            pass
        log.warning("MITM proxy started for %s on 127.0.0.1:%s (pid %s)",
                    project.name, chosen, proc.pid)
        return {"running": True, "pid": proc.pid, "port": chosen,
                "ca_ready": ca_ready(project)}


def stop(project) -> dict:
    """Stop the proxy process and drop still-paused transactions."""
    with _LOCK:
        sess = _SESSIONS.get(project.name)
        if sess is not None and sess.get("project_dir") != str(project.project_dir):
            sess = None
        if sess is not None:
            proc = sess.get("process")
            if proc is not None:
                _terminate_process(proc)
            sess["process"] = None
            sess["pid"] = None
            sess["token"] = ""
            for tx in list(sess["pending"].values()):
                _finish_tx(sess, tx, "drop", "drop", note="proxy stopped")
            sess["pending"].clear()
            log.warning("MITM proxy stopped for %s", project.name)
        _kill_stale(project)
        return {"running": False, "pid": None,
                "port": int((sess or {}).get("config", {}).get("port")
                            or DEFAULT_PORT)}


def stop_all() -> None:
    """Stop every proxy process in this server process (used on restart)."""
    with _LOCK:
        for name, sess in list(_SESSIONS.items()):
            _terminate_process(sess.get("process"))
            project_dir = sess.get("project_dir")
            if project_dir:
                try:
                    (Path(project_dir) / "proxy.pid").unlink()
                except OSError:
                    pass
            _SESSIONS.pop(name, None)


# ---- validation helpers -------------------------------------------------

def validate_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        raise ProxyError("URL is required")
    if len(raw) > probe_http.MAX_URL:
        raise ProxyError(f"URL is too long (max {probe_http.MAX_URL})")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ProxyError("URL contains whitespace or control characters")
    try:
        parts = urllib.parse.urlsplit(raw)
        _ = parts.port
    except ValueError as exc:
        raise ProxyError("URL is not valid") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ProxyError("URL must be an absolute http:// or https:// URL")
    if parts.username is not None or parts.password is not None:
        raise ProxyError("URL must not contain credentials")
    return raw


def _header_pair(name, value) -> list[str]:
    if not isinstance(name, str) or not isinstance(value, str):
        raise ProxyError("header names and values must be text")
    if not name or len(name) > 128 or not _HEADER_NAME_RE.fullmatch(name):
        raise ProxyError(f"invalid header name: {name[:80]!r}")
    if any(ch in value for ch in "\r\n\x00"):
        raise ProxyError(f"header {name!r} contains a newline or NUL")
    if len(value) > 8192:
        raise ProxyError(f"header {name!r} is too long (max 8192 chars)")
    return [name, value]


def normalize_headers(raw) -> list[list[str]]:
    """Validate a JSON header-pair list coming from the addon."""
    if raw in (None, []):
        return []
    if not isinstance(raw, (list, tuple)):
        raise ProxyError("headers must be a list of [name, value] pairs")
    if len(raw) > MAX_HEADERS:
        raise ProxyError(f"too many headers (max {MAX_HEADERS})")
    out: list[list[str]] = []
    total = 0
    for item in raw:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ProxyError("each header must be a [name, value] pair")
        pair = _header_pair(item[0], item[1])
        total += len(pair[0]) + len(pair[1]) + 4
        if total > MAX_HEADER_BYTES:
            raise ProxyError(f"headers are too large (max {MAX_HEADER_BYTES} bytes)")
        out.append(pair)
    return out


def parse_headers_text(text) -> list[list[str]]:
    """Parse editable raw headers (one ``Name: value`` per line)."""
    if text is None:
        raise ProxyError("headers text is required")
    if not isinstance(text, str):
        raise ProxyError("headers text must be text")
    if len(text.encode("utf-8", errors="replace")) > MAX_HEADER_BYTES:
        raise ProxyError(f"headers are too large (max {MAX_HEADER_BYTES} bytes)")
    out: list[list[str]] = []
    total = 0
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not line.strip():
            continue
        if line[:1] in (" ", "\t"):
            raise ProxyError("folded header continuation lines are not supported")
        if ":" not in line:
            raise ProxyError(f"invalid header line: {line[:80]!r}")
        name, value = line.split(":", 1)
        pair = _header_pair(name.strip(), value.strip())
        total += len(pair[0]) + len(pair[1]) + 4
        if total > MAX_HEADER_BYTES:
            raise ProxyError(f"headers are too large (max {MAX_HEADER_BYTES} bytes)")
        out.append(pair)
        if len(out) > MAX_HEADERS:
            raise ProxyError(f"too many headers (max {MAX_HEADERS})")
    return out


def headers_to_text(headers) -> str:
    return "\n".join(f"{name}: {value}" for name, value in headers or [])


def header_value(headers, name: str) -> str:
    target = str(name).lower()
    for pair in headers or []:
        if str(pair[0]).lower() == target:
            return str(pair[1])
    return ""


def _decode_b64(raw) -> bytes:
    if raw in (None, ""):
        return b""
    if not isinstance(raw, str):
        raise ProxyError("body_b64 must be base64 text")
    try:
        data = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProxyError("body_b64 is not valid base64") from exc
    if len(data) > MAX_BODY:
        raise ProxyError(f"body is too large to intercept (max {MAX_BODY} bytes)")
    return data


def _resolve_body(edits: dict, original: bytes) -> bytes:
    if "body" in edits and edits.get("body") is not None:
        if not isinstance(edits["body"], str):
            raise ProxyError("body must be text")
        data = edits["body"].encode("utf-8")
    elif "body_b64" in edits and edits.get("body_b64"):
        data = _decode_b64(edits["body_b64"])
    else:
        data = original or b""
    if len(data) > MAX_BODY:
        raise ProxyError(f"body is too large to intercept (max {MAX_BODY} bytes)")
    return data


def _body_text(data: bytes) -> str | None:
    """Return UTF-8 text when the body can be edited safely, else None."""
    if not data:
        return ""
    if b"\x00" in data[:4096]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _parse_status(raw) -> int:
    if isinstance(raw, bool):
        raise ProxyError("status must be an integer HTTP status code")
    try:
        status = int(raw)
    except (TypeError, ValueError) as exc:
        raise ProxyError("status must be an integer HTTP status code") from exc
    if not 100 <= status <= 599:
        raise ProxyError("status must be between 100 and 599")
    return status


def _scope_block(project, url: str) -> str:
    try:
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return f"out of scope: {exc}"
    except (ValueError, UnicodeError) as exc:
        return f"invalid target: {exc}"
    return ""


def _gate_block(project, method: str, url: str, body: bytes, *,
                allow_unsafe: bool = False) -> str:
    method = str(method or "").upper()
    if method in mutation.SAFE_METHODS:
        return ""
    reason = f"MITM proxy ({project.name})"
    try:
        if allow_unsafe:
            allowed = mutation.permit(method, url, body, reason,
                                      approval=PROXY_APPROVAL)
        else:
            allowed = mutation.permit(method, url, body, reason)
    except Exception as exc:  # fail closed: a broken gate must never approve
        log.exception("mutation gate failed; refusing proxy %s %s", method, url)
        return f"mutation gate failed; request refused ({exc.__class__.__name__})"
    if allowed:
        return ""
    return ("mutation gate refused this request; enable 'Allow non-safe "
            "methods' on the proxy page or set a scoped System policy")


# ---- intercept rules ----------------------------------------------------

def is_static_url(url: str) -> bool:
    try:
        path = urllib.parse.urlsplit(url).path or ""
    except ValueError:
        return False
    suffix = Path(path).suffix.lower()
    return suffix in STATIC_EXTENSIONS


def is_static_response(url: str, headers) -> bool:
    if is_static_url(url):
        return True
    ctype = header_value(headers, "content-type").split(";", 1)[0].strip().lower()
    if not ctype:
        return False
    if ctype in STATIC_CONTENT_TYPES:
        return True
    return ctype.startswith(STATIC_CONTENT_PREFIXES)


def _should_intercept_request(cfg: dict, url: str, method: str) -> bool:
    if not cfg["intercept_requests"]:
        return False
    if cfg["skip_static"] and (is_static_url(url) or method == "OPTIONS"):
        return False
    return True


def _should_intercept_response(cfg: dict, url: str, status: int, headers) -> bool:
    if not cfg["intercept_responses"]:
        return False
    if status in (101, 204, 304):
        return False
    if cfg["skip_static"] and is_static_response(url, headers):
        return False
    return True


# ---- transaction helpers ------------------------------------------------

def _record_history(sess: dict, *, kind: str, method: str, url: str,
                    status, action: str, tx_id: str = "",
                    edited: bool = False, note: str = "") -> None:
    sess["history"].appendleft({
        "at": _utc_now(),
        "kind": kind,
        "method": str(method or "").upper(),
        "url": str(url or ""),
        "status": status,
        "action": action,
        "edited": bool(edited),
        "tx_id": tx_id,
        "note": str(note or "")[:300],
    })


def _add_history(project, **fields) -> None:
    with _LOCK:
        sess = _peek(project)
        if sess is not None:
            _record_history(sess, **fields)


def _new_tx(tx_id: str, kind: str, project, *, method: str, url: str,
            request_headers, request_body: bytes, cfg: dict, status=None,
            response_headers=None, response_body: bytes = b"") -> dict:
    req_text = _body_text(request_body)
    resp_text = _body_text(response_body) if kind == "response" else ""
    return {
        "id": tx_id,
        "project": project.name,
        "kind": kind,
        "state": "pending",
        "created_at": _utc_now(),
        "created_ts": time.time(),
        "expires_at": time.time() + float(cfg["timeout"]),
        "method": method,
        "url": url,
        "request_headers": [list(pair) for pair in request_headers or []],
        "request_body": request_body or b"",
        "request_body_is_text": req_text is not None,
        "request_body_text": req_text if req_text is not None else "",
        "status": status,
        "response_headers": [list(pair) for pair in response_headers or []],
        "response_body": response_body or b"",
        "response_body_is_text": resp_text is not None,
        "response_body_text": resp_text if resp_text is not None else "",
        "edits": None,
        "edited": False,
        "note": "",
        "action": None,
        "decided_at": "",
    }


def _enqueue(sess: dict, tx: dict) -> None:
    sess["pending"][tx["id"]] = tx
    sess["captures"][tx["id"]] = tx
    while len(sess["captures"]) > MAX_CAPTURES:
        sess["captures"].popitem(last=False)


def _trim_decisions(sess: dict) -> None:
    cutoff = time.time() - DECISION_TTL
    while sess["decisions"]:
        oldest_id, oldest = next(iter(sess["decisions"].items()))
        if len(sess["decisions"]) <= MAX_DECISIONS and \
                float(oldest.get("decided_ts") or 0) >= cutoff:
            break
        sess["decisions"].pop(oldest_id, None)


def _finish_tx(sess: dict, tx: dict, state: str, action: str, *,
               edits: dict | None = None, note: str = "",
               status=None, method: str | None = None,
               url: str | None = None, edited: bool = False) -> None:
    tx["state"] = state
    tx["action"] = action
    tx["edits"] = edits
    tx["note"] = str(note or "")
    tx["edited"] = bool(edited)
    tx["decided_at"] = _utc_now()
    tx["decided_ts"] = time.time()
    sess["pending"].pop(tx["id"], None)
    sess["decisions"][tx["id"]] = tx
    _trim_decisions(sess)
    label = {"forward": "forwarded", "drop": "dropped",
             "timeout": "timed out"}.get(action, action)
    _record_history(
        sess, kind=tx["kind"], method=method or tx["method"],
        url=url or tx["url"],
        status=status if status is not None else tx.get("status"),
        action=label, tx_id=tx["id"], edited=edited, note=note)


def _decision_payload(tx: dict) -> dict:
    return {
        "state": tx["state"],
        "action": tx.get("action"),
        "edits": tx.get("edits"),
        "note": tx.get("note", ""),
    }


def _blocked(project, status: int, message: str, *, kind: str,
             method: str, url: str) -> dict:
    _add_history(project, kind=kind, method=method, url=url, status=None,
                 action="blocked", note=f"{status}: {message}")
    body = f"Udjat MITM proxy blocked this {kind}.\n\n{message}\n"
    return {"action": "block", "status": int(status),
            "message": message, "body": body}


def _require_token(sess: dict | None, token: str) -> None:
    current = str((sess or {}).get("token") or "")
    supplied = str(token or "")
    if not current or not supplied or not secrets.compare_digest(supplied, current):
        raise ProxyAuthError("invalid or inactive proxy session token")


def _require_session(project, token: str) -> dict:
    sess = _peek(project)
    if sess is None:
        raise ProxyAuthError("invalid or inactive proxy session token")
    _require_token(sess, token)
    return sess


# ---- addon callbacks ----------------------------------------------------

def handle_incoming(project, token: str, payload) -> dict:
    """Policy decision for one addon-reported request or response."""
    if not isinstance(payload, dict):
        raise ProxyError("payload must be a JSON object")
    with _LOCK:
        sess = _peek(project)
        if sess is None:
            raise ProxyAuthError("invalid or inactive proxy session token")
        _refresh(sess)
        _require_token(sess, token)
        cfg = dict(sess["config"])
    kind = str(payload.get("kind") or "")
    if kind not in ("request", "response"):
        raise ProxyError("kind must be 'request' or 'response'")
    method = str(payload.get("method") or "").upper()
    url = validate_url(str(payload.get("url") or ""))
    if method not in probe_http.METHODS:
        if kind == "request":
            return _blocked(
                project, 405,
                "method is not supported by the Udjat proxy "
                f"(allowed: {', '.join(probe_http.METHODS)})",
                kind=kind, method=method, url=url)
        raise ProxyError("unsupported method in response payload")
    headers = normalize_headers(payload.get("headers"))
    if kind == "request":
        scope_err = _scope_block(project, url)
        if scope_err:
            return _blocked(project, 403, scope_err, kind=kind,
                            method=method, url=url)
        if payload.get("body_omitted"):
            return _blocked(
                project, 413,
                f"request body is larger than the {MAX_BODY}-byte intercept limit",
                kind=kind, method=method, url=url)
        body = _decode_b64(payload.get("body_b64"))
        gate_err = _gate_block(project, method, url, body,
                               allow_unsafe=bool(cfg.get("allow_unsafe_methods")))
        if gate_err:
            return _blocked(project, 403, gate_err, kind=kind,
                            method=method, url=url)
        if not _should_intercept_request(cfg, url, method):
            if not cfg["intercept_requests"]:
                _add_history(project, kind=kind, method=method, url=url,
                             status=None, action="passed", note="intercept off")
            return {"action": "continue"}
        with _LOCK:
            sess = _require_session(project, token)
            if len(sess["pending"]) >= MAX_QUEUE:
                return _blocked(
                    project, 429,
                    "intercept queue is full; forward or drop paused items first",
                    kind=kind, method=method, url=url)
            tx_id = secrets.token_hex(6)
            while tx_id in sess["pending"] or tx_id in sess["captures"]:
                tx_id = secrets.token_hex(6)
            tx = _new_tx(
                tx_id, "request", project, method=method, url=url,
                request_headers=headers, request_body=body, cfg=cfg)
            _enqueue(sess, tx)
            return {"action": "intercept", "tx_id": tx_id,
                    "wait_seconds": float(cfg["timeout"])}

    # kind == "response"
    status = _parse_status(payload.get("status"))
    scope_err = _scope_block(project, url)
    if scope_err:
        return _blocked(project, 403, scope_err, kind=kind,
                        method=method, url=url)
    req_headers = normalize_headers(payload.get("request_headers"))
    req_body = _decode_b64(payload.get("request_body_b64")) \
        if payload.get("request_body_b64") else b""
    body = _decode_b64(payload.get("body_b64")) \
        if not payload.get("body_omitted") else b""
    if payload.get("body_omitted"):
        return {"action": "continue"}
    if not _should_intercept_response(cfg, url, status, headers):
        return {"action": "continue"}
    with _LOCK:
        sess = _require_session(project, token)
        if len(sess["pending"]) >= MAX_QUEUE:
            _add_history(project, kind=kind, method=method, url=url,
                         status=status, action="passed",
                         note="intercept queue full; response left untouched")
            return {"action": "continue"}
        tx_id = secrets.token_hex(6)
        while tx_id in sess["pending"] or tx_id in sess["captures"]:
            tx_id = secrets.token_hex(6)
        tx = _new_tx(
            tx_id, "response", project, method=method, url=url,
            request_headers=req_headers, request_body=req_body, cfg=cfg,
            status=status, response_headers=headers, response_body=body)
        _enqueue(sess, tx)
        return {"action": "intercept", "tx_id": tx_id,
                "wait_seconds": float(cfg["timeout"])}


def get_decision(project, token: str, tx_id: str) -> dict:
    """Addon poll: pending, or the operator's forward/drop/timeout decision."""
    with _LOCK:
        sess = _require_session(project, token)
        tx = sess["pending"].get(tx_id)
        if tx is not None:
            if time.time() >= float(tx["expires_at"]):
                _finish_tx(
                    sess, tx, "timeout", "timeout",
                    note="the operator did not answer before the wait timeout")
            else:
                return {"state": "pending"}
        tx = sess["decisions"].get(tx_id)
        if tx is None:
            raise ProxyError(f"unknown transaction {tx_id!r}")
        return _decision_payload(tx)


def timeout_transaction(project, token: str, tx_id: str) -> dict:
    """Addon reports that it gave up waiting; never overrides a decision."""
    with _LOCK:
        sess = _require_session(project, token)
        tx = sess["pending"].get(tx_id)
        if tx is not None:
            _finish_tx(
                sess, tx, "timeout", "timeout",
                note="the operator did not answer before the wait timeout")
            tx = sess["decisions"].get(tx_id)
        else:
            tx = sess["decisions"].get(tx_id)
        if tx is None:
            raise ProxyError(f"unknown transaction {tx_id!r}")
        return _decision_payload(tx)


def decide(project, tx_id: str, action: str, edits=None) -> dict:
    """Operator action on a pending transaction: forward (with edits) or drop."""
    action = str(action or "").strip().lower()
    if action not in ("forward", "drop"):
        raise ProxyError("action must be forward or drop")
    if edits is None:
        edits = {}
    if not isinstance(edits, dict):
        raise ProxyError("edits must be a JSON object")
    with _LOCK:
        sess = _peek(project)
        if sess is None:
            raise ProxyError("the proxy session is not active")
        tx = sess["pending"].get(tx_id)
        if tx is None:
            previous = sess["decisions"].get(tx_id)
            if previous is not None and previous.get("state") == "timeout":
                raise ProxyError("this transaction timed out before it was answered")
            if previous is not None or tx_id in sess["captures"]:
                raise ProxyError("this transaction is no longer pending")
            raise ProxyError(f"unknown transaction {tx_id!r}")
        if time.time() >= float(tx["expires_at"]):
            _finish_tx(
                sess, tx, "timeout", "timeout",
                note="the operator did not answer before the wait timeout")
            raise ProxyError("this transaction timed out before it was answered")
        if action == "drop":
            _finish_tx(sess, tx, "drop", "drop", note="dropped by operator")
            return _decision_payload(tx)

        if tx["kind"] == "request":
            new_method = str(edits.get("method", tx["method"]) or "").upper()
            if new_method not in probe_http.METHODS:
                raise ProxyError(
                    "Method must be one of " + ", ".join(probe_http.METHODS))
            new_url = str(edits.get("url", tx["url"]) or "").strip()
            validate_url(new_url)
            scope_err = _scope_block(project, new_url)
            if scope_err:
                raise ProxyError(scope_err)
            headers_text = edits.get("headers_text")
            if headers_text is None:
                new_headers = [list(pair) for pair in tx["request_headers"]]
            else:
                new_headers = parse_headers_text(headers_text)
            new_body = _resolve_body(edits, tx["request_body"])
            gate_err = _gate_block(
                project, new_method, new_url, new_body,
                allow_unsafe=bool(sess["config"].get("allow_unsafe_methods")))
            if gate_err:
                raise ProxyError(gate_err)
            new_edits = {
                "method": new_method,
                "url": new_url,
                "headers": new_headers,
                "body_b64": base64.b64encode(new_body).decode("ascii"),
            }
            edited = (
                new_method != tx["method"] or new_url != tx["url"]
                or new_headers != tx["request_headers"]
                or new_body != tx["request_body"])
            _finish_tx(
                sess, tx, "forward", "forward", edits=new_edits,
                note="edited by operator" if edited else "forwarded by operator",
                method=new_method, url=new_url, edited=edited)
            return _decision_payload(tx)

        # response transaction
        if "status" in edits and edits.get("status") not in (None, ""):
            status = _parse_status(edits["status"])
        else:
            status = int(tx["status"])
        headers_text = edits.get("headers_text")
        if headers_text is None:
            new_headers = [list(pair) for pair in tx["response_headers"]]
        else:
            new_headers = parse_headers_text(headers_text)
        new_body = _resolve_body(edits, tx["response_body"])
        new_edits = {
            "status": status,
            "headers": new_headers,
            "body_b64": base64.b64encode(new_body).decode("ascii"),
        }
        edited = (
            status != tx["status"]
            or new_headers != tx["response_headers"]
            or new_body != tx["response_body"])
        _finish_tx(
            sess, tx, "forward", "forward", edits=new_edits,
            note="response edited by operator" if edited
            else "response forwarded by operator",
            status=status, edited=edited)
        return _decision_payload(tx)


def get_capture(project_name: str, tx_id: str) -> dict:
    """Return one capture's effective request (for the Repeater hand-off)."""
    with _LOCK:
        sess = _SESSIONS.get(str(project_name))
        if sess is None:
            raise ProxyError("the proxy session is not active")
        tx = sess["captures"].get(str(tx_id))
        if tx is None:
            raise ProxyError(
                f"proxy capture {tx_id!r} is not available (it may have expired)")
        method = tx["method"]
        url = tx["url"]
        headers = tx["request_headers"]
        body = tx["request_body"]
        if tx["kind"] == "request" and tx["state"] == "forward" and tx.get("edits"):
            edits = tx["edits"]
            method = edits.get("method", method)
            url = edits.get("url", url)
            headers = edits.get("headers", headers)
            body = base64.b64decode(edits.get("body_b64") or "")
        text = _body_text(body) if body is not None else ""
        return {
            "id": tx["id"],
            "kind": tx["kind"],
            "method": method,
            "url": url,
            "headers": [list(pair) for pair in headers or []],
            "body": body or b"",
            "body_is_text": text is not None,
            "body_text": text if text is not None else "",
            "body_len": len(body or b""),
            "content_type": header_value(headers, "content-type"),
            "status": tx.get("status"),
            "action": tx.get("action"),
        }


def repeater_prefill(capture: dict) -> dict:
    """Build safe Repeater form values from a capture.

    Cookie, Authorization, Proxy-Authorization, Set-Cookie and hop-by-hop
    headers are kept server-side and never copied into the form.
    """
    merged: dict[str, str] = {}
    for name, value in capture.get("headers") or []:
        name = str(name)
        if name.lower() in REPEATER_OMIT_HEADERS:
            continue
        if name in merged:
            merged[name] = merged[name] + ", " + str(value)
        else:
            merged[name] = str(value)
    content_type = str(capture.get("content_type") or "")
    if content_type and not any(k.lower() == "content-type" for k in merged):
        merged["Content-Type"] = content_type
    body_text = capture.get("body_text") if capture.get("body_is_text") else ""
    return {
        "method": str(capture.get("method") or "GET").upper(),
        "url": str(capture.get("url") or ""),
        "headers_json": json.dumps(merged, indent=2, ensure_ascii=False),
        "body": body_text or "",
        "content_type": content_type or "application/json",
        "reason": f"from MITM proxy capture {capture.get('id', '')}",
        "note": "" if capture.get("body_is_text") else (
            f"Binary body ({capture.get('body_len', 0)} bytes) was not copied "
            "to Repeater."),
    }


# ---- dashboard state ----------------------------------------------------

def _ui_item(project, tx: dict, now: float) -> dict:
    return {
        "id": tx["id"],
        "kind": tx["kind"],
        "method": tx["method"],
        "url": tx["url"],
        "status": tx.get("status"),
        "request_headers_text": headers_to_text(tx["request_headers"]),
        "request_body": tx["request_body_text"] if tx["request_body_is_text"] else "",
        "request_body_is_text": bool(tx["request_body_is_text"]),
        "request_body_len": len(tx["request_body"]),
        "response_headers_text": headers_to_text(tx["response_headers"]),
        "response_body": tx["response_body_text"] if tx["response_body_is_text"] else "",
        "response_body_is_text": bool(tx["response_body_is_text"]),
        "response_body_len": len(tx["response_body"]),
        "created_at": tx["created_at"],
        "expires_in": max(0, int(float(tx["expires_at"]) - now)),
        "repeater_url": (
            f"/projects/{project.name}/interceptor?from_proxy={tx['id']}"),
    }


def _ui_history(row: dict) -> dict:
    return {
        "at": row.get("at", ""),
        "kind": row.get("kind", ""),
        "method": row.get("method", ""),
        "url": sessions.redact_text(str(row.get("url") or "")),
        "status": row.get("status"),
        "action": row.get("action", ""),
        "edited": bool(row.get("edited")),
        "tx_id": row.get("tx_id", ""),
        "note": sessions.redact_text(str(row.get("note") or "")),
    }


def ui_state(project) -> dict:
    """State for the proxy page and its polling API (never includes token)."""
    with _LOCK:
        sess = _peek(project)
        if sess is None:
            return {
                "running": False, "pid": None, "port": DEFAULT_PORT,
                "started_at": "", "last_error": "",
                "ca_ready": ca_ready(project), "ca_urls": ca_urls(project),
                "engine_available": engine_available(),
                "config": _default_config(), "queue": [], "history": [],
                "log_tail": "",
            }
        _refresh(sess)
        cfg = dict(sess["config"])
        now = time.time()
        pending = list(sess["pending"].values())
        queue = [_ui_item(project, tx, now) for tx in reversed(pending)]
        history = [_ui_history(row) for row in sess["history"]]
        return {
            "running": _is_running(sess),
            "pid": sess.get("pid") if _is_running(sess) else None,
            "port": int(cfg.get("port") or DEFAULT_PORT),
            "started_at": sess.get("started_at") or "",
            "last_error": sess.get("last_error") or "",
            "ca_ready": ca_ready(project),
            "ca_urls": ca_urls(project),
            "engine_available": engine_available(),
            "config": cfg,
            "queue": queue,
            "history": history,
            "log_tail": _log_tail(project),
        }


__all__ = [
    "CA_CERT_FILES", "DEFAULT_PORT", "DEFAULT_TIMEOUT", "MAX_BODY",
    "MAX_HISTORY", "MAX_QUEUE", "ProxyAuthError", "ProxyError",
    "ca_file", "ca_ready", "ca_urls", "configure", "decide",
    "engine_available", "get_capture", "get_decision", "handle_incoming",
    "header_value", "headers_to_text", "is_static_response", "is_static_url",
    "normalize_headers", "parse_headers_text", "repeater_prefill", "start",
    "stop", "stop_all", "timeout_transaction", "ui_state", "validate_url",
]
