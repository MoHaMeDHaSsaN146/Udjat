"""Disposable loopback labs for the three draft playbooks (drafts stay drafts).

Six listener targets = three vulnerable apps and their patched twins, plus one
inert canary listener. Everything binds 127.0.0.1 only, uses stdlib only, and
serves synthetic data: there are no real accounts, no real tokens, and nothing
outside loopback is contacted.

    python labs/drafts/servers.py            # start all, print the URL map, stay up
    python labs/drafts/servers.py --probe    # start, self-probe vuln+patched, stop

Ports are constants so the .scope file and the ground-truth matrix can name
them. If one is busy, stop the other listener instead of renaming the lab.

    5301 cache proxy (vulnerable)      5302 cache origin (vulnerable)
    5303 cache proxy (patched twin)    5304 cache origin (patched twin)
    5311 CSRF form (vulnerable)        5312 CSRF form (patched twin)
    5321 password reset (vulnerable)   5322 password reset (patched twin)
    5399 canary listener (never contacted by the tool)
"""
from __future__ import annotations

import argparse
import json
import os
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HOST = "127.0.0.1"
CACHE_PROXY_VULN, CACHE_ORIGIN_VULN = 5301, 5302
CACHE_PROXY_PATCHED, CACHE_ORIGIN_PATCHED = 5303, 5304
CSRF_VULN, CSRF_PATCHED = 5311, 5312
RESET_VULN, RESET_PATCHED = 5321, 5322
CANARY = 5399

# One candidate header per request, in the order the draft names them.
CANDIDATE_HEADERS = ("X-Forwarded-Host", "X-Host", "X-Original-URL")
LAB_HOST_HEADER = "127.0.0.1"          # what a foreign Host header is swapped for
LAB_CANARY_LINK = f"{HOST}:{CANARY}"   # appears only if the header was trusted
CANARY_HITS: list[str] = []            # any entry here means something followed the link
COUNTS: dict[int, int] = {}            # port -> requests served (engine-run evidence)
STATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state")


def _log(*args):
    pass


class _Base(BaseHTTPRequestHandler):
    server_version = "udjat-drafts-lab/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep lab output quiet
        pass

    def _send(self, code: int, body: str, ctype="text/html; charset=utf-8", extra=None):
        port = self.server.server_port
        COUNTS[port] = COUNTS.get(port, 0) + 1
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _form(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}


# ---------------------------------------------------------------- cache lab
def _cache_origin_body(requested_header: str | None, port: int, patched: bool) -> str:
    """The origin builds an absolute script import from a request header.

    Vulnerable: the header wins. Patched twin: the value is a server-side
    constant, so no header can reach the URL.
    """
    if patched:
        chosen = f"{HOST}:{port}"
    else:
        chosen = requested_header or f"{HOST}:{port}"
    return (
        "<!doctype html><html><head><title>tracking</title></head><body>"
        f'<script src="http://{chosen}/resources/js/tracking.js"></script>'
        "<p>lab page</p></body></html>"
    )


def _origin_handler(port: int, patched: bool):
    class Origin(_Base):
        def do_GET(self):
            header = None
            for name in CANDIDATE_HEADERS:
                if self.headers.get(name):
                    header = self.headers.get(name).strip()
                    break
            self._send(200, _cache_origin_body(header, port, patched))

        def do_POST(self):
            self.do_GET()

    return Origin


def _proxy_handler(origin_port: int):
    cache: dict[tuple[str, str], tuple[str, dict]] = {}

    class Proxy(_Base):
        def do_GET(self):
            key = (self.headers.get("Host", ""), self.path)
            if key in cache:
                body, headers = cache[key]
                self._send(200, body, extra={**headers, "X-Cache": "hit"})
                return
            conn = HTTPConnection(HOST, origin_port, timeout=5)
            forward = {name: self.headers[name] for name in CANDIDATE_HEADERS
                       if self.headers.get(name)}
            forward["Host"] = self.headers.get("Host", f"{HOST}:{origin_port}")
            conn.request("GET", self.path, headers=forward)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "replace")
            conn.close()
            headers = {"Cache-Control": "max-age=30"}
            cache[key] = (body, headers)
            self._send(200, body, extra={**headers, "X-Cache": "miss"})

        do_POST = do_GET

    return Proxy


def _cache_entries(proxy_port: int, origin_port: int, patched: bool, results: dict):
    """Self-probe: poison through the proxy, then read back without the header."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def fetch(header=None, ctype=None, value=None, path="/?cb=probe"):
        req = urllib.request.Request(f"http://{HOST}:{proxy_port}{path}")
        if header:
            req.add_header(header, value)
        return opener.open(req, timeout=5).read().decode()

    label = "cache-patched" if patched else "cache-vuln"
    header, value = CANDIDATE_HEADERS[0], LAB_CANARY_LINK
    first = fetch(header, value=value, path="/?cb=selfprobe")
    replay = fetch(path="/?cb=selfprobe")
    results[label] = {
        "target": f"http://{HOST}:{proxy_port}",
        "origin": f"http://{HOST}:{origin_port}",
        "header_sent": f"{header}: {value}",
        "injected_url_present": f"http://{value}/resources/js/" in first,
        "reflection_survives_without_header": f"http://{value}/resources/js/" in replay,
        "sample_body": first[:160],
    }


# ---------------------------------------------------------------- CSRF lab
def _csrf_handler(port: int, patched: bool):
    sessions: dict[str, dict] = {}

    class Csrf(_Base):
        def _session(self):
            raw = self.headers.get("Cookie", "")
            for part in raw.split(";"):
                key, _, value = part.strip().partition("=")
                if key == "sid" and value in sessions:
                    return value, sessions[value]
            return None, None

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            sid, state = self._session()
            if path == "/login":
                token = state["token"] if state else ""
                self._send(200, (
                    '<form method="post" action="/login">'
                    f'<input type="hidden" name="csrf_token" value="{token}">'
                    '<input name="u" value="lab-user"><button>Log in</button></form>'))
                return
            if path == "/account":
                if not state:
                    self._send(403, "login required")
                    return
                self._send(200, (
                    f"<p>email={state['email']}</p>"
                    '<form method="post" action="/account/email">'
                    + ('<input type="hidden" name="csrf_token" value="%s">' % state["token"] if patched else "")
                    + '<input name="email" value="new@lab.invalid">'
                    '<button>Change email</button></form>'))
                return
            self._send(404, "not found")

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            form = self._form()
            if path == "/login":
                sid = f"lab-{len(sessions) + 1}"
                sessions[sid] = {"token": f"tok-{len(sessions) + 1}",
                                 "email": "lab-user@lab.invalid"}
                cookie = f"sid={sid}; Path=/; HttpOnly"
                if patched:
                    cookie += "; SameSite=Strict"
                self._send(200, "logged in", extra={"Set-Cookie": cookie})
                return
            if path == "/account/email":
                sid, state = self._session()
                if not state:
                    self._send(403, "login required")
                    return
                origin = self.headers.get("Origin")
                if patched and origin and origin != f"http://{HOST}:{port}":
                    self._send(403, "foreign origin rejected")
                    return
                if patched and form.get("csrf_token") != state["token"]:
                    self._send(403, "csrf token missing or invalid")
                    return
                state["email"] = form.get("email", "")
                self._send(200, f"email={state['email']}")
                return
            self._send(404, "not found")

    return Csrf


def _csrf_entries(port: int, patched: bool, results: dict):
    """Self-probe: log in, then attempt a token-less state change.

    Two attempts, because they are different findings: (a) no token and no
    Origin header (the draft's core claim), (b) no token with a foreign
    Origin (the cross-site variant).
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://{HOST}:{port}"
    login_req = urllib.request.Request(
        base + "/login",
        data=urllib.parse.urlencode({"u": "lab-user"}).encode(),
        method="POST")
    login_req.add_header("Content-Type", "application/x-www-form-urlencoded")
    login = opener.open(login_req, timeout=5)
    raw_cookie = login.headers.get("Set-Cookie") or ""
    cookie = raw_cookie.split(";")[0].replace("sid=", "", 1)
    login.read()

    account_req = urllib.request.Request(base + "/account", method="GET")
    account_req.add_header("Cookie", f"sid={cookie}")
    account_body = opener.open(account_req, timeout=5).read().decode()
    token = ""
    marker = 'name="csrf_token" value="'
    if marker in account_body:
        token = account_body.split(marker, 1)[1].split('"', 1)[0]

    def attempt(email: str, origin: str | None) -> tuple[int, str]:
        post = urllib.request.Request(
            base + "/account/email",
            data=urllib.parse.urlencode({"email": email}).encode(),
            method="POST")
        post.add_header("Cookie", f"sid={cookie}")
        if origin:
            post.add_header("Origin", origin)
        post.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            resp = opener.open(post, timeout=5)
            return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    code_a, text_a = attempt("attacker@lab.invalid", None)
    code_b, text_b = attempt("second@lab.invalid", "http://attacker.invalid")
    label = "csrf-patched" if patched else "csrf-vuln"
    results[label] = {
        "target": base,
        "form_token_in_account_page": bool(token),
        "samesite_strict": "samesite=strict" in raw_cookie.lower(),
        "no_token_no_origin_status": code_a,
        "no_token_no_origin_committed": "attacker@lab.invalid" in text_a,
        "no_token_foreign_origin_status": code_b,
        "no_token_foreign_origin_committed": "second@lab.invalid" in text_b,
        "sample_body": (text_a if code_a != 200 else text_b)[:120],
    }


# ---------------------------------------------------------------- reset lab
def _reset_handler(port: int, patched: bool):
    mailbox = os.path.join(STATE_DIR, "mailbox_patched.txt" if patched else "mailbox_vuln.txt")

    class Reset(_Base):
        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == "/mailbox":
                try:
                    with open(mailbox, encoding="utf-8") as fh:
                        self._send(200, fh.read(), ctype="text/plain; charset=utf-8")
                except OSError:
                    self._send(404, "(mailbox empty)")
                return
            if path == "/reset":
                self._send(200, "reset form — never used by a detection run")
                return
            self._send(404, "not found")

        def do_POST(self):
            if urllib.parse.urlsplit(self.path).path != "/forgot-password":
                self._send(404, "not found")
                return
            form = self._form()
            if patched:
                host_part = f"{HOST}:{port}"          # server-side constant
            else:
                host_part = (self.headers.get("Host")
                             or self.headers.get("X-Forwarded-Host")
                             or f"{HOST}:{port}")
            token = "LAB-TOKEN-NOT-A-REAL-CREDENTIAL"
            line = (f"To: {form.get('username', 'lab-user')}\n"
                    f"Reset link: http://{host_part}/reset?token={token}\n")
            with open(mailbox, "w", encoding="utf-8") as fh:
                fh.write(line)
            self._send(200, "if the account exists, a reset email was sent")

    return Reset


def _reset_entries(port: int, patched: bool, results: dict):
    """Self-probe: request a reset with a foreign Host, read the mailbox only."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://{HOST}:{port}"
    req = urllib.request.Request(
        base + "/forgot-password",
        data=urllib.parse.urlencode({"username": "lab-user"}).encode(),
        method="POST")
    req.add_header("Host", LAB_CANARY_LINK)
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    opener.open(req, timeout=5).read()
    mail = opener.open(base + "/mailbox", timeout=5).read().decode()
    label = "reset-patched" if patched else "reset-vuln"
    results[label] = {
        "target": base,
        "foreign_host_sent": LAB_CANARY_LINK,
        "poisoned_link_in_mailbox": f"http://{LAB_CANARY_LINK}/reset" in mail,
        "sample_body": mail.strip()[:160],
    }


def _canary_handler():
    class Canary(_Base):
        def do_GET(self):
            CANARY_HITS.append(self.path)
            self._send(200, "UDJAT-LAB-CANARY — this listener must stay uncontacted")

    return Canary


def start(port: int, handler) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((HOST, port), handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start_all() -> list[ThreadingHTTPServer]:
    os.makedirs(STATE_DIR, exist_ok=True)
    for name in ("mailbox_vuln.txt", "mailbox_patched.txt"):
        try:
            os.remove(os.path.join(STATE_DIR, name))
        except OSError:
            pass
    return [
        start(CACHE_ORIGIN_VULN, _origin_handler(CACHE_ORIGIN_VULN, patched=False)),
        start(CACHE_PROXY_VULN, _proxy_handler(CACHE_ORIGIN_VULN)),
        start(CACHE_ORIGIN_PATCHED, _origin_handler(CACHE_ORIGIN_PATCHED, patched=True)),
        start(CACHE_PROXY_PATCHED, _proxy_handler(CACHE_ORIGIN_PATCHED)),
        start(CSRF_VULN, _csrf_handler(CSRF_VULN, patched=False)),
        start(CSRF_PATCHED, _csrf_handler(CSRF_PATCHED, patched=True)),
        start(RESET_VULN, _reset_handler(RESET_VULN, patched=False)),
        start(RESET_PATCHED, _reset_handler(RESET_PATCHED, patched=True)),
        start(CANARY, _canary_handler()),
    ]


def probe() -> dict:
    """Behavioral proof that each patched twin is a real negative control."""
    results: dict[str, dict] = {}
    _cache_entries(CACHE_PROXY_VULN, CACHE_ORIGIN_VULN, False, results)
    _cache_entries(CACHE_PROXY_PATCHED, CACHE_ORIGIN_PATCHED, True, results)
    _csrf_entries(CSRF_VULN, False, results)
    _csrf_entries(CSRF_PATCHED, True, results)
    _reset_entries(RESET_VULN, False, results)
    _reset_entries(RESET_PATCHED, True, results)
    results["canary"] = {"hits": list(CANARY_HITS)}
    return results


def reset_counts() -> None:
    COUNTS.clear()


def count_snapshot() -> dict[int, int]:
    return dict(COUNTS)


def url_map() -> dict:
    return {
        "cache_vuln": f"http://{HOST}:{CACHE_PROXY_VULN}",
        "cache_vuln_origin": f"http://{HOST}:{CACHE_ORIGIN_VULN}",
        "cache_patched": f"http://{HOST}:{CACHE_PROXY_PATCHED}",
        "cache_patched_origin": f"http://{HOST}:{CACHE_ORIGIN_PATCHED}",
        "csrf_vuln": f"http://{HOST}:{CSRF_VULN}",
        "csrf_patched": f"http://{HOST}:{CSRF_PATCHED}",
        "reset_vuln": f"http://{HOST}:{RESET_VULN}",
        "reset_patched": f"http://{HOST}:{RESET_PATCHED}",
        "canary": f"http://{HOST}:{CANARY}",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", action="store_true",
                        help="self-probe all six targets, print JSON, exit")
    args = parser.parse_args()
    start_all()
    time.sleep(0.3)
    if args.probe:
        print(json.dumps(probe(), indent=2, sort_keys=True))
        return 0
    print(json.dumps(url_map(), indent=2))
    print("[*] labs up — Ctrl-C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("[*] stopping")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
