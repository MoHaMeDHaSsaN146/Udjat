"""Approved: does /login send the browser to a redirect value it was given?

Two POSTs, because the login form is two-step: the first submits the username
(it carries the hidden redirect), the second submits the password. Redirects are
not followed, so a 302 + Location is visible as evidence. The target is a
reserved .invalid host: nothing is ever contacted there.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import mutation  # noqa: E402

BASE = "https://ginandjuice.shop"
OUT = Path("labs/real-world/gj-r18")
UA = "Udjat/1.2 (authorized verifier; two gated login POSTs)"
TARGET = "https://udjat.invalid/x"
CSRF_RX = re.compile(r'name="csrf"[^>]*value="([^"]+)"', re.I)
USER_RX = re.compile(r"var username = '([^']+)'")
PASS_RX = re.compile(r"<b>Password</b>\s*([^<\s]+)")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(NoRedirect)
steps = []


def call(method: str, url: str, body: bytes | None = None,
         reason: str = "") -> tuple[int, dict, str]:
    if method.upper() not in ("GET", "HEAD"):
        if not mutation.permit(method, url, body, reason):
            raise SystemExit("refused by the mutation gate")
    req = urllib.request.Request(url, data=body, method=method.upper(),
                                 headers={"User-Agent": UA})
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=25) as resp:
            return resp.status, dict(resp.headers), resp.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read(4000).decode("utf-8", "replace")
    finally:
        time.sleep(0.7)


def csrf(html: str) -> str:
    m = CSRF_RX.search(html)
    if not m:
        raise SystemExit("no csrf")
    return m.group(1)


def record(label, status, headers, length, note=""):
    location = headers.get("Location") or headers.get("location") or ""
    steps.append({"step": label, "status": status, "len": length,
                  "location": location, "note": note})
    print(f"{label:30s} {status} len={length:5d} Location={location!r}")


url = f"{BASE}/login?redirect={urllib.parse.quote(TARGET, safe='')}"
status, _, page = call("GET", url)
record("GET /login?redirect=…", status, {}, len(page),
       "hidden redirect field present" if TARGET in page else "redirect NOT carried")
if TARGET not in page:
    raise SystemExit("redirect value not carried on GET; nothing to confirm")

body = urllib.parse.urlencode({"csrf": csrf(page), "redirect": TARGET,
                               "username": "carlos"}).encode()
status, headers, page2 = call(
    "POST", urllib.parse.urljoin(BASE, "/login"), body,
    "open-redirect check 1/2: demo username + redirect to a reserved .invalid host")
record("POST /login (username)", status, headers, len(page2))
(OUT / "login-redirect-step2.html").write_text(page2, encoding="utf-8")

username = USER_RX.search(page2)
password = PASS_RX.search(page2)
carried = TARGET in page2
print("redirect carried into step 2:", carried,
      "| password field:", bool(password))
if not (username and password and carried):
    raise SystemExit("step 2 did not offer the password + redirect fields")

body = urllib.parse.urlencode({"csrf": csrf(page2), "redirect": TARGET,
                               "username": username.group(1),
                               "password": password.group(1)}).encode()
status, headers, page3 = call(
    "POST", urllib.parse.urljoin(BASE, "/login"), body,
    "open-redirect check 2/2: complete the demo login and observe Location")
location = headers.get("Location") or headers.get("location") or ""
record("POST /login (password)", status, headers, len(page3))
(OUT / "login-redirect-step3.html").write_text(page3, encoding="utf-8")

verdict = ("open redirect confirmed: the Location header is the supplied host"
           if location.startswith("https://udjat.invalid") else
           "not an open redirect: the Location stays on-site (or is absent)")
print("\nVERDICT:", verdict)
(OUT / "open-redirect.json").write_text(json.dumps(
    {"target": TARGET, "steps": steps, "final_location": location,
     "verdict": verdict}, indent=2), encoding="utf-8")
