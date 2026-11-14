"""IDOR step (1), completed: the site's own two-step demo login, then one order.

The login page prints the username on the first step and, after submitting it,
prints the password hint and pins the username in a hidden field — the demo
credentials are disclosed by the page itself. Nothing is guessed.

After the session exists: one item, one checkout, one order. The read in step
(2) uses a fresh opener with no cookies.
"""
from __future__ import annotations

import http.cookiejar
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

UA = "Udjat/1.2 (authorized verifier; one order, then an anonymous read)"
BASE = "https://ginandjuice.shop"
OUT = Path("labs/real-world/gj-r15")
JAR = OUT / "idor-session.jar"
CSRF_RX = re.compile(r'name="csrf"[^>]*value="([^"]+)"', re.I)
USER_RX = re.compile(r"var username = '([^']+)'")
PASS_RX = re.compile(r"<b>Password</b>\s*([^<\s]+)")
ORDER_RX = re.compile(r"orderId=([A-Za-z0-9_-]+)")

jar = http.cookiejar.LWPCookieJar(str(JAR))
try:
    jar.load(ignore_discard=True, ignore_expires=True)
except (OSError, http.cookiejar.LoadError):
    pass
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
PACE = 0.7
steps: list[dict] = []


def call(op, method: str, url: str, body: bytes | None = None,
         reason: str = "") -> tuple[int, str, str]:
    if method.upper() not in ("GET", "HEAD"):
        if not mutation.permit(method, url, body, reason):
            raise SystemExit("refused by the mutation gate")
    req = urllib.request.Request(url, data=body, method=method.upper(),
                                 headers={"User-Agent": UA})
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with op.open(req, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), resp.geturl()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace"), url
    finally:
        time.sleep(PACE)


def record(label: str, status: int, length: int, note: str = "") -> None:
    steps.append({"step": label, "status": status, "len": length, "note": note})
    print(f"{label:26s} {status} {length:6d} {note}")


def csrf(html: str) -> str:
    m = CSRF_RX.search(html)
    if not m:
        raise SystemExit("no csrf")
    return m.group(1)


# --- login: step 1 (username) then step 2 (password), both printed by the page
status, page, _ = call(opener, "GET", BASE + "/login")
record("GET /login", status, len(page))
body = urllib.parse.urlencode({"csrf": csrf(page), "username": "carlos"}).encode()
status, page2, final = call(
    opener, "POST", BASE + "/login", body,
    "IDOR step (1) prerequisite: submit the demo username the page prints")
record("POST /login (username)", status, len(page2), f"final={final}")

username = USER_RX.search(page2)
password = PASS_RX.search(page2)
print("page-disclosed username:", username.group(1) if username else None,
      "| password hint present:", bool(password))
if not username or not password:
    (OUT / "step1c-login-step2.html").write_text(page2, encoding="utf-8")
    raise SystemExit("login step 2 did not expose the fields the page normally shows")

body = urllib.parse.urlencode({"csrf": csrf(page2), "username": username.group(1),
                               "password": password.group(1)}).encode()
status, home, final = call(
    opener, "POST", BASE + "/login", body,
    "IDOR step (1) prerequisite: complete the demo login (credentials printed "
    "on the login page); session only")
record("POST /login (password)", status, len(home), f"final={final}")
(OUT / "step1c-after-login.html").write_text(home, encoding="utf-8")

# --- one item, one order
body = urllib.parse.urlencode({"productId": "1", "quantity": "1",
                               "redir": "CART"}).encode()
status, _, final = call(
    opener, "POST", BASE + "/catalog/cart", body,
    "IDOR step (1): one quantity-1 item in the authenticated cart")
record("POST /catalog/cart", status, 0, f"final={final}")

status, cart_html, _ = call(opener, "GET", BASE + "/catalog/cart")
record("GET /catalog/cart", status, len(cart_html))
(OUT / "step1c-cart.html").write_text(cart_html, encoding="utf-8")
body = urllib.parse.urlencode({"csrf": csrf(cart_html)}).encode()
status, placed, final = call(
    opener, "POST", BASE + "/catalog/cart/checkout", body,
    "IDOR step (1): place exactly one order")
record("POST checkout", status, len(placed), f"final={final}")
(OUT / "step1c-order.html").write_text(placed, encoding="utf-8")

ids = sorted(set(ORDER_RX.findall(placed) + ORDER_RX.findall(final)))
print("order ids:", ids)
jar.save(ignore_discard=True, ignore_expires=True)
(OUT / "step1c-order.json").write_text(json.dumps(
    {"steps": steps, "order_ids": ids, "final": final}, indent=2), encoding="utf-8")
