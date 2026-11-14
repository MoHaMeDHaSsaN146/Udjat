"""IDOR step (1), prerequisite: authenticate with the site's own demo username.

The login form asks for a username and nothing else, and it prints that
username on the page ("Username carlos"), so this is the lab's own documented
demo entry point — not a credential guess. The POST creates a session cookie
and nothing else; the order itself is the request after it.

Every non-GET passes app.mutation first, which prints method, URL, reason and
body size before sending.
"""
from __future__ import annotations

import http.cookiejar
import json
import re
import sys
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

cart = http.cookiejar.LWPCookieJar(str(JAR))
try:
    cart.load(ignore_discard=True, ignore_expires=True)
except (OSError, http.cookiejar.LoadError):
    pass
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cart))


def call(method: str, url: str, body: bytes | None = None,
         reason: str = "") -> tuple[int, str, str]:
    if method.upper() not in ("GET", "HEAD"):
        if not mutation.permit(method, url, body, reason):
            raise SystemExit("refused by the mutation gate")
    req = urllib.request.Request(url, data=body, method=method.upper(),
                                 headers={"User-Agent": UA})
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), resp.geturl()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace"), url


def csrf_from(html: str) -> str:
    token = CSRF_RX.search(html)
    if not token:
        raise SystemExit("no csrf token on the page")
    return token.group(1)


steps: list[dict] = []


def record(label: str, status: int, length: int, note: str = "") -> None:
    steps.append({"step": label, "status": status, "len": length, "note": note})
    print(f"{label:24s} {status} {length:6d} {note}")


# 1) login with the demo username the page itself advertises
status, login_html, _ = call("GET", BASE + "/login")
record("GET /login", status, len(login_html))
token = csrf_from(login_html)
body = urllib.parse.urlencode({"csrf": token, "username": "carlos"}).encode()
status, after, final = call(
    "POST", BASE + "/login", body,
    "IDOR step (1) prerequisite: sign in with the demo username the login page "
    "prints (carlos); creates a session cookie only, no stored data change")
record("POST /login", status, len(after), f"final={final}")
(OUT / "step1b-after-login.html").write_text(after, encoding="utf-8")
print("cookies:", [c.name for c in cart])

# 2) one item, then checkout with a fresh single-use token
status, product, _ = call("GET", BASE + "/catalog/product?productId=1")
record("GET product 1", status, len(product))
body = urllib.parse.urlencode({"productId": "1", "quantity": "1",
                               "redir": "CART"}).encode()
status, _, final = call(
    "POST", BASE + "/catalog/cart", body,
    "IDOR step (1): one quantity-1 item in the authenticated cart")
record("POST /catalog/cart", status, 0, f"final={final}")

status, cart_html, _ = call("GET", BASE + "/catalog/cart")
record("GET /catalog/cart", status, len(cart_html))
(OUT / "step1b-cart.html").write_text(cart_html, encoding="utf-8")
token = csrf_from(cart_html)
body = urllib.parse.urlencode({"csrf": token}).encode()
status, placed, final = call(
    "POST", BASE + "/catalog/cart/checkout", body,
    "IDOR step (1): place exactly one order from the authenticated cart")
record("POST checkout", status, len(placed), f"final={final}")
(OUT / "step1b-order.html").write_text(placed, encoding="utf-8")

cart.save(ignore_discard=True, ignore_expires=True)
ids = re.findall(r"orderId=([A-Za-z0-9_-]+)", placed + final)
print("order ids:", sorted(set(ids)))
(OUT / "step1b-order.json").write_text(
    json.dumps({"steps": steps, "order_ids": sorted(set(ids)),
                "final": final}, indent=2), encoding="utf-8")
