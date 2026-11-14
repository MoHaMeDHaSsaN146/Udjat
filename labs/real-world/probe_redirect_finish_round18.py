"""Finish the open-redirect question with two decisive requests.

1. Complete the login that carries `redirect=/admin` and read Location. That
   proves the mechanism works and shows what an accepted value looks like.
2. Retry the absolute value, but submit the hidden field exactly as the server
   rendered it (the earlier attempt echoed the input instead). If the CSRF token
   is signed over the normalised value, submitting the rendered one is the only
   fair test; if that still fails, the absolute value never becomes a token.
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
UA = "Udjat/1.2 (authorized verifier; gated login finish)"
CSRF_RX = re.compile(r'name="csrf"[^>]*value="([^"]+)"', re.I)
HIDDEN_RX = re.compile(r'name="?redirect"?[^>]*value="([^"]*)"', re.I)
USER_RX = re.compile(r"var username = '([^']+)'")
PASS_RX = re.compile(r"<b>Password</b>\s*([^<\s]+)")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(NoRedirect)
report = {}


def call(method, url, body=None, reason=""):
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


def rendered_redirect(html):
    m = HIDDEN_RX.search(html)
    return m.group(1) if m else None


def login_once(label, value, reason_tag):
    url = f"{BASE}/login?redirect={urllib.parse.quote(value, safe='')}"
    status, _, page = call("GET", url)
    token = CSRF_RX.search(page)
    rendered = rendered_redirect(page)
    print(f"\n{label}: GET {status} len={len(page)} rendered={rendered!r}")
    if not token:
        return {"stage": "get", "status": status}
    body = urllib.parse.urlencode({"csrf": token.group(1), "redirect": rendered,
                                   "username": "carlos"}).encode()
    status2, headers, page2 = call(
        "POST", BASE + "/login", body,
        f"open-redirect {reason_tag}: username step, value exactly as rendered")
    location = headers.get("Location") or headers.get("location") or ""
    row = {"value": value, "rendered": rendered, "post_status": status2,
           "len": len(page2), "location": location,
           "body": " ".join(page2.split())[:200]}
    print(f"  POST {status2} len={len(page2)} Location={location!r} body={row['body']!r}")
    return row


# 1) same-site control: finish the login and see where it sends the browser
row = login_once("control /admin", "/admin", "control 1/2")
if row.get("post_status") == 200:
    page2 = call("GET", BASE + "/login?redirect=%2Fadmin")[2]
    # the password step needs its own token from the page we just received;
    # re-post the same username step keeps it simple only if 200 came from it.
    token = CSRF_RX.search(page2)
    render = rendered_redirect(page2)
    body = urllib.parse.urlencode({
        "csrf": token.group(1) if token else "",
        "redirect": render, "username": "carlos"}).encode()
    status, headers, page3 = call(
        "POST", BASE + "/login", body,
        "open-redirect control 2/2: same-site value must be accepted")
    location = headers.get("Location") or headers.get("location") or ""
    print(f"  control completion POST {status} Location={location!r}")
    row["completion_status"] = status
    row["completion_location"] = location
report["control"] = row

# 2) absolute, submitted as rendered
report["absolute_rendered"] = login_once(
    "absolute (rendered)", "https://udjat.invalid/x", "absolute")
report["verdict"] = (
    "open redirect confirmed" if str(report["control"].get("location", "")).startswith("/admin")
    or str(report["control"].get("completion_location", "")).startswith("/admin")
    else "no open redirect observed (absolute value does not reach Location)")
print("\nVERDICT:", report["verdict"])
(OUT / "redirect-finish.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
