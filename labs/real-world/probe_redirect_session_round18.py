"""Open-redirect check, session-correct.

The earlier attempts dropped the `session` cookie the GET sets, so the CSRF token
never matched and even the same-site control was refused. A browser keeps the
cookie, so this does too. Two cases, each in its own fresh session:

  control  : redirect=/admin            -> must end with Location: /admin
  absolute : redirect=https://...invalid -> does Location leave the site?

Redirects are not followed; the Location header is the evidence. The target is
the reserved `.invalid` TLD: no traffic ever reaches it.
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

BASE = "https://ginandjuice.shop"
OUT = Path("labs/real-world/gj-r18")
UA = "Mozilla/5.0 (X11; Linux x86_64) Udjat/1.2 (authorized verifier)"
CSRF_RX = re.compile(r'name="?csrf"?\s+value="([^"]+)"', re.I)
REDIR_RX = re.compile(r'name="?redirect"?\s+value="([^"]*)"', re.I)
USER_RX = re.compile(r"var username = '([^']+)'")
PASS_RX = re.compile(r"<b>Password</b>\s*([^<\s]+)")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def session():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar), NoRedirect())
    return jar, opener


def call(opener, method, url, body=None, reason=""):
    if method.upper() not in ("GET", "HEAD"):
        if not mutation.permit(method, url, body, reason):
            raise SystemExit("refused by the mutation gate")
    req = urllib.request.Request(url, data=body, method=method.upper(),
                                 headers={"User-Agent": UA})
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=25) as resp:
            return resp.status, dict(resp.headers), resp.read(6000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read(6000).decode("utf-8", "replace")
    finally:
        time.sleep(0.8)


def attempt(label, value):
    jar, opener = session()
    url = f"{BASE}/login?redirect={urllib.parse.quote(value, safe='')}"
    status, _, page = call(opener, "GET", url)
    token = CSRF_RX.search(page)
    rendered = REDIR_RX.search(page)
    row = {"value": value, "get_status": status, "rendered": rendered.group(1) if rendered else None}
    if not (token and rendered):
        row["error"] = "no csrf/redirect field on the GET page"
        print(label, row)
        return row
    body = urllib.parse.urlencode({"csrf": token.group(1),
                                   "redirect": rendered.group(1),
                                   "username": "carlos"}).encode()
    status2, headers2, page2 = call(
        opener, "POST", BASE + "/login", body,
        f"open-redirect {label}: username step, redirect={value!r}")
    loc2 = headers2.get("Location", "")
    row.update({"step1_status": status2, "step1_location": loc2})
    print(f"\n{label}: GET {status} rendered={rendered.group(1)!r}")
    print(f"  step1 POST {status2} len={len(page2)} Location={loc2!r}")

    # step 2: only if the page offers the password (a fresh demo user is shown
    # its generated password; an existing one gets a plain form).
    password = PASS_RX.search(page2)
    user = USER_RX.search(page2)
    redir2 = REDIR_RX.search(page2)
    token2 = CSRF_RX.search(page2)
    if status2 == 200 and password and user and token2:
        body2 = urllib.parse.urlencode({
            "csrf": token2.group(1),
            "redirect": redir2.group(1) if redir2 else rendered.group(1),
            "username": user.group(1),
            "password": password.group(1)}).encode()
        status3, headers3, page3 = call(
            opener, "POST", BASE + "/login", body2,
            f"open-redirect {label}: complete the demo login, observe Location")
        loc3 = headers3.get("Location", "")
        row.update({"step2_status": status3, "step2_location": loc3})
        print(f"  step2 POST {status3} len={len(page3)} Location={loc3!r}")
    else:
        row["step2"] = "not offered (existing user or rejected value)"
        print(f"  step2: not offered | body={ ' '.join(page2.split())[:120]!r}")
    (OUT / f"login-{label}.html").write_text(page2, encoding="utf-8")
    return row


report = {"control": attempt("control", "/admin"),
          "absolute": attempt("absolute", "https://udjat.invalid/x")}
ctrl = report["control"]
final = ctrl.get("step2_location") or ctrl.get("step1_location") or ""
report["control_reaches_admin"] = "/admin" in final
abs_loc = report["absolute"].get("step2_location") or report["absolute"].get("step1_location") or ""
report["verdict"] = ("open redirect confirmed" if abs_loc.startswith("https://udjat.invalid")
                     else "not an open redirect: no off-site Location")
print("\ncontrol reached /admin:", report["control_reaches_admin"])
print("VERDICT:", report["verdict"])
(OUT / "open-redirect-session.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
