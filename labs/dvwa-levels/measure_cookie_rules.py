"""The cookie rules against a LIVE non-DVWA app: what would fire, and why.

DVWA can only tell you whether a rule fires. This tells you whether it is
*safe*: the PilotLab sets `SameSite=Lax` on its session cookie, so a CSRF rule
that ignores SameSite fires there (that is the round-2 false positive) and one
that reads it does not.

The rule is re-stated here rather than imported, because the production bridge
reads a project database and this reads live HTML. The production function is
pinned by `tests/test_endpoint_inputs.py::CookieBridgeTests`; keep the two in
step or the control measures nothing.

  python measure_cookie_rules.py --base http://127.0.0.1:8081
"""
from __future__ import annotations

import argparse
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import crawl_modes, inputs  # noqa: E402

SESSION_COOKIE_RE = re.compile(
    r"sess|^sid$|_sid|sid$|jsession|aspsession|asp\.net", re.I)
TOKEN_FIELD_RE = re.compile(
    r"(?:^|_)(?:csrf|xsrf|token|nonce|authenticity)(?:$|_)|"
    r"authenticity_token|requestverificationtoken", re.I)
IDENTITY_FIELD_RE = re.compile(
    r"user|login|email|account|uname|uid|mail|name", re.I)

PAGES = ["/", "/login", "/login/", "/forgot-password", "/password-reset",
         "/reset-password", "/profile", "/profile/email", "/admin",
         "/dashboard/tickets", "/search", "/actuator", "/plain"]


def fetch(base: str, path: str):
    url = base + path
    with urllib.request.urlopen(url, timeout=6) as response:
        final = response.geturl()
        cookies = crawl_modes.cookie_facts(
            crawl_modes._set_cookie_values(response.headers))
        html = response.read().decode("utf-8", "replace")
    return final, cookies, inputs.parse_forms(html, url)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8081")
    a = ap.parse_args()

    host_protected = False
    host_has_cookie = False
    pages = []
    for path in PAGES:
        try:
            final, cookies, forms = fetch(a.base, path)
        except Exception as exc:                        # noqa: BLE001
            print(f"{path:22s} -- {exc}")
            continue
        if cookies:
            host_has_cookie = True
            if any(c.get("samesite") for c in cookies):
                host_protected = True
        pages.append((path, final, cookies, forms))

    print(f"host sets a cookie: {host_has_cookie}   "
          f"host declares SameSite: {host_protected}\n")

    seen_cookie = set()
    weak = csrf = 0
    for path, final, cookies, forms in pages:
        for cookie in cookies:
            name = str(cookie.get("name") or "")
            if not name or name == "[redacted]":
                continue
            if not SESSION_COOKIE_RE.search(name) or name.lower() in seen_cookie:
                continue
            seen_cookie.add(name.lower())
            weak += 1
            print(f"WEAK-ID  {path:20s} -> {final:34s} cookie={name} "
                  f"SameSite={cookie.get('samesite') or 'unset'}")
        for form in forms:
            fields = form.get("fields") or ()
            names = [str(f.get("name") or "") for f in fields if f.get("name")]
            if not any(str(f.get("type") or "").lower() == "password"
                       for f in fields):
                continue
            if any(TOKEN_FIELD_RE.search(n) for n in names):
                continue
            if any(IDENTITY_FIELD_RE.search(n) and not TOKEN_FIELD_RE.search(n)
                   for n in names):
                continue
            if host_protected or not host_has_cookie:
                continue
            csrf += 1
            print(f"CSRF     {path:20s} -> {final:34s} {names}")

    print(f"\nTOTAL weak-id={weak}  csrf={csrf}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
