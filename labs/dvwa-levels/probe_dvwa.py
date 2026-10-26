"""Decide whether DVWA itself rejects module query strings, or Udjat does.

Fresh login, then one request per URL in a fixed order, printing status +
Location + a body fingerprint. If a URL 302s here too, the session is not the
variable and the redirect is DVWA's own behaviour.
"""
from __future__ import annotations

import os
import re
import sys

for _v in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
           "all_proxy", "ALL_PROXY"):
    os.environ.pop(_v, None)

import requests  # noqa: E402

BASE = "http://192.168.1.13"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
USER = os.environ.get("DVWA_USER", "admin")
PASS = os.environ.get("DVWA_PASS", "password")


def token_of(html: str) -> str | None:
    m = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", html)
    return m.group(1) if m else None


def main() -> int:
    s = requests.Session()
    s.trust_env = False
    s.headers.update({"User-Agent": UA})
    r = s.get(f"{BASE}/login.php", timeout=15)
    tok = token_of(r.text)
    data = {"username": USER, "password": PASS, "Login": "Login"}
    if tok:
        data["user_token"] = tok
    s.post(f"{BASE}/login.php", data=data, timeout=15)
    idx = s.get(f"{BASE}/index.php", timeout=15)
    print("logged in:", "logout.php" in idx.text, "| cookies:", list(s.cookies))

    r = s.get(f"{BASE}/security.php", timeout=15)
    tok = token_of(r.text)
    if tok:
        s.post(f"{BASE}/security.php",
               data={"security": "low", "seclev_submit": "Submit",
                     "user_token": tok}, timeout=15)
    print("cookies after level set:", dict(s.cookies))

    urls = [
        "/vulnerabilities/xss_r/index.php?name=hi",
        "/vulnerabilities/xss_r/?name=hi",
        "/vulnerabilities/xss_r/",
        "/vulnerabilities/sqli/?id=1&Submit=Submit",
        "/vulnerabilities/sqli/index.php?id=1&Submit=Submit",
        "/vulnerabilities/sqli/?id=1",
        "/vulnerabilities/exec/?ip=127.0.0.1&Submit=Submit",
        "/vulnerabilities/fi/?page=file1.php",
        "/vulnerabilities/brute/",
        "/vulnerabilities/upload/",
        "/vulnerabilities/csrf/",
        "/vulnerabilities/weak_id/",
        "/vulnerabilities/javascript/",
        "/vulnerabilities/cryptography/",
        "/vulnerabilities/csp/?include=1",
        "/vulnerabilities/open_redirect/?redirect=x",
    ]
    for u in urls:
        try:
            rr = s.get(BASE + u, timeout=15, allow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            print(f"{u:52s} ERR {exc}")
            continue
        loc = rr.headers.get("Location", "")
        form = "<form" in rr.text
        print(f"{u:52s} {rr.status_code} loc={loc[:22]:22s} len={len(rr.text):6d} form={form}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
