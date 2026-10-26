"""DVWA control layer: login, set security level, enumerate modules.

Usage:
  python dvwa_ctl.py --base http://192.168.1.13 --probe          # login + list modules at low
  python dvwa_ctl.py --base http://192.168.1.13 --level high --probe
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import requests

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

# module key -> path, taken from DVWA's menu but verified by request.
MODULES = {
    "brute": "vulnerabilities/brute/",
    "exec": "vulnerabilities/exec/",
    "csrf": "vulnerabilities/csrf/",
    "fi": "vulnerabilities/fi/",
    "upload": "vulnerabilities/upload/",
    "captcha": "vulnerabilities/captcha/",
    "sqli": "vulnerabilities/sqli/",
    "sqli_blind": "vulnerabilities/sqli_blind/",
    "weak_id": "vulnerabilities/weak_id/",
    "xss_d": "vulnerabilities/xss_d/",
    "xss_r": "vulnerabilities/xss_r/",
    "xss_s": "vulnerabilities/xss_s/",
    "csp": "vulnerabilities/csp/",
    "javascript": "vulnerabilities/javascript/",
    "authbypass": "vulnerabilities/authbypass/",
    "open_redirect": "vulnerabilities/open_redirect/",
    "cryptography": "vulnerabilities/cryptography/",
    "api": "vulnerabilities/api/",
}

LEVELS = ("low", "medium", "high", "impossible")


def token_of(html: str) -> str | None:
    m = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", html)
    return m.group(1) if m else None


def login(base: str, user: str, password: str) -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": UA})
    s.trust_env = False  # ignore http_proxy from the shell
    r = s.get(base.rstrip("/") + "/login.php", timeout=15)
    tok = token_of(r.text)
    data = {"username": user, "password": password, "Login": "Login"}
    if tok:
        data["user_token"] = tok
    r = s.post(base.rstrip("/") + "/login.php", data=data, timeout=15, allow_redirects=True)
    if "login.php" in r.url and "Login" in r.text:
        raise SystemExit("login failed: still on login page")
    return s


def set_level(s: requests.Session, base: str, level: str) -> str:
    base = base.rstrip("/")
    r = s.get(base + "/security.php", timeout=15)
    tok = token_of(r.text)
    data = {"security": level, "seclev_submit": "Submit"}
    if tok:
        data["user_token"] = tok
    r = s.post(base + "/security.php", data=data, timeout=15, allow_redirects=True)
    # the page echoes the selected level inside the <option selected> tag
    m = re.search(r"<option value=\"(\w+)\" selected", r.text)
    got = m.group(1) if m else "?"
    if got != level:
        raise SystemExit(f"level not applied: asked {level}, page says {got}")
    return got


def probe(s: requests.Session, base: str) -> dict:
    base = base.rstrip("/")
    out = {}
    for key, path in MODULES.items():
        url = f"{base}/{path}"
        try:
            r = s.get(url, timeout=20, allow_redirects=True)
            body = r.text
            out[key] = {
                "url": url,
                "status": r.status_code,
                "len": len(body),
                "has_form": "<form" in body.lower(),
                "login_redirect": "login.php" in r.url,
                "title": (re.search(r"<title>(.*?)</title>", body, re.S).group(1).strip()
                          if "<title>" in body else ""),
                "hint": ("disabled" if "disabled" in body.lower() and "not available" in body.lower() else ""),
            }
        except Exception as e:  # noqa: BLE001
            out[key] = {"url": url, "error": f"{type(e).__name__}: {e}"}
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://192.168.1.13")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="password")
    ap.add_argument("--level", default="low", choices=LEVELS)
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()

    s = login(a.base, a.user, a.password)
    got = set_level(s, a.base, a.level)
    print(f"login OK, level={got}")
    if a.probe:
        info = probe(s, a.base)
        for k, v in info.items():
            if "error" in v:
                print(f"  {k:14s} ERROR {v['error']}")
            else:
                flag = "LOGIN!" if v["login_redirect"] else ("form" if v["has_form"] else "no-form")
                print(f"  {k:14s} {v['status']} len={v['len']:6d} {flag:6s} {v['title'][:40]}")
        if a.out:
            Path(a.out).write_text(json.dumps(info, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
