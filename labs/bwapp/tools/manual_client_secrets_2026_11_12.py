"""Read-only evidence for the remaining bWAPP sensitive-disclosure rows.

Covers the four rows that can be decided without changing target state:

* 87  ``insecure_crypt_storage_1.php`` — a plaintext secret in localStorage
* 82  ``insecure_crypt_storage_3.php`` — a base64-encoded secret cookie
* 90  ``insecure_crypt_storage_2.php`` — the accounts text file on disk
* 122 ``information_disclosure_4.php`` — the default Drupal favicon

No secret value is written to the result file: only lengths, cookie names,
hash-shape booleans and HTTP statuses.  Run on Kali from the repository root
with the same bound session as the other checks.
"""
from __future__ import annotations

import base64
import json
import re
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import checks, db, sessions  # noqa: E402
from app.runtime import run_context  # noqa: E402
from app.scheduler import resolve_project  # noqa: E402

OUT = ROOT / "labs" / "bwapp" / "manual-client-secrets-2026-11-12.json"
LOCAL = re.compile(
    r"localStorage\.(?:setItem\(\s*['\"]([^'\"]+)['\"]\s*,\s*|"
    r"([A-Za-z_$][\w$]*)\s*=\s*)['\"]([^'\"]{8,})['\"]")
HEX = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.I)


def _get(url: str, cookie: str):
    return checks._http("GET", url, headers={"Cookie": cookie} if cookie else None,
                        follow_redirects=False)


def _secret_is_plain(value: str) -> bool:
    if not value or HEX.match(value):
        return False
    if value.lower() in {"undefined", "null", "none", "password", "secret"}:
        return False
    return True


def main() -> int:
    project = resolve_project("bwapp-r4")
    rows: list[dict] = []
    with run_context(project, session="login"):
        cookie = sessions.jar_for(project, "login", "127.0.0.1:8081") or ""

        code, _h, body = _get(
            "http://127.0.0.1:8081/insecure_crypt_storage_1.php", cookie)
        found = []
        for key, variable, value in LOCAL.findall(body):
            name = key or variable
            if name.lower() in {"secret", "token", "password", "api_key", "apikey"}:
                found.append({"key": name, "length": len(value),
                              "plain": _secret_is_plain(value)})
        rows.append({
            "bug_id": 87, "route": "/insecure_crypt_storage_1.php",
            "check": "manual-read-only-localstorage",
            "verdict": "confirmed" if any(x["plain"] for x in found) else "not_found",
            "evidence": f"status={code}; assignments={found}",
            "summary": ("localStorage receives a non-hashed secret-like value; "
                        "any script on the origin can read it") if any(
                            x["plain"] for x in found) else
                       "no plaintext secret-like localStorage assignment was found",
        })

        code, headers, body = _get(
            "http://127.0.0.1:8081/insecure_crypt_storage_3.php", cookie)
        jar = headers.get("set-cookie") or ""
        match = re.search(r"(?:^|,\s*)secret=([^;,\s]+)", jar, re.I)
        decoded = None
        if match:
            raw = urllib.parse.unquote(match.group(1)).strip('"')
            try:
                decoded = base64.b64decode(raw + "=" * (-len(raw) % 4),
                                           validate=True)
            except (ValueError, TypeError):
                decoded = None
        rows.append({
            "bug_id": 82, "route": "/insecure_crypt_storage_3.php",
            "check": "manual-read-only-encoded-cookie",
            "verdict": "confirmed" if decoded else "not_found",
            "evidence": (f"status={code}; set-cookie-secret={'yes' if match else 'no'}; "
                         f"base64_decoded={'yes' if decoded else 'no'}; "
                         f"decoded_length={len(decoded) if decoded else 0}"),
            "summary": ("a live secret cookie is valid base64 (reversible encoding, "
                        "not encryption)") if decoded else
                       "no base64 secret cookie was observed",
        })

        code, headers, body = _get(
            "http://127.0.0.1:8081/passwords/accounts.txt", cookie)
        ctype = (headers.get("content-type") or "").lower()
        rows.append({
            "bug_id": 90, "route": "/passwords/accounts.txt",
            "check": "manual-read-only-file-exposure",
            "verdict": "confirmed" if code == 200 and "text/plain" in ctype else "not_found",
            "evidence": (f"status={code}; content-type={ctype[:40]!r}; "
                         f"bytes={len(body)}; body not quoted"),
            "summary": ("the accounts text file is served to a normal session; "
                        "the body was not copied into evidence") if (
                            code == 200 and "text/plain" in ctype) else
                       "the accounts text file was not served as plain text",
        })

        code, _h, body = _get(
            "http://127.0.0.1:8081/information_disclosure_4.php", cookie)
        linked = "favicon_drupal.ico" in body
        icon_code = 0
        icon_type = ""
        if linked:
            icon_code, icon_headers, _icon = _get(
                "http://127.0.0.1:8081/images/favicon_drupal.ico", cookie)
            icon_type = (icon_headers.get("content-type") or "").lower()
        rows.append({
            "bug_id": 122, "route": "/information_disclosure_4.php",
            "check": "manual-read-only-default-favicon",
            "verdict": "confirmed" if linked and icon_code == 200 else "not_found",
            "evidence": (f"page_status={code}; drupal_favicon_linked={linked}; "
                         f"icon_status={icon_code}; icon_type={icon_type[:40]!r}"),
            "summary": ("the page links the default Drupal favicon and it is served; "
                        "the framework is disclosed without any application data") if (
                            linked and icon_code == 200) else
                       "no served default-framework favicon was observed",
        })

        php = checks.check_phpinfo_page(
            {"hostname": "127.0.0.1:8081"},
            {"url": "http://127.0.0.1:8081/information_disclosure_1.php",
             "cookie": cookie}, project)
        rows.append({
            "bug_id": 124, "route": "/information_disclosure_1.php",
            "check": "check_phpinfo_page",
            "verdict": php.verdict, "evidence": php.evidence,
            "summary": php.summary,
        })

    OUT.write_text(json.dumps({"generated_at": db.now_iso(), "rows": rows},
                              ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(json.dumps({"out": str(OUT), "verdicts": [
        {"bug_id": r["bug_id"], "verdict": r["verdict"]} for r in rows]},
        ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
