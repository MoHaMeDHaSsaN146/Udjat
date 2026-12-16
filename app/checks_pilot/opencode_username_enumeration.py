"""Pilot: login username enumeration via error-message differential.

Technique source: WSTG-ATHN. TWO requests (same canary password, two
distinct invalid usernames — no valid account is ever tested, no brute
force, no spraying).

The two error bodies are normalized (usernames stripped, long hex/number
tokens removed, whitespace collapsed) and compared. Different normalized
error text → confirmed (distinct messages keyed to the username).
Identical → not_found. Evidence carries only status codes and sha256
prefixes of the normalized bodies — never the body text.
"""
from __future__ import annotations

import hashlib
import re
import uuid

from app.checks_pilot._common import _c, checked_url, gate_unavailable, result

_CANARY_PASSWORD = "Udjat-Canary-Pass-2026!"
_HEX_TOKEN = re.compile(r"\b[0-9a-f]{8,}\b")
_NUM_TOKEN = re.compile(r"\d{3,}")
_WS = re.compile(r"\s+")


def _normalize(body: str, usernames: list[str]) -> str:
    low = (body or "").lower()
    for name in usernames:
        if name:
            low = low.replace(name.lower(), "")
    low = _HEX_TOKEN.sub("<hex>", low)
    low = _NUM_TOKEN.sub("<num>", low)
    return _WS.sub(" ", low).strip()


def check_username_enumeration(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    user_param = (inputs.get("user_param") or "").strip()
    pass_param = (inputs.get("pass_param") or "").strip()
    if not url or not user_param or not pass_param:
        return c.CheckResult("error",
                             "url, user_param and pass_param are required",
                             "", finding["hostname"], c._now())
    user_a = (inputs.get("user_a") or "").strip() or \
        "udjat_enum_a" + uuid.uuid4().hex[:6]
    user_b = (inputs.get("user_b") or "").strip() or \
        "udjat_enum_b" + uuid.uuid4().hex[:6]
    if user_a == user_b:
        return c.CheckResult("error", "user_a and user_b must differ",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code_a, _h_a, body_a = c._http(
            "GET", c._with_param(
                c._with_param(url, user_param, user_a), pass_param,
                _CANARY_PASSWORD),
            follow_redirects=False, capture=exchanges)
        code_b, _h_b, body_b = c._http(
            "GET", c._with_param(
                c._with_param(url, user_param, user_b), pass_param,
                _CANARY_PASSWORD),
            follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    if gate_unavailable(code_a) or gate_unavailable(code_b):
        return result(finding, "inconclusive",
                      f"login endpoint unavailable (A={code_a}, B={code_b}); "
                      "no enumeration verdict",
                      exchanges, f"status_a={code_a}; status_b={code_b}")
    norm_a = _normalize(body_a, [user_a, user_b])
    norm_b = _normalize(body_b, [user_a, user_b])
    digest_a = hashlib.sha256(norm_a.encode()).hexdigest()[:12]
    digest_b = hashlib.sha256(norm_b.encode()).hexdigest()[:12]
    evidence = (f"status_a={code_a}; status_b={code_b}; "
                f"norm_len_a={len(norm_a)}; norm_len_b={len(norm_b)}; "
                f"norm_sha_a={digest_a}; norm_sha_b={digest_b}; "
                "two canary invalid logins, no valid account tested")
    if norm_a != norm_b:
        return result(finding, "confirmed",
                      "two invalid usernames receive distinct normalized "
                      "login errors — username enumeration signal "
                      "(detection only; response text not quoted)",
                      exchanges, evidence)
    return result(finding, "not_found",
                  "both invalid usernames receive the same normalized "
                  "login error — no enumeration signal in this probe",
                  exchanges, evidence)
