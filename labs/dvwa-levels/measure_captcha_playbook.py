"""Measure the draft captcha-bypass playbook against real page shapes.

The question is narrow: does `captcha-bypass-probe` fire on the provider/field
shapes it names, and stay silent on everything else — including DVWA's own
captcha page, which it deliberately cannot see?

  python measure_captcha_playbook.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402
from app.config import PLAYBOOKS_DIR, PLAYBOOKS_DRAFTS_DIR  # noqa: E402

PB_ID = "captcha-bypass-probe"


def finding(host, path, forms, params=()):
    return {"id": 1, "hostname": host, "kind": "endpoint", "category": "INFO",
            "value": f"{host}{path}", "endpoint_path": path,
            "raw_json": json.dumps({"response": {"anon": {
                "status": 200, "forms": list(forms),
                "params": list(params)}}})}


def form(action, fields, method="post"):
    return {"action": action, "action_path": "/" + action.split("/", 3)[-1],
            "method": method, "fields": fields}


CASES = [
    ("recaptcha v2 (hidden provider field)", "shop.example.test", "/register",
     [form("http://shop.example.test/register", [
         {"name": "email", "type": "email"},
         {"name": "g-recaptcha-response", "type": "hidden"}])], ()),
    ("hcaptcha", "shop.example.test", "/signup",
     [form("http://shop.example.test/signup", [
         {"name": "email", "type": "email"},
         {"name": "h-captcha-response", "type": "hidden"}])], ()),
    ("turnstile", "shop.example.test", "/contact",
     [form("http://shop.example.test/contact", [
         {"name": "message", "type": "textarea"},
         {"name": "cf-turnstile-response", "type": "hidden"}])], ()),
    ("self-hosted visible field", "legacy.example.test", "/feedback",
     [form("http://legacy.example.test/feedback", [
         {"name": "comment", "type": "textarea"},
         {"name": "captcha", "type": "text"}])], ()),
    # --- must stay silent -------------------------------------------------
    ("DVWA captcha module (challenge is at step=2)", "dvwa.test",
     "/vulnerabilities/captcha/",
     [form("http://dvwa.test/vulnerabilities/captcha/", [
         {"name": "step", "type": "hidden"},
         {"name": "password_new", "type": "password"},
         {"name": "password_conf", "type": "password"}])], ()),
    ("ordinary login", "app.example.test", "/login",
     [form("http://app.example.test/login", [
         {"name": "username", "type": "text"},
         {"name": "password", "type": "password"}])], ()),
    ("ordinary search", "app.example.test", "/search",
     [form("http://app.example.test/search", [
         {"name": "q", "type": "text"}])], ()),
]


def main() -> int:
    playbooks = pe.load_playbooks(PLAYBOOKS_DIR)
    drafts = pe.load_playbooks(PLAYBOOKS_DRAFTS_DIR)
    target = next((p for p in drafts if p.id == PB_ID), None)
    if target is None:
        print(f"{PB_ID} does not load")
        return 2
    print(f"{PB_ID}: loaded from playbooks_drafts/ "
          f"(shipped={len(playbooks)}, drafts={len(drafts)})\n")

    fired = 0
    for label, host, path, forms, params in CASES:
        score, matched = pe.match_score(target, finding(host, path, forms, params))
        hit = score >= pe.SUGGEST_THRESHOLD
        fired += 1 if hit else 0
        print(f"  {'FIRE' if hit else '    '} {score:.4f}  {label}")
        if matched:
            print(f"           {matched}")
    print(f"\nfired on {fired} of {len(CASES)} shapes "
          f"(expected 4: the four provider/self-hosted shapes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
