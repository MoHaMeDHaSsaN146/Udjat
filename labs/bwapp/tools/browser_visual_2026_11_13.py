"""Kali-only Playwright drill-down for the bWAPP manual round.

Run from the repository root on Kali:

    python3 labs/bwapp/tools/browser_visual_2026_11_13.py

It logs in with the lab account, captures the login/portal/XSS/CAPTCHA pages,
and prints the browser-visible evidence.  No state-changing request is made;
the CAPTCHA image is captured for a human to read.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BWAPP_BASE", "http://127.0.0.1:8081")
OUT = Path("labs/bwapp/screenshots-2026-11-13")
OUT.mkdir(parents=True, exist_ok=True)


def main() -> int:
    evidence: dict = {"base": BASE, "pages": {}}
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"),
            args=["--no-sandbox"],
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        page.set_default_timeout(15_000)

        page.goto(f"{BASE}/login.php", wait_until="domcontentloaded")
        page.screenshot(path=str(OUT / "01-login.png"), full_page=True)
        evidence["pages"]["login"] = {"title": page.title(), "url": page.url}

        page.fill("input[name='login']", "bee")
        page.fill("input[name='password']", "bug")
        page.click("button[name='form']")
        page.wait_for_load_state("domcontentloaded")
        page.screenshot(path=str(OUT / "02-portal.png"), full_page=True)
        evidence["pages"]["portal"] = {
            "title": page.title(),
            "url": page.url,
            "cookies": [c["name"] for c in page.context.cookies()],
        }

        payload = "<script>document.title='UDJAT_BROWSER_XSS'</script>"
        page.goto(
            f"{BASE}/xss_get.php?firstname={payload}&lastname=x&form=submit",
            wait_until="domcontentloaded",
        )
        page.wait_for_timeout(300)
        page.screenshot(path=str(OUT / "03-xss-get.png"), full_page=True)
        evidence["pages"]["xss_get"] = {
            "title": page.title(),
            "url": page.url,
            "raw_marker": "UDJAT_BROWSER_XSS" in page.content(),
        }

        page.goto(f"{BASE}/ba_captcha_bypass.php", wait_until="domcontentloaded")
        page.screenshot(path=str(OUT / "04-captcha.png"), full_page=True)
        frame = page.locator("iframe").first
        frame.screenshot(path=str(OUT / "05-captcha-image.png"))
        evidence["pages"]["captcha"] = {
            "title": page.title(),
            "url": page.url,
            "iframe": frame.get_attribute("src"),
        }

        page.goto(f"{BASE}/manual_interv.php", wait_until="domcontentloaded")
        page.screenshot(path=str(OUT / "06-manual-interv.png"), full_page=True)
        evidence["pages"]["manual_interv"] = {"title": page.title(), "url": page.url}

        browser.close()
    (OUT / "browser-evidence.json").write_text(
        json.dumps(evidence, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(evidence, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
