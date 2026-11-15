"""TEMPORARY DIAGNOSTIC — Phase A DOM form census. Do not use in production.

This script opens ONE operator-supplied URL in a managed browser, waits for
the SPA to settle, and reports the visible forms and field names in the DOM.
It has no submit path:

* methods are restricted to GET/HEAD at the network guard;
* no click, fill, press, or form submission is performed;
* it never reads input values, cookies, tokens, or response bodies;
* it is not imported by the application and does not modify browser_discovery.

The URL is supplied at runtime on purpose: no target, lesson, or route name is
embedded here.

Example (Kali):
    python3 labs/webgoat/dom_form_census.py \
      --project-dir /home/kali/udjat-run/projects/webgoat-2025-3 \
      --session webgoat-udjatlab \
      --url http://127.0.0.1:8080/WebGoat/IDOR.lesson \
      --out /tmp/dom-form-census.json
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.parse
from pathlib import Path

from app.browser.config import (
    BrowserOptions, Config, LoggingOptions, Pacing, ReportOptions, Runs,
    Timeouts, Instrumentation,
)
from app.browser.guard import NetworkGuard
from app.browser.manager import BrowserManager
from app.browser.session import material_for_url
from app.models import Project


CENSUS_JS = r"""
() => {
  const visible = (element) => {
    if (!element) return false;
    const style = getComputedStyle(element);
    if (style.display === 'none' || style.visibility === 'hidden'
        || Number(style.opacity) === 0) return false;
    const rect = element.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const forms = Array.from(document.querySelectorAll('form'));
  const visibleForms = forms.filter(visible).map((form, index) => {
    const controls = Array.from(form.querySelectorAll(
      'input, select, textarea, button'));
    const controlRows = controls.map((control) => ({
      tag: control.tagName.toLowerCase(),
      name: control.getAttribute('name') || '',
      type: (control.getAttribute('type') || '').toLowerCase(),
      visible: visible(control),
    }));
    const submits = controls.filter((control) => {
      const tag = control.tagName.toLowerCase();
      const type = (control.getAttribute('type') || '').toLowerCase();
      if (tag === 'button') return type === '' || type === 'submit';
      if (tag === 'input') return type === 'submit' || type === 'image';
      return false;
    }).map((control) => ({
      tag: control.tagName.toLowerCase(),
      name: control.getAttribute('name') || '',
      type: (control.getAttribute('type') || '').toLowerCase(),
      visible: visible(control),
    }));
    return {
      index,
      id: form.getAttribute('id') || '',
      name: form.getAttribute('name') || '',
      action: form.getAttribute('action') || '',
      method: (form.getAttribute('method') || 'get').toLowerCase(),
      visible: true,
      fields: controlRows.filter((row) => row.visible),
      all_field_count: controlRows.length,
      submit_controls: submits,
      has_submit: submits.length > 0,
    };
  });
  return {
    url: location.href,
    title: document.title || '',
    ready_state: document.readyState,
    total_forms: forms.length,
    visible_forms: visibleForms.length,
    forms: visibleForms,
    hash: location.hash || '',
  };
}
"""

STATE_JS = r"""
() => {
  const body = document.body;
  return {
    title: document.title || '',
    ready_state: document.readyState,
    body_text: body ? body.innerText.slice(0, 600) : '',
    body_class: body ? body.className : '',
    ng_view: !!document.querySelector('[ng-view]'),
    ng_app: !!document.querySelector('[ng-app]'),
    form_count: document.querySelectorAll('form').length,
    anchor_count: document.querySelectorAll('a[href]').length,
  };
}
"""


def _safe_url(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
        names = [name for name, _value in urllib.parse.parse_qsl(
            parts.query, keep_blank_values=True)]
        query = urllib.parse.urlencode({name: "" for name in names}) if names else ""
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, query, ""))
    except ValueError:
        return ""


def _config(url: str) -> Config:
    host = urllib.parse.urlsplit(url).hostname or ""
    return Config(
        path=Path("dom-form-census"),
        allowlist=(host,),
        # Phase A is read-only. A POST is aborted by the guard, never sent.
        methods=("GET", "HEAD"),
        pacing=Pacing(delay_ms=0, max_rps=5.0, max_pages=1),
        timeouts=Timeouts(navigation_ms=20_000, settle_ms=2_500),
        runs=Runs(confirmations=1, parallel_pages=1),
        instrumentation=Instrumentation(),
        browser=BrowserOptions(headless=True),
        logging=LoggingOptions(level="WARNING", dir="data/dom-form-census"),
        report=ReportOptions(dir="labs/webgoat/census", json_name="",
                              markdown_name=""),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-dir", required=True,
                        help="project directory containing project.db and sessions.json")
    parser.add_argument("--session", required=True,
                        help="saved session name bound to this origin")
    parser.add_argument("--url", required=True,
                        help="one absolute http(s) lesson/page URL to inspect")
    parser.add_argument("--settle-ms", type=int, default=3_000,
                        help="extra settle window after navigation (default 3000)")
    parser.add_argument("--wait-ms", type=int, default=8_000,
                        help="maximum extra polling window for visible forms")
    parser.add_argument("--out", default="", help="optional JSON output path")
    args = parser.parse_args(argv)

    pdir = Path(args.project_dir).resolve()
    project = Project(
        name=pdir.name,
        root_target=urllib.parse.urlsplit(args.url).hostname or "",
        project_dir=pdir,
        db_path=pdir / "project.db",
        scope_path=pdir / ".scope",
    )
    try:
        cookies, headers = material_for_url(project, args.session, args.url)
    except Exception as exc:
        print(json.dumps({"error": f"session: {type(exc).__name__}: {exc}"}))
        return 2

    config = _config(args.url)
    guard = NetworkGuard(config)
    console_errors: list[dict[str, str]] = []
    page_errors: list[str] = []
    network: list[dict[str, object]] = []
    report: dict[str, object] = {
        "diagnostic": "dom_form_census",
        "phase": "A",
        "mutating_actions": False,
        "url": _safe_url(args.url),
        "console_errors": console_errors,
        "page_errors": page_errors,
        "network": network,
    }

    def on_console(message) -> None:  # noqa: ANN001 - Playwright message
        try:
            if str(message.type) in ("error", "warning"):
                console_errors.append({
                    "type": str(message.type),
                    "text": str(message.text)[:500],
                })
        except Exception:
            pass

    def on_page_error(exc) -> None:  # noqa: ANN001 - Playwright error
        try:
            page_errors.append(str(exc)[:500])
        except Exception:
            pass

    def on_request(request) -> None:  # noqa: ANN001 - Playwright request
        try:
            kind = str(getattr(request, "resource_type", "") or "")
            if kind not in ("document", "xhr", "fetch"):
                return
            network.append({
                "method": str(request.method),
                "url": _safe_url(str(request.url)),
                "resource_type": kind,
            })
        except Exception:
            pass

    def on_response(response) -> None:  # noqa: ANN001 - Playwright response
        try:
            url = _safe_url(str(response.url))
            for row in reversed(network):
                if row["url"] == url:
                    row["status"] = int(response.status)
                    break
        except Exception:
            pass

    try:
        with BrowserManager(config, guard, cookies=cookies, headers=headers) as browser:
            with browser.discovery_page(
                    args.url, settle_ms=args.settle_ms,
                    on_page=lambda page: (
                        page.on("console", on_console),
                        page.on("pageerror", on_page_error),
                        page.on("request", on_request),
                        page.on("response", on_response),
                    )) as page:
                deadline = time.monotonic() + max(0, args.wait_ms) / 1000.0
                census = page.evaluate(CENSUS_JS)
                while (int(census.get("visible_forms") or 0) == 0
                       and time.monotonic() < deadline):
                    page.wait_for_timeout(500)
                    census = page.evaluate(CENSUS_JS)
                report["census"] = census
                report["final_url"] = _safe_url(page.url)
                report["login_gate"] = "/login" in urllib.parse.urlsplit(
                    page.url).path.lower()
                report["state"] = page.evaluate(STATE_JS)
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        print(json.dumps(report, indent=2, sort_keys=True))
        return 3
    finally:
        report["blocked_requests"] = guard.summary()["blocked"]
        report["stop_reason"] = guard.stop_reason

    text = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
