"""Does the page's jQuery deep-merge write Object.prototype?

jQuery before 3.4.0 lets ``$.extend(true, target, source)`` walk a
``__proto__`` key, so a server-supplied JSON body merged into a config object
can set a property on ``Object.prototype`` for the whole page.  The pattern is
scenario-specific and browser-only: a static reader can see the library
version, but only the running library can prove the merge.

The probe loads the page in Chromium, asks the *shipped* jQuery to merge a
``__proto__`` document with a random marker, and reads the marker back from a
fresh object.  Nothing is sent to the server beyond the page load, and no
gadget is exercised: the claim is "this build pollutes", not "this page has an
XSS gadget" — the gadget is the operator's next step.

Opt-in with ``settings.browser_verify: true`` (the same flag the client-side
probe uses).  Without Playwright the module reports ``blocked`` with the
interpreter's own error, never a guess.
"""
from __future__ import annotations

import importlib.util

from app.capabilities.base import Context, Result

NAME = "jquery_extend_pp_probe"
CATEGORY = "CLIENT"
MODE = "probe"
ANONYMOUS = True

#: A vulnerable deep merge writes the marker to Object.prototype; a patched
#: one ignores the key.  The marker is random per run, so a page that already
#: defines it cannot answer for the library.
_JS = """() => {
  const jq = window.jQuery || window.$;
  if (!jq || typeof jq.extend !== "function" || !jq.fn) {
    return {ok: false, reason: "no jQuery global"};
  }
  const marker = "udjat_pp_" + Math.random().toString(36).slice(2, 10);
  const before = ({} )[marker];
  let error = "";
  try {
    jq.extend(true, {}, JSON.parse('{"__proto__":{"' + marker + '":"1"}}'));
  } catch (e) { error = String(e); }
  const after = ({} )[marker];
  return {ok: true, version: String(jq.fn.jquery || ""), marker: marker,
          before: String(before), after: String(after), error: error};
}"""


def _enabled(ctx: Context) -> bool:
    value = ctx.setting("browser_verify", False)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _playwright_error() -> str:
    if importlib.util.find_spec("playwright") is None:
        return "ModuleNotFoundError: No module named 'playwright'"
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except Exception as exc:  # a broken install is not a missing one
        return f"{type(exc).__name__}: {exc}"
    return ""


def _page_url(ctx: Context) -> str:
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() == "GET":
            path = str(row.get("path") or row.get("route") or "")
            if path and "{" not in path:
                return ctx.url(path)
    return ctx.base_url


def _inspect(url: str) -> dict:
    """Load the page in Chromium and run the merge; the only browser call."""
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=15000)
            return page.evaluate(_JS) or {}
        finally:
            browser.close()


def _older_than_340(version: str) -> bool:
    try:
        parts = [int(p) for p in version.split(".")[:3]]
    except ValueError:
        return False
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts) < (3, 4, 0)


def run(ctx: Context) -> list[Result]:
    if not _enabled(ctx):
        return [Result(
            NAME, CATEGORY, "blocked",
            "Browser verification is not enabled for this target",
            "set settings.browser_verify: true to launch Chromium for this "
            "check; the probe is opt-in because a browser costs a page load")]
    missing = _playwright_error()
    if missing:
        return [Result(
            NAME, CATEGORY, "blocked",
            "Playwright is not available in this interpreter",
            f"{missing}; install playwright and its Chromium build on the "
            "scan host")]
    url = _page_url(ctx)
    try:
        data = _inspect(url)
    except Exception as exc:  # a navigation failure is a block, not a verdict
        return [Result(
            NAME, CATEGORY, "blocked", "The page could not be loaded in Chromium",
            f"{url}: {type(exc).__name__}: {exc}", url=url)]
    if not data.get("ok"):
        return [Result(
            NAME, CATEGORY, "negative",
            "The page does not expose a jQuery object to test",
            f"{url}: {data.get('reason') or 'no jQuery'}", url=url)]
    version = str(data.get("version") or "")
    polluted = str(data.get("after") or "") == "1"
    evidence = (f"{url}: jQuery {version or 'unknown'}; marker "
                f"{data.get('marker')}; before={data.get('before')!r}; "
                f"after={data.get('after')!r}"
                + (f"; merge error: {data['error']}" if data.get("error") else ""))
    if polluted:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "The shipped jQuery deep-merge writes Object.prototype",
            evidence + "; $.extend(true, …) accepted a __proto__ key, so any "
            "server JSON merged into a config object can pollute the page "
            "(CVE-2019-11358 class). A render gadget is a separate step.",
            url=url, raw={"version": version, "marker": data.get("marker")})]
    if _older_than_340(version):
        return [Result(
            NAME, CATEGORY, "candidate",
            "jQuery is in the affected range but this merge did not pollute",
            evidence + "; the version is below 3.4.0, yet the marker did not "
            "appear — a patched build or a different merge path. Confirm the "
            "exact bundle before reporting.",
            url=url, raw={"version": version})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The shipped jQuery does not pollute Object.prototype through extend",
        evidence, url=url, raw={"version": version})]
