"""Browser lifecycle + one isolated observation.

The manager owns exactly one Chromium process and one *fresh context per
probe*: no cookies, no storage and no service worker survive from one probe to
the next, so a "confirmed" finding cannot be an artefact of state left by the
previous run.  Every context is closed in ``finally``.

The only code that touches Playwright lives here.  Detectors never see a
browser object; they see an :class:`Observation`.
"""

from __future__ import annotations

import json
import logging
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from app.browser.config import Config
from app.browser.guard import NetworkGuard, install_guard
from app.browser.instrumentation import (
    CLICK_LOCATION_ANCHOR_JS,
    CLICK_TOKEN_LINK_JS,
    POST_MESSAGE_JS,
    SNAPSHOT_JS,
    build_init_script,
)

log = logging.getLogger("udjat.browser")

#: Where a SPA is likely to keep its bearer token. Setting a key a page never
#: reads is harmless; missing the one it does read silently downgrades the whole
#: run to anonymous. Kept as a list (not a guess at one name) for the same
#: reason the login identity slot accepts more than one field name.
TOKEN_STORAGE_KEYS = ("token", "access_token", "jwt", "auth_token", "id_token")


def _storage_seed_script(storage: dict[str, str]) -> str:
    """Init script that seeds exact localStorage entries before page scripts.

    Some SPAs store their whole session object here (for example a JSON
    ``token`` object) instead of a plain bearer string.  The operator supplies
    the seed in the session store; it is written verbatim, never logged.
    """
    script = "try {"
    for key, value in storage.items():
        script += (f" localStorage.setItem({json.dumps(key)}, "
                   f"{json.dumps(value)});")
    script += " } catch (e) {}"
    return script


@dataclass
class Observation:
    probe_url: str
    ok: bool
    final_url: str = ""
    snapshot: dict[str, Any] = field(default_factory=dict)
    blocked: list[dict[str, str]] = field(default_factory=list)
    error: str = ""
    #: The HTTP response body of the first navigation, when Playwright exposes
    #: it.  A reflected-XSS finding needs to prove the payload came back from
    #: the server, not only that a client-side sink executed it; this is the
    #: server-side half of that proof.  Never stored in a report.
    response_text: str = ""
    elapsed_ms: int = 0

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self.snapshot.get("events") or [])

    @property
    def hits(self) -> list[dict[str, Any]]:
        return list(self.snapshot.get("hits") or [])

    @property
    def text(self) -> str:
        return str(self.snapshot.get("text") or "")

    def blocked_navigation(self, needle: str) -> list[dict[str, str]]:
        return [
            b for b in self.blocked
            if needle and needle in b.get("url", "")
            and b.get("resource_type") in ("document", "xhr", "fetch")
        ]


class BrowserManager:
    def __init__(self, config: Config, guard: NetworkGuard,
                 cookies: list[dict[str, str]] | None = None,
                 headers: dict[str, str] | None = None,
                 storage: dict[str, str] | None = None):
        self.config = config
        self.guard = guard
        self._pw = None
        self._browser = None
        self.pages_opened = 0
        # Session material comes from the operator's host-locked store.  Keep
        # cookies and headers separate so cookie-only callers keep working,
        # while bearer/custom headers are sent as request headers and the
        # optional localStorage seed is written before page scripts run.  Values
        # are never logged and never serialised into a report.
        self.cookies = cookies or []
        self.headers = dict(headers or {})
        self.storage = dict(storage or {})

    # -- lifecycle -------------------------------------------------------
    def __enter__(self) -> "BrowserManager":
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        self._browser = self._pw.chromium.launch(headless=self.config.browser.headless)
        return self

    def __exit__(self, *exc_info) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            self._browser = None
            if self._pw is not None:
                self._pw.stop()
                self._pw = None

    # -- discovery page ---------------------------------------------------
    @contextmanager
    def discovery_page(self, url: str, *, settle_ms: int = 0,
                       on_page=None):  # noqa: ANN001 - Playwright page callback
        """One authenticated page for DOM-driven discovery.

        Unlike :meth:`observe`, this keeps the same page alive while the
        caller opens routes exposed by the SPA.  The recorder attaches before
        navigation, so the first XHR/fetch is not lost.  Cookie rejection is
        fatal rather than a silent anonymous downgrade.
        """
        if self._browser is None:
            raise RuntimeError("BrowserManager used outside its context manager")
        if self.pages_opened >= self.config.pacing.max_pages:
            raise RuntimeError(
                f"page budget exhausted ({self.config.pacing.max_pages})")
        self.pages_opened += 1
        context = None
        page = None
        try:
            extra_headers = dict(self.config.browser.headers)
            extra_headers.update(self.headers)
            extra_headers = {
                name: value for name, value in extra_headers.items()
                if name.lower() != "cookie"
            }
            context = self._browser.new_context(
                accept_downloads=False,
                user_agent=self.config.browser.user_agent,
                extra_http_headers=extra_headers or None,
                java_script_enabled=True,
                service_workers="block",
            )
            install_guard(context, self.guard)
            if self.cookies:
                try:
                    context.add_cookies(self.cookies)
                except Exception as exc:
                    raise RuntimeError(
                        f"session cookies rejected by the browser: {exc}") from exc
            authorization = self.headers.get("Authorization", "")
            if authorization.lower().startswith("bearer "):
                bearer = authorization.split(" ", 1)[1]
                script = "try {"
                for key in TOKEN_STORAGE_KEYS:
                    script += (f" localStorage.setItem({json.dumps(key)}, "
                               f"{json.dumps(bearer)});")
                script += " } catch (e) {}"
                context.add_init_script(script=script)
            if self.storage:
                # After the bearer loop on purpose: an exact seed (for example
                # a JSON session object under the same key) must win over the
                # conventional plain-string bearer keys.
                context.add_init_script(
                    script=_storage_seed_script(self.storage))
            page = context.new_page()
            page.set_default_timeout(self.config.timeouts.navigation_ms)
            if on_page is not None:
                on_page(page)
            page.goto(url, wait_until="domcontentloaded",
                      timeout=self.config.timeouts.navigation_ms)
            if settle_ms:
                page.wait_for_timeout(settle_ms)
            yield page
        finally:
            if page is not None:
                try:
                    page.close()
                except Exception:
                    pass
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass

    # -- one observation -------------------------------------------------
    def observe(self, url: str, token: str, action: str = "") -> Observation:
        import time

        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import TimeoutError as PlaywrightTimeout

        if self._browser is None:
            raise RuntimeError("BrowserManager used outside its context manager")
        if self.pages_opened >= self.config.pacing.max_pages:
            return Observation(probe_url=url, ok=False,
                               error=f"page budget exhausted ({self.config.pacing.max_pages})")
        self.pages_opened += 1

        blocked_before = len(self.guard.blocked)
        started = time.monotonic()
        context = None
        page = None
        result = Observation(probe_url=url, ok=False)
        try:
            extra_headers = dict(self.config.browser.headers)
            extra_headers.update(self.headers)
            context = self._browser.new_context(
                accept_downloads=False,
                user_agent=self.config.browser.user_agent,
                extra_http_headers=extra_headers or None,
                java_script_enabled=True,
                service_workers="block",
            )
            install_guard(context, self.guard)
            if self.cookies:
                try:
                    context.add_cookies(self.cookies)
                except Exception as exc:
                    # A rejected cookie jar means this observation would run
                    # ANONYMOUS. Continuing with a warning produced reports that
                    # read as authenticated while every request was anonymous —
                    # a silent downgrade of exactly the thing the session was
                    # supplied for. Refuse the observation instead; the caller
                    # sees ok=False with a reason it can act on.
                    result.error = (f"session cookies rejected by the browser: "
                                    f"{exc} — refusing to observe anonymously")
                    log.warning("observation refused for %s: %s", url, result.error)
                    return result
            # PracticeC and similar Angular apps authenticate their SPA from
            # localStorage, not only from the request header. One hardcoded key
            # ('token') worked for PracticeC and for nothing else: an app that
            # stores access_token/jwt/auth_token stayed logged out inside the
            # browser while the Authorization header was correct, and every
            # authenticated probe silently measured the anonymous page. The
            # conventional keys are all set; a page ignores the ones it does not
            # read, and they stay inside this fresh, allowlisted context.
            authorization = self.headers.get("Authorization", "")
            if authorization.lower().startswith("bearer "):
                bearer = authorization.split(" ", 1)[1]
                script = "try {"
                for key in TOKEN_STORAGE_KEYS:
                    script += (f" localStorage.setItem({json.dumps(key)}, "
                               f"{json.dumps(bearer)});")
                script += " } catch (e) {}"
                context.add_init_script(script=script)
            if self.storage:
                context.add_init_script(
                    script=_storage_seed_script(self.storage))
            page = context.new_page()
            page.set_default_timeout(self.config.timeouts.navigation_ms)
            page.add_init_script(
                script=build_init_script(self.config.instrumentation, token)
            )
            try:
                # Wait for DOMContentLoaded, not the (sometimes permanently
                # pending) load event.  The settle window then gives Angular
                # time to render and execute the injected handler.  The caller
                # can shorten navigation_ms for SPA-heavy UI runs.
                response = page.goto(url, wait_until="domcontentloaded",
                                     timeout=self.config.timeouts.navigation_ms)
                result.ok = True
                if response is not None:
                    try:
                        result.response_text = response.text()[:200000]
                    except Exception:
                        # A response body can be unavailable after a redirect
                        # or a download; the observation is still valid.
                        result.response_text = ""
            except PlaywrightTimeout as exc:
                result.error = f"navigation timeout: {exc}".strip()
            except PlaywrightError as exc:
                msg = str(exc).splitlines()[0] if str(exc) else exc.__class__.__name__
                result.error = f"navigation error: {msg}"
            if result.ok and self.config.timeouts.settle_ms:
                page.wait_for_timeout(self.config.timeouts.settle_ms)
            if result.ok and action == "click_token_link":
                try:
                    clicked = page.evaluate(CLICK_TOKEN_LINK_JS, token)
                    if clicked:
                        page.wait_for_timeout(400)
                except Exception as exc:
                    result.error = f"click action failed: {exc}"
            if result.ok and action == "click_location_anchor":
                try:
                    clicked = page.evaluate(CLICK_LOCATION_ANCHOR_JS)
                    if clicked:
                        page.wait_for_timeout(600)
                except Exception as exc:
                    result.error = f"click action failed: {exc}"
            if result.ok and action == "post_message":
                try:
                    page.evaluate(POST_MESSAGE_JS, token)
                    # postMessage delivery is a task, not a synchronous call;
                    # the listener and the handler it feeds need a turn.
                    page.wait_for_timeout(800)
                except Exception as exc:
                    result.error = f"postMessage action failed: {exc}"
            try:
                snapshot = page.evaluate(SNAPSHOT_JS)
            except Exception as exc:  # page may have navigated or crashed
                snapshot = None
                if result.ok:
                    result.error = f"snapshot failed: {exc}"
            if isinstance(snapshot, dict):
                result.snapshot = snapshot
            else:
                result.snapshot = {}
            result.final_url = page.url
        except Exception as exc:  # context creation / setup failure
            result.error = f"browser setup failed: {exc}"
            log.warning("observation failed for %s: %s", url, exc)
        finally:
            if page is not None:
                try:
                    page.close()
                except Exception:
                    pass
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass
            result.blocked = [b.as_dict() for b in self.guard.blocked[blocked_before:]]
            result.elapsed_ms = int((time.monotonic() - started) * 1000)
        return result
