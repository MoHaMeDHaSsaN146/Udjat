"""Operator-supplied authenticated testing: one login POST, then a session.

WHY THIS EXISTS
---------------
A real bug-bounty target is mostly behind a login. The tool could already use a
session the operator captured by hand (paste cookies, or import a HAR), but
that breaks every few hours when the session expires, and it cannot support
second-order injection at all — that needs a live session plus a sequence
(inject -> stored -> consumed elsewhere).

So the operator supplies a username and a password for a test account THEY
registered. The tool performs exactly ONE POST to the login endpoint with those
credentials, keeps the resulting session, and the rest of the pipeline uses it
unchanged.

WHAT THIS MODULE WILL NEVER DO
------------------------------
- generate a username or password
- register an account (no signup)
- guess, spray or brute-force credentials
- store the password in the project DB, a log line, or a report
- POST anything else: every later POST needs immediate operator approval

The single login POST needs no per-run approval because its inputs are the
operator's own, given explicitly. That is the whole distinction: the tool is
not choosing what to send, it is replaying a decision the operator already made.
"""

from __future__ import annotations

import html
import html.parser
import json
import ssl
import http.cookiejar
import re
import urllib.parse
import urllib.request

MAX_BODY = 512 * 1024
DEFAULT_TIMEOUT = 20

# Same shape as scan._IDENTITY_FIELD_RE: the field a login form asks for besides
# the password. Kept local on purpose — scan imports this module, so importing
# scan back would be a cycle.
_IDENTITY_RE = re.compile(
    r"(?i)^(?:user(?:name)?|user_?name|user_?id|userid|login(?:_?name)?|"
    r"j_username|email(?:address)?|e-?mail(?:_?address)?|account|uid|uname|"
    r"tbusername|useremail|loginfmt|signin|identifier|username_?or_?email)$")


def _identity_key(name: str) -> str:
    """The bare field name behind framework wrappers: ``user[login]`` -> ``login``.

    Tomcat/Spring post ``j_username``, WordPress ``user_login``, and several
    frameworks wrap the field in the model name (``user[login]``,
    ``session[username_or_email]``). Matching the raw name missed all of them,
    which is how a login form ends up reported as "no credential form".
    """
    value = (name or "").strip().lower()
    wrapped = re.fullmatch(r"[a-z0-9_.\-]*\[([^\]]{1,60})\]", value)
    if wrapped:
        value = wrapped.group(1).strip()
    elif "." in value:
        value = value.rsplit(".", 1)[-1].strip()
    return value
# A "new"/"confirm"/"reset" password field means a credential CHANGE form, not
# a login. Same pattern scan._CHANGE_PASSWORD_RE uses, and the same rule: ONE
# such field disqualifies the whole form. Matching only the chosen slot let
# `password_new` + `password_conf` through on the confirm field, because "conf"
# is not "confirm" — the form then looked like a login.
_CHANGE_PW_RE = re.compile(r"new|conf|confirm|repeat|again|reset|retype", re.I)
# Anti-CSRF and framework state: these are carried, never chosen as the slot.
_STATE_NAME_RE = re.compile(r"(?i)^(?:_|__|csrf|xsrf|token|authenticity|"
                            r"viewstate|eventvalidation|viewstategenerator)")
_SUBMIT_TYPES = frozenset({"submit", "button", "image"})
_SUBMIT_HINT_RE = re.compile(
    r"(?i)(?:login|log-in|signin|sign-in|submit|continue|next)")


class LoginError(ValueError):
    """A login could not be attempted at all (bad URL, no form, no fields)."""


class _FormParser(html.parser.HTMLParser):
    """Forms with field names, types AND values.

    ``inputs.parse_forms`` deliberately drops values (it answers "which fields
    exist"). A login POST needs the opposite: ASP.NET's ``__VIEWSTATE`` and
    ``__EVENTVALIDATION`` must be echoed back byte-for-byte or the server
    rejects the post, so this parser keeps them.
    """

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            action = urllib.parse.urljoin(self.base_url, attrs.get("action") or "")
            self._current = {
                "action": action or self.base_url,
                "method": (attrs.get("method") or "get").lower(),
                "fields": [],
            }
            return
        if tag == "input" and self._current is not None:
            name = attrs.get("name")
            if not name:
                return
            self._current["fields"].append({
                "name": name,
                "type": (attrs.get("type") or "text").lower(),
                "value": attrs.get("value") or "",
            })
        elif tag == "button" and self._current is not None:
            name = attrs.get("name")
            if name:
                # A button without an explicit type is a submit control in
                # HTML. Legacy PHP/ASP login handlers often gate on its name.
                self._current["fields"].append({
                    "name": name,
                    "type": (attrs.get("type") or "submit").lower(),
                    "value": attrs.get("value") or "",
                })
        elif tag in ("textarea", "select") and self._current is not None:
            name = attrs.get("name")
            if name:
                self._current["fields"].append({
                    "name": name,
                    "type": "textarea" if tag == "textarea" else "select",
                    "value": "",
                })

    def handle_endtag(self, tag):
        if tag == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None

    def close(self):
        super().close()
        if self._current is not None:
            self.forms.append(self._current)
            self._current = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def parse_forms(body: bytes | str, base_url: str) -> list[dict]:
    if not body:
        return []
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    if "<form" not in text.lower():
        return []
    parser = _FormParser(base_url)
    try:
        parser.feed(text[:200_000])
        parser.close()
    except (ValueError, AssertionError):
        parser.close()
    return parser.forms


def _opener(jar: http.cookiejar.CookieJar, follow: bool, ssl_context=None):
    """Budget-aware when a run context exists, plain otherwise.

    The scan path always has a context, so target traffic there is paced and
    budgeted like every other request. A standalone `test login` from the CLI
    has none; refusing to run at all would make the feature unusable, and
    falling back silently would hide the difference — so the fallback is
    explicit here and the caller reports which mode it used.
    """
    from app.runtime import current
    handlers = [urllib.request.HTTPCookieProcessor(jar)]
    if ssl_context is not None:
        # Explicit opt-in only: the operator accepted an invalid certificate
        # for THIS login, and the CLI prints the flag so it is never silent.
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    if current.get() is not None:
        from app.budget_http import handlers as budget_handlers
        handlers.extend(budget_handlers())
    if not follow:
        handlers.append(_NoRedirect())
    return urllib.request.build_opener(*handlers)


def _read(response) -> str:
    try:
        return response.read(MAX_BODY).decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""


def _looks_like_html_page(body: str, content_type: str) -> bool:
    """Whether the GET answer is an HTML page, even when no form was found.

    The auto mode must not turn an ordinary HTML page with no credential form
    into a JSON API login. A missing or misleading Content-Type is common on
    small login pages, so the body is checked as a second signal. JSON and
    plain-text answers remain eligible for the explicit API/SPA fallback.
    """
    stripped = (body or "").lstrip()
    if stripped.startswith(("{", "[")):
        return False
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    if media_type in ("text/html", "application/xhtml+xml"):
        return True
    head = stripped[:4096].lower()
    return ("<html" in head or "<body" in head or "<form" in head
            or "<!doctype html" in head)


def _credential_form(forms, username_field, password_field):
    """The form that can carry a credential pair, plus its two slots."""
    for form in forms:
        fields = form.get("fields") or []
        passwords = [f for f in fields if f["type"] == "password"]
        if not passwords:
            continue
        # One change-shaped password field disqualifies the WHOLE form.
        if any(_CHANGE_PW_RE.search(f["name"]) for f in passwords):
            continue
        if password_field:
            chosen = next((f for f in passwords if f["name"] == password_field), None)
        else:
            chosen = passwords[0]
        if chosen is None:
            continue
        if username_field:
            user = next((f for f in fields if f["name"] == username_field), None)
        else:
            # A KNOWN identity name wins over "the first text input". The old
            # order was the reverse, so a login form with a search box (or any
            # text field) above the username sent the search term as the
            # username — the form then looked rejected, not misread.
            candidates = [f for f in fields
                          if f["type"] not in ("password", "hidden", "submit")
                          and not _STATE_NAME_RE.search(f["name"])]
            user = next((f for f in candidates
                         if _IDENTITY_RE.match(_identity_key(f["name"]))), None)
            if user is None and candidates:
                user = candidates[0]
            if user is None:
                user = next((f for f in fields
                             if _IDENTITY_RE.match(_identity_key(f["name"]))), None)
        if user is None:
            continue
        return form, user, chosen
    return None, None, None


def _primary_submit(fields):
    """The submit control a legacy login handler expects to be pressed.

    PHP and ASP forms commonly gate their POST handler on the submit button's
    name (PracticeB 2.2 requires ``form=submit``). Hidden state alone is not
    enough, so choose one real submit control, preferring a login-shaped one.
    Image and generic button controls are not pressed: they can carry UI-only
    or coordinate semantics.
    """
    candidates = [f for f in fields
                  if f.get("type") == "submit" and f.get("name")]
    if not candidates:
        return None
    return next((f for f in candidates
                 if _SUBMIT_HINT_RE.search(f["name"] + " " + f.get("value", ""))),
                candidates[0])


def _cookie_header(jar: http.cookiejar.CookieJar) -> str:
    pairs = []
    for cookie in jar:
        pairs.append(f"{cookie.name}={cookie.value}")
    return "; ".join(pairs)


def _scrub(text: str, *secrets: str) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    return text


def _find_token(payload) -> str:
    """The first bearer-shaped token in a JSON login response.

    Covers the shapes seen in the wild (access_token, authentication.token,
    nested data/result envelopes) without trusting one vendor's field name.
    A value shorter than 16 chars is not a credential and is never returned.
    """
    if isinstance(payload, dict):
        for key in ("token", "access_token", "accessToken", "jwt", "id_token"):
            value = payload.get(key)
            if (isinstance(value, str) and len(value) >= 16
                    and not any(c.isspace() for c in value)):
                return value
        for key in ("authentication", "data", "result", "user"):
            found = _find_token(payload.get(key))
            if found:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = _find_token(item)
            if found:
                return found
    return ""


def _json_login(login_url: str, username: str, password: str, *,
                username_field: str | None, password_field: str | None,
                timeout: int, context) -> dict:
    """One JSON credential POST for API/SPA logins that have no HTML form.

    This is a *login*, not a probe: the endpoint comes from the operator, the
    credentials are the operator's registered account, and exactly one POST is
    made. A bearer token is returned to the caller, never logged.
    """
    field_user = username_field or "email"
    field_pass = password_field or "password"
    payload = json.dumps({field_user: username, field_pass: password}).encode()
    request = urllib.request.Request(
        login_url, data=payload, method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"})
    jar = http.cookiejar.CookieJar()
    poster = _opener(jar, follow=False, ssl_context=context)
    post_status = None
    body = ""
    location = None
    try:
        response = poster.open(request, timeout=timeout)
        post_status = getattr(response, "status", None) or response.getcode()
        body = _read(response)
        location = response.headers.get("Location")
    except urllib.error.HTTPError as exc:
        post_status, body = exc.code, _read(exc)
        location = exc.headers.get("Location") if exc.headers else None
    except (OSError, ValueError) as exc:
        return {"verdict": "ambiguous", "reason": _scrub(
            f"JSON login POST failed: {type(exc).__name__}", password),
            "cookies": "", "bearer": "", "status": None, "location": None,
            "username_field": field_user, "password_field": field_pass,
            "action": login_url, "mode": "json", "new_cookies": []}

    parsed = None
    try:
        parsed = json.loads(body) if body else None
    except (ValueError, TypeError):
        parsed = None
    token = _find_token(parsed) if parsed is not None else ""
    new_cookies = {c.name for c in jar}
    if post_status in (401, 403):
        verdict, reason = "rejected", f"JSON login answered {post_status}"
    elif token:
        verdict, reason = "success", f"JSON login issued a bearer token (status {post_status})"
    elif post_status and 200 <= post_status < 300 and new_cookies:
        verdict, reason = "success", "JSON login issued cookies"
    elif post_status and 200 <= post_status < 300:
        verdict, reason = "ambiguous", "status 200 but no token and no cookies in the response"
    else:
        verdict, reason = "ambiguous", f"status {post_status}, no token in the response"
    return {"verdict": verdict, "reason": _scrub(reason, password, token),
            "cookies": _cookie_header(jar), "bearer": token,
            "status": post_status, "location": location,
            "username_field": field_user, "password_field": field_pass,
            "action": login_url, "mode": "json",
            "new_cookies": sorted(new_cookies)}


def login(project, login_url: str, username: str, password: str, *,
          username_field: str | None = None, password_field: str | None = None,
          timeout: int = DEFAULT_TIMEOUT, insecure: bool = False,
          mode: str = "auto") -> dict:
    """Perform the single operator-authorized login POST.

    Returns a verdict dict. The password is NEVER part of the result, and every
    message is scrubbed before it is returned, so a caller cannot leak it into
    a report by accident.
    """
    if not username or not password:
        raise LoginError("username and password are both required")
    if not login_url.startswith(("http://", "https://")):
        raise LoginError("login URL must be http(s)")

    if mode not in ("auto", "form", "json"):
        raise LoginError("login mode must be auto, form or json")
    context = ssl._create_unverified_context() if insecure else None
    jar = http.cookiejar.CookieJar()
    getter = _opener(jar, follow=True, ssl_context=context)
    page_error = ""
    page_content_type = ""
    body = ""
    status = None
    try:
        page = getter.open(urllib.request.Request(login_url), timeout=timeout)
        page_content_type = (getattr(page, "headers", {}) or {}).get(
            "Content-Type", "") or ""
        body = _read(page)
        status = getattr(page, "status", None) or page.getcode()
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        page_error = f"login page unreachable: {type(exc).__name__}: {reason}"

    form = user_slot = pass_slot = None
    if body:
        form, user_slot, pass_slot = _credential_form(
            parse_forms(body, login_url), username_field, password_field)
    if form is None:
        # `json` is explicit. `auto` falls back only when the GET answer is not
        # an HTML page: an HTML login page with no credential form is broken or
        # misconfigured, and POSTing JSON there would be a guess. An API/SPA
        # endpoint, an empty answer or an unreachable GET can still use the
        # operator-authorized JSON login below.
        if mode == "json" or (
                mode == "auto" and
                not _looks_like_html_page(body, page_content_type)):
            return _json_login(
                login_url, username, password,
                username_field=username_field, password_field=password_field,
                timeout=timeout, context=context)
        raise LoginError(_scrub(
            page_error or "no credential form on the login page "
            "(is this an API/SPA login? pass the field names)", password))

    data: list[tuple[str, str]] = []
    for field in form.get("fields") or ():
        name = field["name"]
        if name in (user_slot["name"], pass_slot["name"]):
            continue
        # Hidden state is echoed; a submit button is not pressed by name here,
        # because pressing one is a UI decision and the endpoint does not need it.
        if field["type"] in _SUBMIT_TYPES:
            continue
        data.append((name, field["value"]))
    data.append((user_slot["name"], username))
    data.append((pass_slot["name"], password))
    submit = _primary_submit(form.get("fields") or ())
    if submit is not None:
        data.append((submit["name"], submit["value"]))

    action = form.get("action") or login_url
    method = form.get("method") or "post"
    payload = urllib.parse.urlencode(data).encode()
    request = urllib.request.Request(
        action if method == "post" else
        action + ("&" if "?" in action else "?") + payload.decode(),
        data=payload if method == "post" else None,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST" if method == "post" else "GET")

    before = {(c.name, c.value) for c in jar}
    poster = _opener(jar, follow=False, ssl_context=context)
    try:
        response = poster.open(request, timeout=timeout)
        post_status = getattr(response, "status", None) or response.getcode()
        post_body = _read(response)
        location = response.headers.get("Location")
    except urllib.error.HTTPError as exc:
        post_status, post_body = exc.code, _read(exc)
        location = exc.headers.get("Location") if exc.headers else None
    except (OSError, ValueError) as exc:
        return {"verdict": "ambiguous", "reason": _scrub(
            f"POST failed: {type(exc).__name__}", password),
            "cookies": "", "status": None, "location": None,
            "username_field": user_slot["name"],
            "password_field": pass_slot["name"], "action": action}

    after = {(c.name, c.value) for c in jar}
    new_cookies = after - before
    still_has_password = any(
        f["type"] == "password"
        for f in (parse_forms(post_body, action) or [{}])[0].get("fields", [])
    ) if post_body else False

    if post_status in (301, 302, 303, 307, 308) and location:
        verdict, reason = "success", "redirected after the credential POST"
    elif new_cookies and not still_has_password:
        verdict, reason = "success", "new cookie issued and the form is gone"
    elif post_status == 200 and still_has_password:
        verdict, reason = "rejected", "the credential form came back unchanged"
    else:
        verdict, reason = "ambiguous", (
            f"status {post_status}, no redirect, no new cookie, no form")

    return {
        "verdict": verdict,
        "reason": _scrub(reason, password),
        "cookies": _cookie_header(jar),
        "status": post_status,
        "location": location,
        "username_field": user_slot["name"],
        "password_field": pass_slot["name"],
        "action": action,
        "mode": "form", "bearer": "",
        "new_cookies": sorted(name for name, _ in new_cookies),
    }


def save(project, name: str, role: str, host: str, result: dict,
         https_only: bool = False) -> dict:
    """Persist a successful login as a normal session (cookies only)."""
    from app import sessions
    if result.get("verdict") != "success":
        raise LoginError("only a successful login can be saved")
    if not result.get("cookies") and not result.get("bearer"):
        raise LoginError("the login produced no session material to save")
    return sessions.save_session(
        project, name, role or "authenticated", host,
        result.get("cookies", ""),
        notes="operator-supplied credentials; one POST at "
              f"{result.get('action', '')}",
        https_only=https_only, bearer=result.get("bearer", ""))
