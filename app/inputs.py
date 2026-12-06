"""Value-free form and query-parameter extraction from captured responses.

Every captured HTML response can name the inputs an operator would have to
submit. This module turns that into structure:

    {"action": "http://host/sqli/", "action_path": "/sqli/",
     "method": "get", "fields": [{"name": "id", "type": "text"}]}

Only field NAMES and TYPES are kept — never values, so a login form's
prefilled username, a CSRF token, or a password cannot leak into findings.
The same parser runs in ``crawl_modes.capture`` (so the dual-mode collector and
the registration-layer capture both get it) and is stored per endpoint by
``endpoint_capture``.

Evidence tokens (see playbook_engine):
    param:<name>                 query/form field name (existing namespace)
    form-param:<name>            a field observed inside a <form>
    form-param:<name>[<type>]    field name + input type
    form-type:file               at least one type=file field

Strong vs weak follows the body-format rule: a file input, or a form field
whose name is a known injection sink name (``page``, ``file``, ``url``,
``cmd`` ...), is a complete mechanism cue; a generic text field (``q``,
``id``) is only a parameter name and still needs the normal combination.
"""

from __future__ import annotations

import html.parser
import re
import urllib.parse

MAX_FORMS = 25
MAX_FIELDS = 60
MAX_PARAMS = 30
_FIELD_TYPES = {
    "input": "text", "select": "select", "textarea": "textarea",
    "button": "submit", "output": "output",
}
_SKIP_FIELD_TYPES = frozenset({"submit", "button", "reset", "image"})
_GENERIC_FIELD_NAMES = frozenset({"", "submit", "button", "reset"})
# Bare parameter names that name a mechanism rather than a generic slot.
# Kept deliberately small: adding a name here makes it strong evidence for
# every playbook that claims it, so it must be a real sink (file path, URL,
# command, template), not "id" or "q".
STRONG_FORM_PARAMS = frozenset({
    "cmd", "command", "exec", "ping", "host", "page", "file", "filename",
    "path", "include", "template", "download", "url", "redirect", "next",
    "return", "continue", "callback", "webhook",
})
# Form/query names too generic to name a mechanism. This is the ONE definition
# shared by the matcher (playbook_engine._GENERIC_FORM_NAMES) and the
# endpoint-inventory candidate bridge (scan._input_candidates): a slot that can
# never be scoring evidence must also never queue a probe, and two separate
# copies of the list drifted apart once already (a field literally named
# `name` queued an XSS probe in PracticeA while the matcher refused it).
# A sink-shaped name in STRONG_FORM_PARAMS, or a file input, stays evidence.
GENERIC_FORM_NAMES = frozenset({
    "id", "ids", "name", "names", "title", "type", "code", "status",
    "error", "errors", "message", "messages", "data", "result", "results",
    "success", "ok", "version", "count", "total", "items", "item", "list",
    "user", "username", "login", "email", "account", "password", "pass",
    "role", "roles", "value", "values", "key", "keys", "enabled",
    "default", "security", "submit", "action", "method",
})


class _FormParser(html.parser.HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.forms: list[dict] = []
        self.current: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]):
        attrs = {str(k).lower(): (v or "") for k, v in attrs}
        if tag == "form":
            action = urllib.parse.urljoin(self.base_url, attrs.get("action") or "")
            parts = urllib.parse.urlsplit(action)
            method = (attrs.get("method") or "get").strip().lower()
            if method not in ("get", "post"):
                method = "get"
            self.current = {
                "action": action,
                "action_path": parts.path or "/",
                "action_query": parts.query,
                "method": method,
                "fields": [],
                # Submit-button NAMES only (never values). A POST handler
                # commonly requires its button (`isset($_POST['Submit'])` in
                # PracticeA's exec.php); the approval page rebuilds the body from
                # these names so an approved POST test actually reaches the
                # code instead of silently acting as a GET.
                "buttons": [],
                "enctype": (attrs.get("enctype") or "").strip().lower(),
            }
            return
        if tag not in _FIELD_TYPES or self.current is None:
            return
        name = str(attrs.get("name") or "").strip()
        if tag == "input":
            field_type = (attrs.get("type") or "text").strip().lower() or "text"
        else:
            field_type = _FIELD_TYPES[tag]
        if field_type in _SKIP_FIELD_TYPES:
            if name and name not in self.current["buttons"]:
                self.current["buttons"].append(name[:80])
            return
        if not name or name.lower() in _GENERIC_FIELD_NAMES:
            return
        field = {"name": name[:80], "type": field_type[:24]}
        if field not in self.current["fields"]:
            self.current["fields"].append(field)
        if len(self.current["fields"]) >= MAX_FIELDS:
            self._close()

    def handle_endtag(self, tag: str):
        if tag == "form":
            self._close()

    def _close(self):
        if self.current is None:
            return
        form = self.current
        self.current = None
        if not form["fields"]:
            return
        if len(self.forms) < MAX_FORMS:
            self.forms.append(form)

    def close(self):
        super().close()
        self._close()


def parse_forms(body: bytes | str, base_url: str) -> list[dict]:
    """Every <form> in `body`, with absolute action and name/type-only fields."""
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
        parser._close()
    return parser.forms


def inline_query_params(body: bytes | str) -> list[str]:
    """Parameter names from URL literals inside inline <script> blocks.

    A client-rendered page can build its navigation entirely in JavaScript:
    PracticeC.shop's /catalog renders its category links from a literal map
    (``"/catalog?category=Accessories&searchTerm=..."``), so the parameter that
    is the declared SQL sink never appears in an <a href>, a form, or the
    requested URL.  Reading *names* out of those literals is value-free and
    costs no request; the quote probe decides later whether a name is real.
    """
    if not body:
        return []
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    blocks = re.findall(r"<script[^>]*>(.*?)</script>", text, re.S | re.I)
    if not blocks:
        return []
    names: list[str] = []
    seen: set[str] = set()
    for block in blocks:
        for match in _INLINE_URL_RE.finditer(block):
            literal = match.group(1)
            if not literal.startswith(("/", "?", "http://", "https://")):
                continue
            if "?" not in literal:
                continue
            query = literal.split("?", 1)[1]
            if "&" not in query and "=" not in query:
                continue
            for name, _value in urllib.parse.parse_qsl(query, keep_blank_values=True):
                name = str(name).strip()
                if not name or name.lower() in seen:
                    continue
                if _INLINE_PARAM_RE.search(name):
                    continue
                seen.add(name.lower())
                names.append(name[:80])
                if len(names) >= MAX_INLINE_PARAMS:
                    return names
    return names


# A URL literal inside JS: quoted, at most one line, and it must contain a ?.
_INLINE_URL_RE = re.compile(r"['\"]([^'\"\s]{0,300}\?[^'\"\s]{0,300})['\"]")
# Never harvest obvious templating/anti-CSRF slots from a client-side literal.
_INLINE_PARAM_RE = re.compile(r"csrf|token|nonce|captcha|{{|}}|<|>", re.I)
MAX_INLINE_PARAMS = 12


def query_params(url: str) -> list[str]:
    """Unique query parameter names in `url` (order preserved, values dropped).

    A URL copied out of an href arrives HTML-escaped: `?id=0&amp;NewsAd=x`.
    Splitting that on `&` yields a parameter literally named `amp;NewsAd`, and
    the bridge then queued a dalfox suggestion for it alongside the real
    `NewsAd` (measured on testaspnet.vulnweb.com 2026-10-30, G-14). The escape
    is removed here as well as at link extraction, because this function is
    called on URLs from several sources and must not depend on which one.
    """
    try:
        # Normalise the ampersand escapes BEFORE splitting: `&#38;` contains a
        # `#`, and urlsplit would treat everything after it as a fragment, so
        # the parameter would silently disappear rather than merely be
        # misnamed. Only the three ampersand spellings are touched — a blanket
        # html.unescape would rewrite query VALUES (`&copy;` → ©) that this
        # function has no business changing.
        cleaned = re.sub(r"&(?:amp|#38|#x26);", "&", url or "", flags=re.I)
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return []
    names: list[str] = []
    for name, _value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
        name = str(name).strip()
        # `amp;` is what remains when the escape was already half-consumed.
        name = re.sub(r"^(?:amp|#38|#x26);", "", name, flags=re.I)
        if name and name not in names:
            names.append(name[:80])
        if len(names) >= MAX_PARAMS:
            break
    return names


def post_fields(form: dict) -> list[str]:
    """Names a POST body must carry for this form: fields then buttons.

    Values are never recorded, so the approval page can only prefill
    ``name=`` pairs — which is exactly what the operator needs to edit into a
    real body. A GET form has no body.
    """
    if not isinstance(form, dict) or (form.get("method") or "get").lower() != "post":
        return []
    names: list[str] = []
    for entry in (form.get("fields") or ()) + [
            {"name": name} for name in (form.get("buttons") or ())]:
        name = str(entry.get("name") or "").strip()
        if name and name not in names:
            names.append(name[:80])
    return names


def form_evidence(forms: list[dict], params: list[str]) -> dict[str, str]:
    """token -> structural class for one observation (used by the matcher)."""
    out: dict[str, str] = {}
    for name in params:
        clean = _clean(name)
        if not clean:
            continue
        if (clean in GENERIC_FORM_NAMES
                and clean not in STRONG_FORM_PARAMS):
            continue
        out.setdefault(f"param:{clean}", "param")
    for form in forms or ():
        for field in form.get("fields") or ():
            name = _clean(field.get("name"))
            if not name:
                continue
            field_type = _clean(field.get("type")) or "text"
            if (name in GENERIC_FORM_NAMES and name not in STRONG_FORM_PARAMS
                    and field_type != "file"):
                continue
            out.setdefault(f"param:{name}", "param")
            out.setdefault(f"form-param:{name}", "form")
            out.setdefault(f"form-param:{name}[{field_type}]", "form")
            if field_type == "file":
                out.setdefault("form-type:file", "form")
    return out


def _clean(value) -> str:
    return re.sub(r"[^a-z0-9_.-]", "", str(value or "").lower())[:80]
