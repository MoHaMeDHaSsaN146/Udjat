"""An email parameter that accepts a newline reaches the message headers.

WSTG-INPV-10: a form that builds a message from a field lets a CRLF inject a
Bcc or a Content-Type.  Sending mail is state-changing, so this probe never
submits a real address: it sends a canary address plus an encoded newline and
reads whether the injected header is reflected in the response (a preview, an
error, a validation echo).  Candidate at most: a reflection proves the value
reached the header string, not that the mail was sent.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "email_header_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

CANARY = "udjat-canary@example.test"
PAYLOADS = (
    ("crlf-bcc", f"udjat@example.test%0d%0aBcc:%20{CANARY}"),
    ("lf-bcc", f"udjat@example.test%0aBcc:%20{CANARY}"),
    ("crlf-ctype", "udjat@example.test%0d%0aContent-Type:%20text/html"),
)
_ECHO = re.compile(r"bcc:|content-type:", re.I)


def _param(ctx: Context) -> str:
    raw = ctx.setting("email_params") or []
    if isinstance(raw, str):
        raw = [raw]
    names = [str(p) for p in raw if str(p)]
    if not names:
        for row in ctx.routes:
            if str(row.get("method") or "GET").upper() != "GET":
                continue
            param = str(row.get("param") or "")
            if any(h in param.lower() for h in ("mail", "to", "from", "subject")):
                names.append(param)
    if not names:
        names = [k for k, _ in urllib.parse.parse_qsl(
            urllib.parse.urlsplit(ctx.base_url).query, keep_blank_values=True)
            if any(h in k.lower() for h in ("mail", "to", "from", "subject"))]
    return (names or [""])[0]


def _with(url: str, name: str, raw_value: str) -> str:
    """Append the value verbatim: the payload carries its own %0d%0a."""
    parts = urllib.parse.urlsplit(url)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(
        parts.query, keep_blank_values=True) if k != name]
    encoded = urllib.parse.urlencode(query + [(name, "__UDJAT__")])
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path,
         encoded.replace("__UDJAT__", raw_value), ""))


def run(ctx: Context) -> list[Result]:
    param = _param(ctx)
    if not param:
        return [Result(NAME, CATEGORY, "blocked",
                       "No email-shaped parameter is available",
                       "profile.routes needs a GET row with a mail/to/from/"
                       "subject param, or settings.email_params")]
    base = ctx.base_url
    baseline = ctx.get(_with(base, param, "udjat%40example.test"))
    status = int(baseline.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The baseline failed",
                       f"{param}: {baseline.get('error') or 'no response'}")]
    base_echo = bool(_ECHO.search(text(baseline)))
    seen, hits = [], []
    for label, payload in PAYLOADS:
        response = ctx.get(_with(base, param, payload))
        code = int(response.get("status") or 0)
        body = text(response)
        echo = bool(_ECHO.search(body))
        seen.append(f"{label}={code}{' [header echo]' if echo else ''}")
        if code and echo and not base_echo:
            hits.append(label)
    evidence = f"parameter={param!r}; baseline={status}; " + "; ".join(seen)
    if hits:
        return [Result(NAME, CATEGORY, "candidate",
                       "An encoded newline put a header name into the response",
                       evidence + "; the injected Bcc/Content-Type appears where "
                       "the benign address does not, so the value reaches the "
                       "message header string: " + ", ".join(hits),
                       url=_with(base, param, PAYLOADS[0][1]), status=status,
                       raw={"parameter": param, "hits": hits})]
    return [Result(NAME, CATEGORY, "negative",
                   "No injected header was reflected",
                   evidence + "; the benign baseline is the control",
                   url=base, status=status)]
