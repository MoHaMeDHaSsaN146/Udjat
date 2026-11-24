"""A Firebase Realtime Database that answers without a token has open rules.

The database exposes `/.json`; when the security rules are `true` for read,
an unauthenticated GET returns the tree (or its keys with `shallow=true`).
When the rules deny, it returns 401 with a permission error.  The probe reads
only the shallow key list, never the records, and it needs a Firebase host
(profile setting `firebase_url` or a `*.firebaseio.com` / `*.firebaseapp.com`
base URL) — it never guesses a hostname.
"""
from __future__ import annotations

import json
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "firebase_rules_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True


def _base(ctx: Context) -> str:
    raw = str(ctx.setting("firebase_url") or "").strip()
    if raw:
        return raw.rstrip("/")
    host = urllib.parse.urlsplit(ctx.base_url).netloc.lower()
    if host.endswith((".firebaseio.com", ".firebaseapp.com")):
        return f"https://{host}"
    return ""


def run(ctx: Context) -> list[Result]:
    base = _base(ctx)
    if not base:
        return [Result(NAME, CATEGORY, "blocked",
                       "No Firebase database host is available",
                       "set settings.firebase_url or scan a *.firebaseio.com "
                       "host; the probe never guesses a hostname")]
    url = f"{base}/.json?shallow=true"
    response = ctx.get(url)
    status = int(response.get("status") or 0)
    body = text(response)[:2000]
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The request failed",
                       f"{url}: {response.get('error') or 'no response'}")]
    denied = status in (401, 403) or "permission denied" in body.lower()
    if denied:
        return [Result(NAME, CATEGORY, "negative",
                       "The database refuses an unauthenticated read",
                       f"{url}: {status}; rules deny read",
                       url=url, status=status)]
    try:
        data = json.loads(body)
    except ValueError:
        return [Result(NAME, CATEGORY, "inconclusive",
                       "The answer is not JSON, so it is not a database read",
                       f"{url}: {status}; body starts {body[:80]!r}",
                       url=url, status=status)]
    if status == 200 and isinstance(data, dict) and data:
        keys = list(data)[:10]
        return [Result(NAME, CATEGORY, "confirmed",
                       "The database answers an unauthenticated shallow read",
                       f"{url}: {status}; {len(data)} top-level keys visible "
                       f"({', '.join(keys)}); the rules allow public read",
                       url=url, status=status, raw={"keys": keys})]
    return [Result(NAME, CATEGORY, "negative",
                   "The database returned no readable keys",
                   f"{url}: {status}; body {body[:120]!r}",
                   url=url, status=status)]
