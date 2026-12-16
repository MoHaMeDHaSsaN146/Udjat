"""A `.env` file served as static text discloses the application's secrets.

Laravel/Symfony/Node deployments ship `.env` next to `public/`; a misconfigured
document root serves it.  The probe fetches `/.env` (and `/.env.local`) and
reports the *key names* it found, never the values: a key name is enough to
prove the file is public, and the values stay out of the report and the log.
GET only, three requests, no value is stored.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "dotenv_exposure_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

PATHS = ("/.env", "/.env.local")
_KEY = re.compile(
    r"^\s*([A-Z][A-Z0-9_]{2,})\s*=", re.M)
_SENSITIVE = re.compile(
    r"^(APP_KEY|APP_SECRET|DB_PASSWORD|DB_USERNAME|DATABASE_URL|DB_DSN|"
    r"SECRET|AWS_|MAIL_PASSWORD|MAILER_DSN|JWT_SECRET|STRIPE_|"
    r"REDIS_PASSWORD|API_KEY)", re.I)


def run(ctx: Context) -> list[Result]:
    parts = urllib.parse.urlsplit(ctx.base_url)
    root = f"{parts.scheme}://{parts.netloc}"
    seen, keys = [], []
    for path in PATHS:
        url = root + path
        response = ctx.get(url)
        status = int(response.get("status") or 0)
        body = text(response)[:8000]
        found = [k for k in _KEY.findall(body) if _SENSITIVE.match(k)]
        seen.append(f"{path}={status}{' [' + str(len(found)) + ' keys]' if found else ''}")
        if status == 200 and found:
            keys = found
            break
    evidence = "paths: " + "; ".join(seen)
    if keys:
        return [Result(NAME, CATEGORY, "confirmed",
                       "A .env file is served and discloses secret key names",
                       evidence + f"; key names only: {', '.join(keys[:8])}; "
                       "the values were not stored",
                       url=root + "/.env", status=200,
                       raw={"keys": keys[:20]})]
    return [Result(NAME, CATEGORY, "negative",
                   "No .env file with secret keys is served",
                   evidence + "; a 200 HTML page or a 404 is the control",
                   url=root + "/.env", status=0)]
