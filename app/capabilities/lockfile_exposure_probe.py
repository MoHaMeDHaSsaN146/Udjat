"""A served lockfile names every dependency version the app runs."""
from __future__ import annotations

import json
import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "lockfile_exposure_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

PATHS = ("/composer.lock", "/package-lock.json", "/yarn.lock", "/Gemfile.lock")
_YARN = re.compile(r'^"?([@\w./-]+)@[^:]+:\s*$', re.M)


def _names(path: str, body: str) -> list[str]:
    if path.endswith(".json"):
        try:
            data = json.loads(body)
        except ValueError:
            return []
        if not isinstance(data, dict):
            return []
        packages = data.get("packages") or data.get("dependencies")
        if isinstance(packages, dict):
            return list(packages)[:10]
        if isinstance(packages, list):
            return [str(p.get("name")) for p in packages
                    if isinstance(p, dict) and p.get("name")][:10]
        return []
    return _YARN.findall(body)[:10]


def run(ctx: Context) -> list[Result]:
    parts = urllib.parse.urlsplit(ctx.base_url)
    root = f"{parts.scheme}://{parts.netloc}"
    seen = []
    for path in PATHS:
        url = root + path
        response = ctx.get(url)
        status = int(response.get("status") or 0)
        names = _names(path, text(response)[:200000]) if status == 200 else []
        seen.append(f"{path}={status}{' [' + str(len(names)) + ' pkgs]' if names else ''}")
        if names:
            return [Result(NAME, CATEGORY, "candidate",
                           "A dependency lockfile is served publicly",
                           f"{url}: {status}; {len(names)} package names visible "
                           f"({', '.join(names[:6])}); the versions map directly to CVEs",
                           url=url, status=status, raw={"packages": names})]
    return [Result(NAME, CATEGORY, "negative",
                   "No dependency lockfile is served",
                   "paths: " + "; ".join(seen) + "; a 404 or an HTML page is the control",
                   url=root + "/composer.lock", status=0)]
