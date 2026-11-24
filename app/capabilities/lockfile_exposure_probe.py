"""A served lockfile names every dependency version the app runs.

`composer.lock` / `package-lock.json` / `yarn.lock` are build artefacts that
belong outside the document root.  When they are served, the exact versions
become a CVE shopping list.  The probe reads the file, counts the packages and
reports the count and the first few names — not the file body.  GET only, four
paths, one request each.
"""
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


def run(ctx: Context) -> list[Result]:
    parts = urllib.parse.urlsplit(ctx.base_url)
    root = f"{parts.scheme}://{parts.netloc}"
    seen = []
    for path in PATHS:
        url = root + path
        response = ctx.get(url)
        status = int(response.get("status") or 0)
        body = text(response)[:200000]
        names: list[str] = []
        if status == 200:
            if path.endswith(".json"):
                try:
                    data = json.loads(body)
                except ValueError:
                    data = None
                if isinstance(data, dict):
                    packages = data.get("packages") or data.get("dependencies")
                    if isinstance(packages, dict):
                        names = list(packages)[:10]
                        elif isinstance(packages, list):
                            names = [str(p.get("name")) for p in packages
                                     if isinstance(p, dict) and p.get("name")][:10]
                    elif isinstance(packages, list):
                        names = [str(p.get("name")) for p in packages
                                 if isinstance(p, dict) and p.get("name")][:10]
            else:
                names = _YARN.findall(body)[:10]
        seen.append(f"{path}={status}{' [' + str(len(names)) + ' pkgs]' if names else ''}")
        if names:
            return [Result(NAME, CATEGORY, "candidate",
                           "A dependency lockfile is served publicly",
                           f"{url}: {status}; {len(names)} package names visible "
                           f"({', '.join(names[:6])}); the versions map directly "
                           "to CVEs",
                           url=url, status=status, raw={"packages": names})]
    return [Result(NAME, CATEGORY, "negative",
                   "No dependency lockfile is served",
                   "paths: " + "; ".join(seen) + "; a 404 or an HTML page is "
                   "the control", url=root + "/composer.lock", status=0)]
