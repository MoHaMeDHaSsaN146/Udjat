"""Find the authorization request a page publishes and review its bindings.

`oauth_request_review_probe` judges an authorize URL supplied in the profile;
this probe finds one on a page the site already served and hands it to the same
`review()` function, so the binding rules live in one place. Nothing is
followed: the URL is parsed, no login is started and no code is exchanged.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text
from app.capabilities.oauth_request_review_probe import review

NAME = "oauth_state_probe"
CATEGORY = "AUTHN"
MODE = "probe"
ANONYMOUS = True

_LINK = re.compile(
    r'(?:href|action|src)\s*=\s*["\']([^"\']+)["\']', re.I)
_AUTHORIZE = re.compile(r"(/authorize\?|[?&]response_type=)", re.I)
MAX_LINKS = 6


def _authorize_urls(base: str, body: str) -> list[str]:
    seen: list[str] = []
    for raw in _LINK.findall(body[:300000]):
        if not _AUTHORIZE.search(raw):
            continue
        absolute = urllib.parse.urljoin(base, raw)
        if absolute not in seen:
            seen.append(absolute)
    return seen[:MAX_LINKS]


def run(ctx: Context) -> list[Result]:
    response = ctx.get(ctx.base_url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be read",
                       f"{ctx.base_url}: {response.get('error') or 'no response'}")]
    urls = _authorize_urls(ctx.base_url, text(response))
    evidence = f"{ctx.base_url}: authorize_links={len(urls)}"
    if not urls:
        return [Result(NAME, CATEGORY, "negative",
                       "No OAuth authorization request is published on the page",
                       evidence, url=ctx.base_url, status=status)]
    per_url = [(url, review(url)) for url in urls]
    faults = [(url, problems) for url, problems in per_url if problems]
    if faults:
        url, problems = faults[0]
        return [Result(
            NAME, CATEGORY, "candidate",
            "A published authorization request drops a binding parameter",
            f"{evidence}; {url} -> {'; '.join(problems)} (parsed only, "
            "nothing was followed and no login was attempted)",
            url=url, status=status,
            raw={"authorize_links": len(urls), "problems": problems})]
    return [Result(NAME, CATEGORY, "negative",
                   "Every published authorization request carries its bindings",
                   evidence, url=urls[0], status=status,
                   raw={"authorize_links": len(urls)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
