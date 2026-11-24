"""HTML comments left in production name internals the page never shows.

A template comment that survives to production often carries a TODO, an
internal host, a staging path or a credential hint.  The probe reads one page,
extracts the comments and reports only the ones that match a sensitive keyword
— the full comment text is not stored.  GET only, one request.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "comment_disclosure_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_SENSITIVE = re.compile(
    r"(password|passwd|pwd|secret|api[_-]?key|token|todo|fixme|hack|"
    r"staging|internal|admin|debug|remove\s+before|do\s+not\s+ship|"
    r"@todo|backend|private)", re.I)


def run(ctx: Context) -> list[Result]:
    response = ctx.get(ctx.base_url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be read",
                       f"{ctx.base_url}: {response.get('error') or 'no response'}")]
    comments = [c.strip() for c in _COMMENT.findall(text(response)[:200000])]
    hits = [c[:120] for c in comments if _SENSITIVE.search(c)]
    evidence = (f"{ctx.base_url}: status={status}; comments={len(comments)}; "
                f"sensitive={len(hits)}")
    if hits:
        return [Result(NAME, CATEGORY, "candidate",
                       "HTML comments disclose internal notes",
                       evidence + "; first hit: " + hits[0].replace("\n", " ")[:100],
                       url=ctx.base_url, status=status, raw={"hits": hits[:5]})]
    return [Result(NAME, CATEGORY, "negative",
                   "No sensitive HTML comment was found", evidence,
                   url=ctx.base_url, status=status)]
