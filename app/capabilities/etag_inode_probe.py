"""An Apache ETag of the form "inode-size-mtime" leaks the filesystem.

The three numeric segments expose the file's inode, its size and its mtime,
which helps an attacker correlate files across hosts and watch for deploys.
Nginx's `"hex-hex"` ETag does not.  The probe reads the header only; it never
requests a file path.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result

NAME = "etag_inode_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

_APACHE = re.compile(r'^"?(\d+)-(\d+)-(\d+)"?$')


def run(ctx: Context) -> list[Result]:
    response = ctx.get(ctx.base_url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be read",
                       f"{ctx.base_url}: {response.get('error') or 'no response'}")]
    headers = {str(k).lower(): str(v) for k, v in (response.get("headers") or {}).items()}
    etag = headers.get("etag", "")
    evidence = f"{ctx.base_url}: status={status}; etag={etag or 'none'}"
    match = _APACHE.match(etag.strip())
    if match:
        inode, size, mtime = match.groups()
        return [Result(NAME, CATEGORY, "candidate",
                       "The ETag discloses inode, size and mtime",
                       evidence + f"; inode={inode}, size={size}, mtime={mtime}; "
                       "the inode correlates files across hosts",
                       url=ctx.base_url, status=status,
                       raw={"inode": inode, "size": size, "mtime": mtime})]
    return [Result(NAME, CATEGORY, "negative",
                   "The ETag does not expose an inode triple", evidence,
                   url=ctx.base_url, status=status)]
