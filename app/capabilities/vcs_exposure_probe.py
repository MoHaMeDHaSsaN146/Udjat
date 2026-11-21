"""Version-control metadata served by the web root.

A ``.git`` directory inside the document root is a full source disclosure: the
pack files hold every committed object, and ``HEAD``/``config`` are enough to
prove it without downloading the pack.  The same is true for ``.svn`` and
``.hg``.  A soft-404 that answers every path with the application's HTML must
not be read as a hit, so each candidate is compared against a random control
path under the same directory.

GET only, at most six requests, no body stored.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities.base import Context, Result, text

NAME = "vcs_exposure_probe"
CATEGORY = "INFO"
MODE = "probe"

_GIT_HEAD = re.compile(r"^ref:\s+refs/", re.M)
_SHA = re.compile(r"^[0-9a-f]{40}\s*$", re.M)
_HG_FEATURES = ("revlogv1", "store", "fncache", "dotencode", "generaldelta",
                "sparserevlog", "revlog-compression")


def _git_head(body: str) -> bool:
    return bool(_GIT_HEAD.search(body) or _SHA.search(body))


def _git_config(body: str) -> bool:
    low = body.lower()
    return "[core]" in low and "repositoryformatversion" in low


def _svn_entries(body: str) -> bool:
    return ("<wc-entries" in body
            or (body[:4].isdigit() and "\ndir\n" in body[:400]))


def _hg_requires(body: str) -> bool:
    lines = {line.strip() for line in body.splitlines() if line.strip()}
    return len(lines & set(_HG_FEATURES)) >= 2


CANDIDATES = (
    ("/.git/HEAD", _git_head, "git HEAD ref"),
    ("/.git/config", _git_config, "git config with a repository section"),
    ("/.svn/entries", _svn_entries, "Subversion entries file"),
    ("/.hg/requires", _hg_requires, "Mercurial requirements list"),
)


def run(ctx: Context) -> list[Result]:
    base = ctx.base_url.rstrip("/")
    control_path = f"/.udjat-{uuid.uuid4().hex[:10]}"
    control = ctx.get(base + control_path)
    control_status = int(control.get("status") or 0)
    control_body = text(control)[:400]
    soft_404 = control_status == 200 and len(control_body) > 40

    seen: list[str] = []
    for path, matcher, label in CANDIDATES:
        response = ctx.get(base + path)
        status = int(response.get("status") or 0)
        body = text(response)
        seen.append(f"{path}={status}")
        if status == 0:
            continue
        if soft_404 and body[:400] == control_body:
            continue
        if 200 <= status < 300 and matcher(body):
            return [Result(
                NAME, CATEGORY, "confirmed",
                f"Version-control metadata is served: {label}",
                f"{path}: status={status}, {len(body)} bytes; control "
                f"{control_path}={control_status}; every object in the "
                f"repository can be reconstructed from this directory",
                url=base + path, status=status,
                raw={"path": path, "bytes": len(body)})]

    evidence = "; ".join(seen) + f"; control={control_status}"
    if soft_404:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "Every path answers like the application page (soft 404)",
            evidence + "; the control path returned a real page, so a match "
            "cannot be told apart from the catch-all handler",
            url=base + control_path, status=control_status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "No version-control metadata is served",
        evidence + "; the control path 404s, so the misses are real",
        url=base + control_path, status=control_status)]
