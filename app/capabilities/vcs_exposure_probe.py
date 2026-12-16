"""Version-control metadata and deployment artifacts served by the web root.

A ``.git`` directory inside the document root is a full source disclosure: the
pack files hold every committed object, and ``HEAD``/``config`` are enough to
prove it without downloading the pack.  The same is true for ``.svn``,
``.hg``, ``.bzr``, ``CVS`` and a servlet container's ``WEB-INF/web.xml``.  A
soft-404 that answers every path with the application's HTML must not be read
as a hit, so each candidate is compared against a random control path under
the same directory.

A ``403`` where the control ``404``s is reported separately: a deny rule for
``/.git`` proves the path is special even when the bytes are withheld, and a
rule written for one VCS is routinely forgotten for the next.

GET only, at most nine requests, no body stored.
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


def _svn_wc_db(body: str) -> bool:
    return body.startswith("SQLite format 3")


def _bzr_readme(body: str) -> bool:
    lowered = body.lower()
    return "bazaar" in lowered and "branch" in lowered


def _cvs_entries(body: str) -> bool:
    # /filename/1.1/Thu Jan  1 00:00:00 1970//
    return bool(re.search(r"^/[^/\r\n]+/\d+(\.\d+)*/", body, re.M))


def _web_xml(body: str) -> bool:
    lowered = body.lower()
    return "<web-app" in lowered or ("<servlet" in lowered
                                     and "<servlet-mapping" in lowered)


CANDIDATES = (
    ("/.git/HEAD", _git_head, "git HEAD ref"),
    ("/.git/config", _git_config, "git config with a repository section"),
    ("/.svn/entries", _svn_entries, "Subversion entries file"),
    ("/.svn/wc.db", _svn_wc_db, "Subversion working-copy database"),
    ("/.hg/requires", _hg_requires, "Mercurial requirements list"),
    ("/.bzr/README", _bzr_readme, "Bazaar branch metadata"),
    ("/CVS/Entries", _cvs_entries, "CVS entries file"),
    ("/WEB-INF/web.xml", _web_xml, "servlet deployment descriptor"),
)


def run(ctx: Context) -> list[Result]:
    base = ctx.base_url.rstrip("/")
    control_path = f"/.udjat-{uuid.uuid4().hex[:10]}"
    control = ctx.get(base + control_path)
    control_status = int(control.get("status") or 0)
    control_body = text(control)[:400]
    soft_404 = control_status == 200 and len(control_body) > 40

    seen: list[str] = []
    blocked: list[str] = []
    for path, matcher, label in CANDIDATES:
        response = ctx.get(base + path)
        status = int(response.get("status") or 0)
        body = text(response)
        seen.append(f"{path}={status}")
        if status == 0:
            continue
        if status == 403 and control_status == 404:
            # Denied, not absent: the rule proves the path exists.
            blocked.append(f"{path} ({label})")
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
    if blocked:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A version-control or deployment path is denied instead of missing",
            evidence + "; a 403 where the control is 404 proves the path is "
            "special — the bytes are withheld, not absent. Confirm the rule "
            "covers every VCS, not only the one named here: "
            + ", ".join(blocked),
            url=base + blocked[0].split(" ", 1)[0], status=403,
            raw={"blocked": blocked})]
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
