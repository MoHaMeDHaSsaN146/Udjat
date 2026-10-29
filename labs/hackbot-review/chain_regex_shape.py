"""Does ^/(?:gitea/)?[^/]+/[^/]+/?$ describe a Gitea repo, or any two-segment path?

The chain spec's own comment claims the regex is "the service's actual routing
shape". This script takes the REAL paths the crawler captured on the lab host
and asks the regex, one path at a time, which ones it accepts. If it accepts
pages that are not repositories, the regex is a segment-count test, not a
service-shape test -- and the chain's precision is coming from the playbook,
not from the pattern.

Run: PYTHONPATH=D:/Udjat python labs/hackbot-review/chain_regex_shape.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

PATTERN = r"^/(?:gitea/)?[^/]+/[^/]+/?$"

# What the lab actually serves, labelled by what the page IS.
TRUTH = {
    "/team/orders": "repo",
    "/gitea/acme/orders": "repo",
    "/docs/spring-config": "doc",
    "/blog/source-maps": "doc",
    "/tutorial/otp-hash": "doc",
    "/tutorial/graphql-introspection.json": "doc",
    "/download/mongo-sample.txt": "doc",
    "/download/prometheus-sample.txt": "doc",
    "/docs/registry-example.json": "doc",
    "/static/js/app.4f2a.js.map": "asset",
    "/assets/firebase-config.json": "asset",
    "/api/login/validateOtp": "api",
    "/.well-known/oauth-authorization-server": "api",
    "/dummyData/orders.json": "api",
    "/.git/config": "leak",
    "/robots.txt": "meta",
    "/": "root",
    # Shapes not served here but common in the wild, to show the boundary.
    "/api/v2": "api",
    "/static/img": "asset",
    "/wp-admin/setup": "cms",
    "/user/login": "auth",
    "/api/v1/users": "api-3seg",
    "/gitea/api/v1": "api-3seg",
}


def main() -> int:
    rx = re.compile(PATTERN)
    paths = set(TRUTH)

    # Add every path the crawler really saw, so the test is grounded in traffic.
    for project in ("hackbot-review-anon", "hackbot-review"):
        db_path = PROJECTS_DIR / project / "project.db"
        if not db_path.exists():
            continue
        scans = db.list_scans(db_path, limit=1)
        if not scans:
            continue
        for f in db.get_scan_findings(db_path, scans[0]["id"]):
            path = str(f.get("endpoint_path") or "")
            if path.startswith("/"):
                paths.add(path)

    rows = []
    for path in sorted(paths):
        rows.append((path, bool(rx.match(path)), TRUTH.get(path, "crawled")))

    print(f"pattern: {PATTERN}\n")
    print(f"{'match':6} {'kind':10} path")
    matched_repo = 0
    matched_nonrepo = 0
    for path, hit, kind in rows:
        if hit:
            if kind == "repo":
                matched_repo += 1
            else:
                matched_nonrepo += 1
        print(f"{'YES' if hit else 'no':6} {kind:10} {path}")

    print(f"\ntrue repos matched      : {matched_repo}")
    print(f"non-repo paths matched  : {matched_nonrepo}")
    total_repo = sum(1 for k in TRUTH.values() if k == "repo")
    print(f"repos in the fixture    : {total_repo}")
    precision = matched_repo / (matched_repo + matched_nonrepo) \
        if (matched_repo + matched_nonrepo) else 0.0
    recall = matched_repo / total_repo if total_repo else 0.0
    print(f"pattern precision       : {precision:.2f}")
    print(f"pattern recall          : {recall:.2f}")

    # Candidate replacements, measured on the same traffic. Not shipped: the
    # chain spec belongs to another owner this round, so this is evidence for
    # the recommendation, not a patch.
    candidates = {
        "current": PATTERN,
        # Owner segment may not start with a dot and may not contain a dot at
        # all: kills /.git/config, /.well-known/..., /v1/authorize.
        "no-dot-owner": r"^/(?:gitea/)?[^/.][^/]*/[^/]+/?$",
        # ...and the repo segment may not look like a file (no .ext).
        "no-dot-owner-no-ext": r"^/(?:gitea/)?[^/.][^/]*/[^/.]+/?$",
    }
    print("\ncandidate comparison (same path set):")
    print(f"{'name':22} {'tp':>3} {'fp':>3} {'prec':>5} {'rec':>5}")
    for name, pattern in candidates.items():
        crx = re.compile(pattern)
        tp = fp = 0
        for path, kind in TRUTH.items():
            hit = bool(crx.match(path))
            if hit and kind == "repo":
                tp += 1
            elif hit:
                fp += 1
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        print(f"{name:22} {tp:3} {fp:3} {prec:5.2f} "
              f"{tp / total_repo if total_repo else 0:5.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
