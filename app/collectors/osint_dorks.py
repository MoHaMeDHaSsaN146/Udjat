"""osint_dorks: operator-openable dork suggestions + GitHub filename dorks.

Two genuinely different things, do not conflate them:
1. Google dorks: Udjat does NOT scrape Google (ToS prohibits automated
   scraping; even attempted, it's CAPTCHA/rate-limit soup). Instead it
   generates curated `site:` queries + ready-to-click links for the
   operator to open themselves. ZERO requests to Google from this
   collector — ever. Do not "helpfully" add scraping later.
2. GitHub dorks: real API queries via github_recon._api_get (same
   GITHUB_TOKEN pattern, no duplication) — but for SENSITIVE FILENAMES
   scoped to the target (filename:.env, extension:sql, ...), which is
   genuinely different from github_recon's domain-name code search.
Neither half ever touches the target's infrastructure, so no scope check.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.parse
from pathlib import Path

from app.collectors import github_recon
from app.models import Finding, Project

log = logging.getLogger(__name__)

# Maintainable list — extend freely, same spirit as the noise-domains list.
GOOGLE_DORKS = [
    "site:{t} filetype:env",
    "site:{t} ext:sql | ext:db | ext:sqlite",
    "site:{t} ext:log | ext:txt password",
    "site:{t} intitle:\"index of\"",
    "site:{t} inurl:admin | inurl:login | inurl:dashboard",
    "site:{t} ext:bak | ext:old | ext:backup",
    "site:{t} ext:xls | ext:xlsx | ext:csv",
    "site:{t} ext:pdf confidential",
    "site:{t} inurl:wp-content/uploads",
    "site:{t} \"BEGIN RSA PRIVATE KEY\"",
]

GITHUB_DORKS = [
    "filename:.env {t}",
    "filename:config {t} password",
    "extension:sql {t}",
    "extension:log {t}",
    "filename:id_rsa {t}",
    "filename:credentials {t}",
    "extension:pem {t} private",
    "filename:settings.py {t} SECRET_KEY",
]


def google_link(query: str) -> str:
    return "https://www.google.com/search?q=" + urllib.parse.quote_plus(query)


def run(project: Project, workdir: Path) -> list[Finding]:
    root = project.root_target.lower()
    findings: list[Finding] = []
    for template in GOOGLE_DORKS:
        query = template.format(t=root)
        findings.append(Finding(
            hostname=root, category="INFO", kind="dork_suggestion",
            value=f"{query} — {google_link(query)}",
            raw_json=json.dumps({"query": query, "open": google_link(query),
                                 "note": "operator opens this themselves; "
                                         "Udjat never scrapes Google"})))
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        log.info("osint_dorks: GITHUB_TOKEN unset — GitHub-dork half skipped "
                 "(Google-dork suggestions above still generated)")
    else:
        for template in GITHUB_DORKS:
            query = template.format(t=root)
            code, data = github_recon._api_get(
                "/search/code?q=" + urllib.parse.quote(query, safe="") +
                "&per_page=10", token)
            if code == 401:
                log.warning("osint_dorks: bad GITHUB_TOKEN — remaining dorks skipped")
                break
            if code != 200 or not isinstance(data, dict):
                log.debug("osint_dorks: %r -> %s", query, code)
                continue
            items = data.get("items", [])
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict):
                    continue
                repo = str(item.get("repository", {}).get("full_name", ""))
                path = str(item.get("path", ""))
                if not repo or not path:
                    continue
                findings.append(Finding(
                    hostname=root, category="CONFIG", kind="github_dork_hit",
                    value=f"github dork [{query}] -> {repo}:{path}"[:400],
                    raw_json=json.dumps({"query": query, "repo": repo,
                                         "path": path,
                                         "url": str(item.get("html_url", ""))})))
    log.info("osint_dorks: %d findings (%d dork suggestions)",
             len(findings), len(GOOGLE_DORKS))
    return findings
