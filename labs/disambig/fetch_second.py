"""Fetch the SECOND-source documents for the corpus expansion, and review them.

Every class in the corpus has exactly one exemplar. This fetches one additional
first-party document per class chosen by `gap_list.py`'s projection (the classes
whose entry would turn a currently-fallback tie band into an actionable one),
from a source that is NOT the one the existing exemplar came from.

Nothing is auto-ingested: the script only caches bytes and prints what the
parser made of them, so the human review in `parser-review-second.json` has the
same evidence the first review had.

    python labs/disambig/fetch_second.py [--force]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.disambiguation import parse  # noqa: E402

HERE = Path(__file__).resolve().parent
DOCS = HERE / "docs-second"

UA = ("Mozilla/5.0 (compatible; Udjat-corpus-research/1.0; "
      "+https://localhost) python-urllib")

_WSTG = ("https://raw.githubusercontent.com/OWASP/wstg/master/document/"
         "4-Web_Application_Security_Testing/")

# (class, slug, format, url)
#
# Two substitutions from the first attempt, both forced by a 404: Apollo's
# batching page has moved, so GraphQL batching is sourced from PortSwigger's
# GraphQL material instead; the OWASP community JSONP page no longer resolves,
# so `swagger-ui-exposed` (the next class by projected unlock) takes its slot.
SOURCES: list[tuple[str, str, str, str]] = [
    # PortSwigger's GraphQL page never uses the word "batch" (measured: 0 hits
    # in 16 527 chars), so it cannot source this class; the OWASP cheat sheet
    # discusses batching 44 times.
    ("opencode4-graphql-batching", "owasp-graphql-cheatsheet", "html",
     "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"),
    ("broad-wp-rest-user-enumeration", "wp-rest-users", "html",
     "https://developer.wordpress.org/rest-api/reference/users/"),
    ("broad-web-config-served", "aspnet-webconfig", "html",
     "https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/iis/web-config"),
    # docs.docker.com renders the API reference client-side: 12 410 chars of
    # JavaScript, zero occurrences of "ApiVersion". The OpenAPI document the
    # same project publishes is the usable form of the same source.
    ("broad-docker-engine-api-open", "moby-swagger", "yaml",
     "https://raw.githubusercontent.com/moby/moby/master/api/swagger.yaml"),
    # php.net documents phpinfo(); the guide is a different source for the same
    # artifact, and was already fetched and reviewed for the first corpus pass.
    ("php-info-page-exposure-check", "wstg-app-platform-config", "markdown",
     _WSTG + "02-Configuration_and_Deployment_Management/02-Application_Platform_Configuration.md"),
    ("broad-composer-lock-served", "composer-basic-usage", "markdown",
     "https://raw.githubusercontent.com/composer/composer/main/doc/01-basic-usage.md"),
    ("opencode4-composer-json-exposed", "composer-schema", "markdown",
     "https://raw.githubusercontent.com/composer/composer/main/doc/04-schema.md"),
    ("elasticsearch-unauth-api", "elastic-cluster-health", "html",
     "https://www.elastic.co/guide/en/elasticsearch/reference/current/cluster-health.html"),
    ("swagger-ui-exposed", "swagger-ui-docs", "html",
     "https://swagger.io/docs/open-source-tools/swagger-ui/usage/installation/"),
    ("xxe-oob-probe", "owasp-xxe-cheatsheet", "html",
     "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html"),
]


def fetch(url: str, force: bool = False) -> tuple[bytes, str]:
    DOCS.mkdir(parents=True, exist_ok=True)
    slug = hashlib.sha256(url.encode()).hexdigest()[:12]
    cached = DOCS / f"{slug}.bin"
    if cached.exists() and not force:
        return cached.read_bytes(), "cache"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=45) as resp:
        raw = resp.read()
    cached.write_bytes(raw)
    return raw, "net"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    report = []
    for cls, slug, fmt, url in SOURCES:
        entry = {"class": cls, "slug": slug, "format": fmt, "url": url}
        try:
            raw, origin = fetch(url, args.force)
        except (urllib.error.URLError, OSError) as exc:
            entry.update({"error": f"{type(exc).__name__}: {exc}"})
            report.append(entry)
            print(f"[FAIL] {slug:26} {exc}")
            continue
        text = raw.decode("utf-8", "replace")
        if fmt == "html":
            text = parse.html_to_text(text)
        sections = parse.split(text)
        entry.update({
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()[:16],
            "origin": origin,
            "chars": len(text),
            "evidence": len(sections.evidence),
            "payload": len(sections.payload),
            "other": len(sections.other),
            "sample": sections.evidence[:3],
        })
        report.append(entry)
        print(f"[ok]   {slug:26} {len(raw):8}B evidence={len(sections.evidence):4} "
              f"payload={len(sections.payload):4} other={len(sections.other):5} "
              f"{url[:60]}")
        for line in sections.evidence[:2]:
            print(f"         - {line[:150]}")

    out = HERE / "second-sources.json"
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
