"""Fetch a SECOND exemplar for the four classes that carry hand-written
discriminators, and print what the parser makes of each.

The question this round asks is not "can we add more entries" (round 2 answered
that: +1 net for ten entries) but "if the decisive word were present naturally
in a second exemplar, would the hand-written discriminator still be needed".
So the four sources are chosen against one criterion: the document must name the
artifact the first exemplar failed to name.

  class                          first exemplar says        needs the word
  ---------------------------------------------------------------------------
  vault-seal-status              "GET /v1/sys/seal-status"   Vault
  elasticsearch-unauth-api       "the cluster health doc"    Elasticsearch's own keys
  wp-config-backup-served        "PHP source ... define"     wp-config / WordPress
  wp-rest-user-enumeration       "the users collection"      avatar_urls / slug

Every URL below is a **different document** from the one the existing entry cites
(`app/disambiguation/corpus.jsonl`), and the last two are a different page of the
same publisher rather than the same page again.

Nothing is auto-ingested: the script caches bytes and prints the parser's split,
so the manual review in `parser-review-third.json` has the same evidence the
previous two reviews had.

    python labs/disambig/fetch_third.py [--force]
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
DOCS = HERE / "docs-third"
REPORT = HERE / "fetch-third.json"

UA = ("Mozilla/5.0 (compatible; Udjat-corpus-research/1.0; "
      "+https://localhost) python-urllib")

# (class, slug, format, url, first_exemplar_url)
#
# Substitutions from the first attempt, all forced by what the fetch returned
# rather than by preference:
#   - developer.hashicorp.com/vault/docs/concepts/seal is a client-rendered
#     page: 18 184 chars after html_to_text, of which 262 of 263 blocks are
#     navigation, and `sealed` appears 6 times with **0** landing in an evidence
#     sentence. The `/sys/health` API document describes the same fields
#     (sealed, cluster_name, initialized, standby) and is a different document.
#   - developer.wordpress.org/advanced-administration/security/hardening/
#     discusses hardening the file, not what the file contains. The wp-config
#     APIs handbook page is a different page that states the contents.
#   - developer.wordpress.org/reference/classes/wp_rest_users_controller/ is
#     PHP source, not a description of a response; the REST reference index
#     names `wp/v2` and the users collection.
#   - Elastic's `current` guide pages for the API reference are client-rendered
#     (359 571 chars, `green` once, in a script). The pinned 8.15 page is the
#     only form that carries text. It is the **same document at a different
#     version**, which is a weak second source — kept because dropping it would
#     break the symmetry of the pair, and a near-duplicate exemplar cannot
#     inflate the class it belongs to.
SOURCES: list[tuple[str, str, str, str, str]] = [
    ("broad-vault-seal-status-anonymous", "vault-health-api", "html",
     "https://developer.hashicorp.com/vault/api-docs/system/health",
     "https://developer.hashicorp.com/vault/api-docs/system/seal-status"),
    ("elasticsearch-unauth-api", "es-cluster-health-815", "html",
     "https://www.elastic.co/guide/en/elasticsearch/reference/8.15/cluster-health.html",
     "https://www.elastic.co/guide/en/elasticsearch/reference/current/cluster-health.html"),
    ("broad-wp-config-backup-served", "wp-apis-wpconfig", "html",
     "https://developer.wordpress.org/apis/wp-config-php/",
     "https://developer.wordpress.org/advanced-administration/wordpress/wp-config/"),
    ("broad-wp-rest-user-enumeration", "wp-rest-reference-index", "html",
     "https://developer.wordpress.org/rest-api/reference/",
     "https://developer.wordpress.org/rest-api/reference/users/"),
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
    for cls, slug, fmt, url, first in SOURCES:
        entry = {"class": cls, "slug": slug, "format": fmt, "url": url,
                 "first_exemplar_url": first,
                 "same_url_as_first": url.rstrip("/") == first.rstrip("/")}
        try:
            raw, origin = fetch(url, args.force)
        except (urllib.error.URLError, OSError) as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
            report.append(entry)
            print(f"[FAIL] {slug:24} {exc}")
            continue
        text = raw.decode("utf-8", "replace")
        if fmt == "html":
            text = parse.html_to_text(text)
        sections = parse.split(text)
        evidence = parse.evidence_text(sections, limit=1200)
        entry.update({
            "bytes": len(raw),
            "chars": len(text),
            "origin": origin,
            "evidence_sentences": len(sections.evidence),
            "steps": len(sections.steps),
            "payload": len(sections.payload),
            "opinion": len(sections.opinion),
            "other": len(sections.other),
            "evidence_text": evidence,
        })
        report.append(entry)
        print(f"[{'OK' if evidence else 'EMPTY'}] {slug:24} {entry['chars']:7} chars  "
              f"evidence={len(sections.evidence):3} steps={len(sections.steps):3} "
              f"payload={len(sections.payload):3} opinion={len(sections.opinion):3} "
              f"usable_evidence={len(evidence)} chars")
        for sentence in sections.evidence[:3]:
            print(f"        - {sentence[:160]}")

    REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nwrote {REPORT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
