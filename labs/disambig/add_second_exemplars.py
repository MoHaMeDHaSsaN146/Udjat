"""Add a SECOND exemplar to the classes that carry hand-written discriminators.

The question: if the decisive word were present naturally in a second exemplar,
would the hand-written `discriminators` still be needed? Each entry below is
written from the document named in `source_url`, after a manual read of what the
parser produced (`parser-review-third.json`, `fetch-third.json`).

Two of the four classes get one; two do not, and the reason is recorded rather
than papered over:

- `broad-vault-seal-status-anonymous` — **usable**. HashiCorp's `/sys/health`
  document publishes a sample response carrying exactly the fields the
  collision turned on (`sealed`, `standby`, `performance_standby`,
  `replication_dr_mode`, `server_time_utc`, `version`) and it says **Vault**
  throughout. This is the word the first exemplar never used.
- `elasticsearch-unauth-api` — **partial**. Elastic's `current` guide renders the
  API reference client-side (359 571 chars, `green` once, inside a script), so
  the only form carrying text is the pinned 8.15 page — the same document at a
  different version. It contributes one sentence and no new vocabulary; it is
  added so the pair stays symmetric, and a near-duplicate cannot inflate the
  class it belongs to.
- `broad-wp-config-backup-served` — **usable**. The wp-config APIs handbook page
  says `wp-config.php` and **WordPress** explicitly and keeps the
  `DB_NAME`/`DB_USER`/`DB_PASSWORD`/`table_prefix` vocabulary.
- `broad-wp-rest-user-enumeration` — **unusable, not added**. The only different
  document found (the REST reference index) says "The REST API uses JSON
  exclusively" and never states the users collection's fields; the users
  controller page is PHP source rather than documentation. Recorded in
  `rejected_candidates`.

Run: python labs/disambig/add_second_exemplars.py [--check]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.disambiguation.schema import CORPUS_PATH, load_corpus  # noqa: E402

RETRIEVED = "2026-10-26"

ENTRIES: list[dict] = [
    {
        "id": "vault-health-response",
        "class": "broad-vault-seal-status-anonymous",
        "cwe": "CWE-306",
        "title": "Vault API - /sys/health",
        "source_url": "https://developer.hashicorp.com/vault/api-docs/system/health",
        "source_kind": "documentation",
        "retrieved": RETRIEVED,
        "license": "vendor-docs",
        "evidence": (
            "Vault's /sys/health endpoint returns a JSON document carrying "
            "initialized, sealed, standby, performance_standby, "
            "replication_dr_mode, server_time_utc and version, answering 200 "
            "when the node is initialized, unsealed and active and 503 when it "
            "is sealed."
        ),
        "negative_control": (
            "A 403 from a policy-protected path, or the Vault UI login page, "
            "is not this response."
        ),
        "confirmed_by": "human",
        "format": "html",
    },
    {
        "id": "es-cluster-health-response",
        "class": "elasticsearch-unauth-api",
        "cwe": "CWE-306",
        "title": "Elasticsearch - Cluster health (8.15)",
        "source_url": ("https://www.elastic.co/guide/en/elasticsearch/reference/"
                       "8.15/cluster-health.html"),
        "source_kind": "documentation",
        "retrieved": RETRIEVED,
        "license": "Elastic-2.0",
        "evidence": (
            "The cluster health response reports the status as green, yellow "
            "or red, and the example body carries a status field of yellow "
            "alongside the cluster name."
        ),
        "negative_control": (
            "A 401 with a security_exception, or a health response with no "
            "status field at all, is not this document."
        ),
        "confirmed_by": "human",
        "format": "html",
    },
    {
        "id": "wp-apis-config-file",
        "class": "broad-wp-config-backup-served",
        "cwe": "CWE-538",
        "title": "wp-config.php - WordPress APIs handbook",
        "source_url": "https://developer.wordpress.org/apis/wp-config-php/",
        "source_kind": "documentation",
        "retrieved": RETRIEVED,
        "license": "GPL-2.0",
        "evidence": (
            "The wp-config.php file sits in the root of the WordPress "
            "directory and holds the site's base configuration, with define "
            "calls for DB_NAME, DB_USER, DB_PASSWORD and DB_HOST and a "
            "table_prefix assignment."
        ),
        "negative_control": (
            "A rendered WordPress page is HTML; a wp-config.php that executes "
            "returns a blank page or a database error, not PHP source."
        ),
        "confirmed_by": "human",
        "format": "html",
    },
]

REJECTED = [
    {
        "class": "broad-wp-rest-user-enumeration",
        "url": "https://developer.wordpress.org/rest-api/reference/",
        "verdict": "unusable",
        "reason": (
            "2 876 chars after html_to_text; the three evidence sentences are "
            "'The REST API uses JSON exclusively as the request and response "
            "format', 'The API also exposes self-documentation at the index "
            "endpoint', 'See list of changes : Reference'. None of them states "
            "what the users collection returns, and `avatar_urls`/`slug` do not "
            "appear in the document at all (measured: 0 occurrences)."
        ),
    },
    {
        "class": "broad-wp-rest-user-enumeration",
        "url": ("https://developer.wordpress.org/reference/classes/"
                "wp_rest_users_controller/"),
        "verdict": "unusable",
        "reason": (
            "PHP source, not a description of a response: 52 evidence "
            "sentences of the form `array( 'status' => 400 )` and "
            "`$data['avatar_urls'] = rest_get_avatar_urls( $user );`. It proves "
            "the field exists but states no observable, and `source_kind` has "
            "no value for code."
        ),
    },
    {
        "class": "broad-vault-seal-status-anonymous",
        "url": "https://developer.hashicorp.com/vault/docs/concepts/seal",
        "verdict": "unusable",
        "reason": (
            "18 184 chars after html_to_text, 262 of 263 blocks are navigation; "
            "`sealed` appears 6 times and 0 times in an evidence sentence. "
            "Replaced by the /sys/health API document."
        ),
    },
    {
        "class": "elasticsearch-unauth-api",
        "url": ("https://www.elastic.co/guide/en/elasticsearch/reference/"
                "current/cat-health.html"),
        "verdict": "unusable",
        "reason": (
            "359 571 chars, `green` once, inside a script tag — the API "
            "reference pages render client-side on the `current` channel."
        ),
    },
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    lines = CORPUS_PATH.read_text(encoding="utf-8").splitlines()
    existing = set()
    for line in lines:
        if line.strip().startswith("{"):
            row = json.loads(line)
            if "id" in row:
                existing.add(row["id"])

    added = [e for e in ENTRIES if e["id"] not in existing]
    for entry in added:
        print(f"  + {entry['id']:28} {entry['class']}")
    print(f"to add: {len(added)} of {len(ENTRIES)} "
          f"(already present: {len(ENTRIES) - len(added)})")
    if args.check:
        return 0

    if added:
        body = CORPUS_PATH.read_text(encoding="utf-8")
        if not body.endswith("\n"):
            body += "\n"
        body += "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in added)
        CORPUS_PATH.write_text(body, encoding="utf-8")

    entries, errors = load_corpus()
    from collections import Counter
    per_class = Counter(e.label for e in entries)
    multi = {k: v for k, v in per_class.items() if v > 1}
    print(f"\ncorpus now {len(entries)} entries, {len(errors)} errors, "
          f"{len(per_class)} classes")
    print(f"classes with >=2 exemplars: {len(multi)} -> {multi}")
    for err in errors:
        print("  ERROR", err)
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
