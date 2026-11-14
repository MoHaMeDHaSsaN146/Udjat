"""Add hand-written discriminators to the four classes in the two measured pairs.

This is a deliberate, limited intervention, and the list below is the whole of
it. Each pair is named with the route that exposed it and the measured reason
the cosine alone could not separate the two classes
(`labs/disambig/diag-085.txt`, `labs/disambig/diag-093.txt`).

Pair 1 — `/x/085/…`, renamed: `broad-vault-seal-status-anonymous` was moved to
`elasticsearch-unauth-api` (p=0.527/0.473).
  - The two exemplars share `cluster_name`, `status`, `cluster`, `name` and the
    char 4-grams of `cluster`/`status`. Vault's seal-status document genuinely
    does carry `cluster_name`, so that term cannot discriminate and is not used.
  - The observation carries `sealed`, `replication_dr_mode` and the literal
    string `vault-status`; **`vault` appears in no corpus entry at all** (df=0
    over 44), so nothing in the corpus could reward it.
  - Elasticsearch's own root document carries `cluster_uuid` and `tagline`,
    which Vault's does not — those are the mirror-image terms.

Pair 2 — `/x/093/…`, renamed: `broad-wp-config-backup-served` was moved to
`broad-wp-rest-user-enumeration` (p=0.528/0.472).
  - Measured: the observation shares **zero** token features with the wp-config
    exemplar (`A-only features present in finding: 0/144`). The observation says
    `wp-config-backup`; the exemplar says "PHP source", "define calls",
    "DB_NAME" and never mentions WordPress, wp-config or backup. The cosine is
    decided entirely by 4-gram noise from English suffixes (`chr:tion`,
    `chr:ctio`, `chr:ecti`) against the REST exemplar's prose.
  - So the fix is not a weight, it is the missing string: `wp-config`,
    `table_prefix`, `db_password` are the terms a human uses to settle it.

Rules applied when choosing a term, so the list does not become a wish list:
  1. it must appear in the artifact this class describes (or in the artifact's
     own path), not in a neighbouring class's artifact;
  2. it must be absent from the partner class's evidence;
  3. no term is added to a class that has no measured collision.

Run: python labs/disambig/add_discriminators.py [--check]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.disambiguation.schema import CORPUS_PATH, CorpusEntry, load_corpus  # noqa: E402

# id -> discriminators. Keyed by entry id, not class, so a rename is loud.
DISCRIMINATORS = {
    # pair 1
    "vault-seal-response": ["sealed", "replication_dr_mode", "vault"],
    "elastic-cluster-health-json": ["cluster_uuid", "tagline", "number_of_nodes"],
    # pair 2
    "wp-config-backup": ["wp-config", "table_prefix", "db_password"],
    "wp-rest-users-response": ["avatar_urls", "slug", "wp/v2/users"],
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true",
                    help="report what would change without writing")
    args = ap.parse_args()

    lines = CORPUS_PATH.read_text(encoding="utf-8").splitlines()
    changed = 0
    out: list[str] = []
    for line in lines:
        if not line.strip() or not line.lstrip().startswith("{"):
            out.append(line)
            continue
        row = json.loads(line)
        if "class" not in row:  # the schema header
            out.append(line)
            continue
        want = DISCRIMINATORS.get(row["id"])
        if want is None:
            out.append(line)
            continue
        if row.get("discriminators") == want:
            out.append(line)
            continue
        row["discriminators"] = want
        out.append(json.dumps(row, ensure_ascii=False))
        changed += 1
        print(f"  {row['id']:28} {row['class']:38} {want}")

    if args.check:
        print(f"would change {changed} entries")
        return 0

    CORPUS_PATH.write_text("\n".join(out) + "\n", encoding="utf-8")
    entries, errors = load_corpus()
    print(f"\nwrote {changed} entries; corpus now {len(entries)} entries, "
          f"{len(errors)} errors")
    for err in errors:
        print("  ERROR", err)
    total = sum(1 for e in entries if e.discriminators)
    print(f"entries carrying discriminators: {total}/{len(entries)}")
    for e in entries:
        if e.discriminators:
            CorpusEntry.model_validate(json.loads(json.dumps(
                {**e.model_dump(by_alias=True)})))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
