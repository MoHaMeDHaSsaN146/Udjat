"""Run the parser over a fixed set of 20 real documents and print a worksheet.

This is not a unit test with assertions. Its job is to put the parser's four-way
split in front of a human, one document at a time, with enough raw material to
judge it: the sentences it called evidence, the ones it dropped as payload, the
ones it dropped as opinion, and an automatic leak check that flags the two
failure modes that matter (a request stored as an observation, an opinion
stored as an observation).

The verdicts are recorded by hand in `parser-review.json`. Nothing here decides
that the parser is correct.

    python labs/disambig/parser_review.py [--doc SLUG] [--limit 2]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.disambiguation import parse  # noqa: E402

HERE = Path(__file__).resolve().parent
DOCS = HERE / "docs"

# 20 documents, fixed in advance: 6 markdown, 12 html (2 of them disclosure
# write-ups), 1 plain text, 1 pdf.
REVIEW_SET = [
    ("wstg-old-backup-files", "markdown"),
    ("wstg-app-platform-config", "markdown"),
    ("wstg-jwt", "markdown"),
    ("wstg-http-methods", "markdown"),
    ("nuclei-readme", "markdown"),
    ("gitleaks-readme", "markdown"),
    ("apache-mod-info", "html"),
    ("apache-autoindex", "html"),
    ("php-phpinfo", "html"),
    ("graphql-introspection", "html"),
    ("docker-registry-api", "html"),
    ("jenkins-security", "html"),
    ("consul-agent-api", "html"),
    ("vault-seal-status", "html"),
    ("kubeconfig", "html"),
    ("cwe-538-file-exposure", "html"),
    ("neo-ssrf-faraday", "html"),
    ("ps-web-cache-deception", "html"),
    ("robots-rfc", "text"),
    ("http-semantics-rfc-pdf", "pdf"),
]

SUFFIX = {"html": ".html", "markdown": ".md", "text": ".txt", "pdf": ".pdf"}


def load(slug: str, fmt: str):
    path = DOCS / f"{slug}{SUFFIX[fmt]}"
    data = path.read_bytes()
    return parse.parse_document(data, fmt)


def leaks(sections) -> list[str]:
    """Automatic checks — narrow, and only for the two named failure modes."""
    out = []
    for sentence in sections.evidence:
        low = sentence.lower()
        if any(token in low for token in ("curl ", "sqlmap ", "nmap ", "ffuf ")):
            out.append(f"tool invocation in evidence: {sentence[:90]}")
        if parse._REQUEST_LINE.match(sentence.strip()):
            out.append(f"request line in evidence: {sentence[:90]}")
        if parse._OPINION_RE.search(sentence):
            out.append(f"opinion cue in evidence: {sentence[:90]}")
    if not sections.evidence and sections.other:
        out.append("no evidence sentences; everything landed in `other`")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--doc", help="single slug to inspect in full")
    ap.add_argument("--limit", type=int, default=2)
    args = ap.parse_args()

    rows = []
    for slug, fmt in REVIEW_SET:
        if args.doc and slug != args.doc:
            continue
        try:
            sections = load(slug, fmt)
        except Exception as exc:  # noqa: BLE001 - the worksheet must survive one bad doc
            print(f"\n### {slug} [{fmt}] PARSE FAILED: {type(exc).__name__}: {exc}")
            rows.append({"slug": slug, "format": fmt, "ok": False,
                         "error": f"{type(exc).__name__}: {exc}"})
            continue
        counts = {k: len(getattr(sections, k)) for k in
                  ("evidence", "steps", "payload", "opinion", "other")}
        flags = leaks(sections)
        print(f"\n### {slug} [{fmt}]  " +
              " ".join(f"{k}={v}" for k, v in counts.items()) +
              f"  by_source={sections.by_source} dropped={sections.dropped}")
        for label in ("evidence", "payload", "opinion", "steps"):
            items = getattr(sections, label)[:args.limit]
            for item in items:
                print(f"   {label:10} | {item[:150]}")
        for flag in flags:
            print(f"   FLAG       | {flag}")
        rows.append({"slug": slug, "format": fmt, "ok": True,
                     "counts": counts, "dropped": sections.dropped,
                     "flags": flags,
                     "sample_evidence": sections.evidence[:3],
                     "sample_payload": sections.payload[:3],
                     "sample_opinion": sections.opinion[:3]})

    out = HERE / "parser-worksheet.json"
    out.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print(f"\nwrote {out} ({len(rows)} documents)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
