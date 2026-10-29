# Error-evidence batch — raw results

**Author's own numbers, not yet independently reviewed.**

Fixture: `labs/error-evidence-lab/lab_app.py` (INVENTED scenarios; synthetic
error documents, fake credential/private-key material, ordinary forms). Target
`http://127.0.0.2:80/` — a loopback alias, so the 127.0.0.1:80 fixture another
lab owns was not touched.

Pipeline per run: real CLI scan (`live_hosts,crawler,crawl_modes,
tech_fingerprint`), real stored findings, real `playbook_engine.match_all`,
plus the scan-time form/param bridge (`db.list_matches`). No active check was
executed; no target outside the lab was contacted.

Reproduce:

```
python labs/error-evidence-lab/run_batch.py --label before     # previous code
# add detectors/drafts
python labs/error-evidence-lab/run_batch.py --label after      # rescan needed
python labs/error-evidence-lab/run_batch.py --reuse --label final
```

## Before → after (the first 19-case batch)

```text
before {"cases": 19, "fired": 11, "missed": 8, "format_cases": 8,
        "formats_detected": 11, "probe_cases": 11, "decoys": 10,
        "decoy_fp": 0, "findings": 57, "suggestions_total": 4,
        "playbooks_loaded": 188}
        format detection: 0/8

after  {"cases": 19, "fired": 19, "missed": 0, "format_cases": 8,
        "formats_detected": 19, "probe_cases": 11, "decoys": 10,
        "decoy_fp": 0, "findings": 57, "suggestions_total": 18,
        "playbooks_loaded": 189}
        format detection: 8/8
```

`formats_detected` counts probe rows as detected (their `format` is null); the
format-specific number is the line under each block.

The 11 probe cases already fired before the detector work — they are the
form/parameter bridge, and this run is the first end-to-end measurement of it:
11/11 sink-shaped inputs queued their probe class, 0/10 decoys queued one.

## Final batch (23 cases, after credential detectors)

```text
{"cases": 23, "fired": 23, "missed": 0, "format_cases": 12,
 "formats_detected": 23, "probe_cases": 11, "decoys": 12,
 "decoy_fp": 0, "findings": 62, "suggestions_total": 22,
 "playbooks_loaded": 191}
format detection: 12/12
queued matches: 33 (22 matcher rows + 11 bridge rows)
```

| kind | route | playbook | evidence |
|---|---|---|---|
| format | `/debug/mysql` | error-based-sql-syntax-disclosure | `sql-error (body format) [Tier B]; mysql [Tier A]` |
| format | `/api/orders` | error-based-sql-syntax-disclosure | `sql-error (body format) [Tier B]` |
| format | `/report` | server-stack-trace-disclosure-marker-scan | `stack-trace (body format) [Tier B]` |
| format | `/servlet/quote` | server-stack-trace-disclosure-marker-scan | `stack-trace (body format) [Tier B]` |
| format | `/portal/error` | server-stack-trace-disclosure-marker-scan | `stack-trace (body format) [Tier B]` |
| format | `/legacy/index.php` | server-stack-trace-disclosure-marker-scan | `stack-trace (body format) [Tier B]` |
| format | `/whoops` | server-stack-trace-disclosure-marker-scan | `stack-trace (body format) [Tier B]` |
| format | `/console` | server-stack-trace-disclosure-marker-scan | `stack-trace (body format) [Tier B]` |
| format | `/latest/meta-data/` | cloud-metadata-service-exposure | `cloud-metadata (body format) [Tier B]` |
| format | `/latest/meta-data/iam/security-credentials/app-role` | cloud-metadata-service-exposure | `cloud-metadata (body format) [Tier B]` |
| format | `/backup/id_rsa` | private-key-material-exposure | `private-key (body format) [Tier B]; backup [Tier A]` |
| format | `/backup/deploy_key` | private-key-material-exposure | `private-key (body format) [Tier B]` |
| bridge | `/download ? file` | lfi-traversal-probe | `file (query, GET)` |
| bridge | `/view ? page` | lfi-traversal-probe | `page (query, GET)` |
| bridge | `/ping` | command-injection-probe | `host (text, POST)` |
| bridge | `/run` | command-injection-probe | `cmd (text, POST)` |
| bridge | `/go ? next` | open-redirect-probe | `next (query, GET)` |
| bridge | `/fetch ? url` | open-redirect-probe | `url (query, GET)` |
| bridge | `/upload` | file-upload-probe | `uploaded (file, POST)` |
| bridge | `/items ? cat` | sqlmap-injection-probe | `cat (query, GET)` |
| bridge | `/catalog ? product` | sqlmap-injection-probe | `product (query, GET)` |
| bridge | `/search ? q` | sqlmap-injection-probe | `q (text, GET)` |
| bridge | `/comment` | dalfox-xss-probe | `comment (textarea, POST)` |

Decoys (12/12 clean; `fired=[]` on every one): `/kb/sql-syntax`,
`/blog/stack-traces`, `/docs/metadata`, `/docs/ssh`, `/admin` (302 → login),
`/profile`, `/settings`, `/token`, `/language`, `/account`, `/feedback`,
`/health`. The first four are prose lookalikes; the rest are generic form
slots, a select/hidden-only form, a generic `id` query parameter, and a login
redirect.

## What changed

- `app/playbook_engine.py`: four BODY_FORMATS appended (`sql-error`,
  `stack-trace`, `cloud-metadata`, `private-key`) and added to
  `STRONG_BODY_FORMATS`. Existing formats were not modified; the CyberGym
  batch's 14 ids remain intact (verified by re-running its harness).
- `playbooks_drafts/error-based-sql-syntax-disclosure.yaml` (new, invented).
- `playbooks_drafts/cloud-metadata-service-exposure.yaml` (new, invented;
  `requires_second_confirmation: true`).
- `playbooks_drafts/private-key-material-exposure.yaml` (new, invented).
- `app/scan.py`: the upload-path bridge no longer reads the query string
  (`/download?file=notes.txt` queued a file-upload probe before this run);
  its own test was added in `tests/test_a22_upload.py`.
- Tests: `tests/test_matcher_evidence.py` pins each detector, its prose
  lookalike, and each new draft's strong-format floor.

## Known issues / what review should check

- **Duplicate class suggestions.** Both `server-stack-trace-disclosure-marker-scan`
  and the pre-existing `verbose-error-information-disclosure` map to
  `stack-trace`, so every stack-trace route queues two suggestions (6 routes ×
  2). The drafts are not ours; this is a merge-policy decision, not silently
  fixed. Matcher totals include the duplicate (22 suggestions for 23 cases).
- **Synthetic-only evidence.** The lab validates detector precision/recall
  against invented bodies. It does not prove behaviour on a real target; the
  markers are the frameworks' own grammar, but only a held-out real corpus can
  measure that.
- **No active checks run.** The 11 probe cases stop at a `suggested` row; no
  sqlmap/dalfox/commix/redirect/upload execution happened, so the logs contain
  no approver/timestamp/result entry for this batch (Hard Rules 1-5 unchanged).
- **Coverage shape.** The batch is weighted toward error/credential documents
  and form sinks. It does not exercise authentication, business logic, or
  client-side classes.
