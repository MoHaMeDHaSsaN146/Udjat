# Training lab and ground truth (decision 17.11)

One loopback Python lab that grows with every decision, plus a versioned
ground-truth table that drives the REAL pipeline (collectors, checks,
playbook engine, tech confidence, budget signals) and reports TP/FP/FN and
precision/recall with the table visible next to the numbers.

## Layout

- `tests/lab_app/training_lab.py` — one HTTP lab, three modes:
  - `vulnerable`: reflects one query param, answers GraphQL introspection,
    keeps the session id across POST /login, echoes any `redirect_uri`,
    ships an nginx banner, a WordPress body marker and a canary
    `X-Sucuri-Id` WAF header.
  - `secure`: hardened twins (session rotated, foreign redirect_uri 400,
    introspection disabled).
  - `bare`: no fingerprints at all — negative controls (tech unknown, no
    WAF detected, OPTIONS enumerable without risky methods).
  - Canary data + synthetic users only (`alice`/`bob`, tenant canaries,
    one file-download canary); every fixture logs its requests so caps are
    enforced, never assumed.
- `tests/lab_app/training_ground_truth.json` — the frozen table. Each
  fixture carries id, service, role, input, expected findings/verdicts,
  forbidden suggestions/verdicts, reason, explicit limits and a request
  cap. Thresholds are written BEFORE measuring.
- `tests/lab_app/training_measure.py` — harness: `run_all` executes the
  table against the lab and the real code paths; `score` produces per
  fixture TP/FP/FN + precision/recall (`N/A` whenever a denominator is
  zero — never a fake 100%); `write_baseline`/`compare_baseline` pin the
  `thresholds_sha256` digest plus the observed values.
- `tests/lab_app/training_baseline.json` — committed baseline; the digest
  changes only when the table itself changes, and any change must be
  explained in `agent work/Opencode-Phase17/work-log.txt`, never tuned to
  hide a regression.
- `tests/test_lab_training_ground_truth.py` — acceptance tests.

## Run it

```
python -m unittest discover -s tests -p "test_lab_training_ground_truth.py" -v
```

The whole table runs once per process (~25 s): three live lab modes, each
with its own project DB so a leaked host cannot poison a negative control.
Loopback runs use the scope line `127.0.0.1/32` — `list_hostnames` filters
via `host_is_candidate`, which only matches port-bearing `host:port`
strings against network rules (an `=127.0.0.1` exact rule silently empties
the host list; that bug was caught by this lab).

## What is measured today

Covered end-to-end against the real code: session-fixation (confirmed /
not_found pair), OAuth redirect allow-list (confirmed / not_found pair),
`looks_like_login` word boundaries (`/oauthx` vs `/oauth/login`), the
pure-python reflection miner (exact param set, over-reflection would be an
FP), GraphQL introspection (finding vs secure silence), tech fingerprint
(banner+body-sign vs bare unknown), WAF header heuristic (Sucuri vs
`no-waf-detected`), budget signal classification (CSRF-403 is NOT a WAF
signal; 429 is rate limiting; a natural Cloudflare block page IS a
signal), the real matcher on the collected findings (expected proposal
present, forbidden proposals absent, reasons present), the playbook
`exclude` field with a control twin, DBMS pin isolation across two
services on one host, the conflict fallback (mode `conflict`, no pin),
the XST negative control, and the 10k-library matcher ceiling (same 45 s
gate as `tests/test_phase16.py`; 30 s failed at 31.02 s under full-suite
load while the isolated run measured 7.94 s).

Tier stats in the tests are generated from real events: `suggested` from
`match_and_record` over lab findings, `rejected` via `record_rejected`,
`executed`/`confirmed` via `record_executed` with event-id dedupe.

## Declared, not silently skipped

- External binaries/setups are declared skip entries in the table
  (sqlmap, dalfox, commix, shellshock/CGI, smuggling chain, JWT minting,
  TLS heartbeat): they appear in the report as
  `SKIPPED (declared external)` and can never be counted as passes.
- Existing fixtures are reused by reference, not copied:
  decision 0 `ground_truth.json` (OTP matrix) and decision 4
  `authz_ground_truth.json` (IDOR/tenant/mass-assignment) appear as
  `COVERED-ELSEWHERE` crossrefs.

## Honest limits

This lab proves matcher/collector behaviour against same-source fixtures.
It does **not** prove production compatibility, and it does not close
Phase 16's deferred full-library acceptance — no "Phase 16 accepted"
claim is made here. WAF detection remains a header heuristic
(wafw00f is a declared skip). The performance entry is a same-host timing
against the Phase 16 ceiling, not a CI-variance model.
