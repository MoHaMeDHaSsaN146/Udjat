# Juice Shop lab pack

This directory is a **separate benchmark pack**, not a core scanner rule set.
It records what Udjat can detect automatically, what needs a session, and what
must stay manual for the OWASP Juice Shop 116-challenge target.

## Tiers

| Tier | Count | Execution |
|---|---:|---|
| T1 safe/no session | 12 | safe GET/recon findings |
| T2 bounded active/no session | 24 | bounded probes through the shared scope + mutation gate |
| T3 session or known IDs | 31 | read-only session-assisted checks |
| T4 scenario-specific | 31 | never auto-executed; suggestion/dossier/lab oracle |

The full challenge-key lists are in `coverage.json`. The counts are a coverage
classification, not a claim that every challenge is solved automatically.

## Why T4 is separate

T4 includes CSRF, CAPTCHA/anti-automation, password-reset security questions,
coupon/crypto forgery, steganography, OSINT/geo-stalking, supply-chain research,
deserialization/DoS and other stateful or destructive scenarios. Automating
those in a general scanner would either be unsafe or would hardcode one
benchmark. They remain lab-oracle/manual work.

## T3 session rule

T3 checks are read-only after a throwaway/test account or an operator-provided
session. The session values stay in memory or the existing host-locked session
store; tokens are never written to findings or evidence. State-changing account
creation is allowed only through the shared mutation policy.

## Current live detection (2026-11-07)

### Scan 4 — default safe set (the automation number)

Scan 4 in `juice-coverage-20261107` used no `collectors` flag. Its 29-collector
default plan contained `active_web_safe` and omitted full `active_web`. The safe
collector finished `done` with **11 checks → 14 findings / 42 requests**:
6 exposed paths, 2 public-feedback findings, one each for error, SQL error,
scoreboard, admin config, access log and stored markup; redirect and CORS were
clean; `backup_bypass` was **blocked** by the frozen scope. Gated `login`,
`registration` and `authz` were **not run**. The scan wrote **102 findings**
(14 safe active + 88 other), with **48 suggestions** and **0 auto checks**;
project cumulative findings are **155**. This is the honest default number,
compared with **0** active findings in a prior default scan. The current source
adds a GET-only GraphQL introspection check, so the safe set is now **12**; scan
4 remains the historical **11-check** measurement until Kali reruns it.

Scan-level status is `partial`: six unrelated external collectors
(`cloud_storage_recon`, `dns_recon`, `waf_detect`, `wayback_urls`,
`osint_emails`, `screenshot`) reported budget/tool constraints. That limitation
is recorded; it did not prevent the safe active set from completing.

### Scan 3 — explicit full collector (the capability number)

Scan 3 selected `active_web` explicitly and produced **19 active_web findings,
53 project findings and 62 suggestions**; no auto-checks were executed. The
target moved from **98/116 to 102/116** solved challenges. The four newly solved
challenges were Forgotten Sales Backup, Forgotten Developer Backup, Misplaced
Signature File and Poison Null Byte (encoded-NUL backup paths).

**Default vs explicit:** the 19 measure capability, not default automation. A
default scan without `--collectors active_web` produced **0 of these 19** before
this change; scan 4's safe profile is the measured default replacement (14), not
an additional 19. `auto_checks` is a separate per-project playbook allowlist and
also executed zero; normal scans remain suggest-only. The 102/116 target state
is not attributable to a default scan.

The explicit evidence includes access logs, public admin configuration, CSAF
metadata, JWT public-key material, scoreboard metadata, SQL error/schema
disclosure, password-hash projection and a public mnemonic/secret finding.

**Important limit:** `scope.normalized_path` deliberately refuses `%2500`/encoded
control bytes. The four null-byte URLs were verified by the dedicated direct
probe and solved the target challenges, but the normal scan cannot persist them
as findings without weakening the scope rule. `coverage-status.json` records
that distinction. The literal default-credentials validation is a POST/login
family and stays gated; no GET-only substitute is called credential validation.

### Target Map

`/projects/juice-coverage-20261107/target-map` reads the stored scan 4 rows and
renders **67 nodes / 66 edges / 102 attached findings** (15 API, 31 file, 10 path
groups, 8 pages, 1 host, 1 external) under origin
`http://192.168.8.58:3000`. No WebSocket endpoint or form-submit edge was stored
in that scan, so the map shows **zero WebSocket nodes** and no invented event
names. Type filters, **findings only**, search, and the click-through evidence
sidebar are documented in the root `README.md`.

The remaining 14 unsolved challenges are manual/unsafe: Web3 wallet/NFT
operations, Easter Egg route discovery, RSA JWT forgery, NoSQL/XXE/RCE DoS,
CAPTCHA-gated persisted XSS, and four chatbot/LLM tasks. T4 is never
auto-executed.
