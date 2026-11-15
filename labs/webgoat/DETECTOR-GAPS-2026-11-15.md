# Why the existing detectors missed WebGoat — and what was fixed

Round of 2026-11-15. The starting fact: of the detectors that existed before the
WebGoat round, **none confirmed anything unmodified** (the 2026-11-14 run). This
document separates the causes, says which are general, and records the fixes.

Two of the eight below were already fixed before this round (the path-aware
round added the bound session and `login_is_gate=False`); they are kept here so
the table matches the original 0/8 claim.

## The table

| # | Confirmed cause | Detector that should catch it | Exact failure | General? | Status |
|---|---|---|---|---|---|
| 1 | Reflected XSS | `dalfox-xss-probe` (`checks.py:2503`) | dalfox logged `INF found reflected 1 params` and then `WRN XSS found 0 XSS` because the body is `application/json`. `decide()` read the zero count and returned `not_found` — a negative claim while the reflection was in the log. | **General** — any JSON/SPA endpoint | fixed `b9dcd98` |
| 2 | Reflected XSS | `reflected-script-xss` (`checks.py:5839`) | The `cookie` input was declared and never read: only `_bound_session_cookie` was used, so the probe went out anonymously (`baseline=302` with a valid JSESSIONID supplied). After the cookie fix, a second layer: the app backslash-escapes `"` and `/`, so the check's payload was "encoded" and it returned `not_found`. | **General** — any login-gated target | fixed `376a5b4`, `c7324ae` |
| 3 | SQLi | `sqlmap-injection-probe` (`checks.py:2222`) | Not executed: needs the second confirmation, and the run only did safe checks. The input model supports POST body + cookie + method, so no code defect is proven. | Not a code defect — execution/policy gap | not run |
| 4 | IDOR | `idor-swap` (`checks.py:6494`) | Not executed, and the spec had **no cookie input at all**: bound session only, which on WebGoat is container-auth, not lesson-auth → 302. | **General** — second-login / step-up targets | fixed `2a6065a` |
| 5 | Clickjacking | `clickjacking-frame-protection-missing` (`checks.py:4452`) | `unavailable()` treated a 200 login page as a gate. | Was general | already fixed; live `confirmed` |
| 6 | Missing CSP | `transport-hygiene-check` (`checks.py:3563`) | Refused to judge headers on a 404/gate response. | Was general | already fixed; live `confirmed` |
| 7 | Path traversal | `traversal-file-read` (`checks.py:5058`), `lfi-traversal-probe` (`3156`) | Not executed with the right inputs; no cookie input (bound only); `lfi-traversal-probe` is hard-coded to `/etc/passwd`, so a custom file cannot confirm. | **Partly general** — input model | fixed `9533c3f` |
| 8 | dalfox 0 findings / reflected-script 302 | (rows 1 and 2) | — | — | — |

## The four fixes, with live measurements

All on Kali, 2026-11-15. DVWA was restored for the measurement (see the
environment note); Juice Shop could not be.

| Fix | Change | WebGoat (before → after) | DVWA (regression) |
|---|---|---|---|
| `376a5b4` | `reflected-script-xss` honours `inputs["cookie"]`, then bound, then none | `baseline=302` → `200`, `cookie=operator` | `confirmed`, `raw=True` — unchanged |
| `c7324ae` | JSON-escaped that parses back to raw → `inconclusive`; entity-encoded / text-plain stay `not_found`; one retry with `<script>TOKEN` before any `not_found`; `reflected-json-sink` cookie | `not_found` → `inconclusive` ("quote/slash-free `<script>` reached application/json raw") | `confirmed` — unchanged |
| `b9dcd98` | a reflected-parameter count makes a zero-XSS verdict `inconclusive` | `not_found` → `inconclusive`, `reflected_params=1` | `confirmed` via `name` — unchanged |
| `2a6065a` | `idor-swap` gains an optional cookie | without: `inconclusive` (302); with the lesson cookie: `confirmed` (`tampered=200/marker=True`, `control=200/marker=False`) | no read-only IDOR-by-id endpoint (see below) |
| `9533c3f` | `traversal-file-read` gains an optional cookie | `confirmed` via `%2e%2e%2f%2e%2e%2fpath-traversal-secret` (200/marker=True; control 404) | `confirmed` via 4 spellings on `/vulnerabilities/fi/` |

Every fix has a regression test that fails against the old code; the harness
tests are separate (`labs/webgoat/test_harness_evidence.py`).

## Measurement gaps — stated, not papered over

- **Juice Shop**: not available on this VM. `npm view juice-shop` returns 404,
  there is no Docker, and the GitHub repo is 322MB on a 92%-full disk, so it was
  not cloned. No saved result exists for these checks on Juice Shop, so there is
  nothing to regress and nothing is claimed.
- **DVWA IDOR**: DVWA has no read-only IDOR-by-id endpoint.
  `authbypass/get_user_data.php` returns every user to every session, so the
  control page also contains the peer marker and `idor-swap` correctly refuses
  (that is excessive data exposure, not IDOR-by-id). Not a regression.

## Inventory item — needs a full pass, not fixed here

11 check functions declare a `cookie` field they never read. Two are false
positives of the audit: `session-invalidation-replay` reads `old_cookie` /
`new_cookie` (single-quoted keys), and `authorization-matrix` carries its
sessions inside the matrix JSON.

The remaining nine, in two classes:

| Class | Playbooks |
|---|---|
| bound session only (operator cookie ignored) | `boolean-param-access`, `direct-file-access`, `session-id-in-url`, `traversal-directory-list`, `user-agent-access` |
| no session at all | `encoding-oracle-probe`, `lfi-canary-probe`, `login-throttle-probe`, `stored-markup-probe` |

The operator asked that this stay a recorded item until a dedicated pass; it is
not changed in this round.

## Environment used for the measurement

- DVWA on `127.0.0.1:8081` (PHP 8.4 built-in server), MySQL on port **3307**
  (a second instance over `/var/lib/mysql`; the old bWAPP instance on 3306 was
  left untouched), `security=low`, `admin/password` with the login CSRF token.
- WebGoat 2025.3 on `127.0.0.1:8080`, WebWolf on `9090`.
- Disk `/` at 92% throughout.
