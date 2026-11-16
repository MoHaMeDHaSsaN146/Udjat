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

## Inventory item — corrected and closed (2026-11-15, later)

The first audit said "11 checks declare a cookie they never read". Four of those
were false positives: `encoding-oracle-probe`, `lfi-canary-probe`,
`login-throttle-probe` and `stored-markup-probe` read the cookie through
`detection_probes.get_page()` → `cookie_headers()`, which the audit's source
scan did not follow. Two more were false positives for a different reason:
`session-invalidation-replay` reads `old_cookie` / `new_cookie` with
single-quoted keys, and `authorization-matrix` builds the key at runtime
(`inputs.get('cookie_' + row['session'].lower())`).

The five real ones were fixed in this round, each with its own commit, a
regression test that fails against the old code, and an **independence test**
that renames the route, the parameter and the markers:

| Playbook | Commit | Independence test |
|---|---|---|
| `boolean-param-access` | `d54bff0` | `/api/v9/ledger/entries`, param `scope`, custom markers |
| `direct-file-access` | `233a857` | `/portal/v3/assets` + `contract-2026.pdf`; the file request stays anonymous |
| `session-id-in-url` | `586cb08` | cookie `SID` and route `/portal/v2/home?sid=` |
| `traversal-directory-list` | `1a60a09` | `/api/v4/files`, param `folder`, different listed entries |
| `user-agent-access` | `58fe37d` | `/api/v8/render`, iPad UA, custom markers |

After the fixes the audit reports **zero** checks that declare a cookie and
never read it.


## Environment used for the measurement

- DVWA on `127.0.0.1:8081` (PHP 8.4 built-in server), MySQL on port **3307**
  (a second instance over `/var/lib/mysql`; the old bWAPP instance on 3306 was
  left untouched), `security=low`, `admin/password` with the login CSRF token.
- WebGoat 2025.3 on `127.0.0.1:8080`, WebWolf on `9090`.
- Disk `/` at 92% throughout.

## Independence — could the same class be caught elsewhere, unchanged?

The honest split: every check below is **operator-driven**. None of them
discovers the surface by itself; the scan's crawler and suggestion layer surface
candidate endpoints, and the operator supplies the route, the parameter and the
markers. So "general" here means: no target-specific name is baked into the
code, and the independence tests prove it by renaming everything.

| Class | Detector | Catches it elsewhere unchanged? | Why / limit |
|---|---|---|---|
| Reflected XSS (HTML) | `reflected-script-xss`, `dalfox-xss-probe` | **Yes** | URL + parameter are inputs; the HTML path needs no other knowledge |
| Reflected XSS (JSON) | `reflected-json-sink` | **Partly** | Needs the DOM sink in the same response; a sink inside a separate JS bundle stays inconclusive |
| SQL injection | `sqlmap-injection-probe` | **Yes in principle** | URL/param/body/method/cookie are inputs; never executed in this round |
| IDOR | `idor-swap` | **Yes, if told the object** | Needs the other object's URL and marker; it cannot guess the identifier or the marker |
| Clickjacking | `clickjacking-frame-protection-missing` | **Yes** | Header-only, any HTML page, URL is the only input |
| Missing CSP | `transport-hygiene-check` | **Yes** | Header-only, any URL |
| Path traversal (known file) | `traversal-file-read` | **Yes, if told the file** | Needs the file name and a marker; `lfi-traversal-probe` is hard-coded to `/etc/passwd` and cannot confirm a custom file |
| Directory listing traversal | `traversal-directory-list` | **Yes, Unix listings only** | The entry names (`passwd`, `shadow`, `group`, `hostname`, `hosts`) are fixed |
| Boolean parameter access | `boolean-param-access` | **Yes** | Route, parameter and markers are inputs |
| Session id in URL | `session-id-in-url` | **Yes** | Any session cookie value; parameter names come from a regex (`PHPSESSID`, `jsessionid`, `sid`, …) |
| User-Agent gate | `user-agent-access` | **Yes** | Route, allowed UA and markers are inputs |
| Direct file access | `direct-file-access` | **Yes** | Page, file URL and restriction marker are inputs |

**The one structural limit that is not a bug:** none of these checks will find
the endpoint on its own. If the crawler never reaches it and no finding points
at it, the check is never suggested. That is a discovery-layer question, not a
detector question, and it is where the next round should look.

## Known gap — stale project data can keep false leads alive (2026-11-15)

This is a documented gap, **not fixed in this round**.

After the path/prefill fixes, a rerun on the existing `webgoat-2025-3` project
did not recreate the two `idor-swap` suggestions, but the scan still emitted
`sqlmap-injection-probe` and `dalfox-xss-probe` leads for `id` on
`/WebGoat/challenge/8/votes/` and `/WebGoat/challenge/8/votes/average`.
Those rows were not produced by the new browser run. They came from
`endpoint_params` written by scan 4, which had the old path-parameter bug:

- scan 4 wrote `id` for endpoints 47/48;
- scan 5 did not observe those routes again, and no reconciliation marked the
  old inputs stale;
- the generic endpoint-inventory bridge reads the project-wide table, so it
  treated the old rows as current and suggested unrelated SQLi/XSS checks;
- manual tests confirmed the leads are false: `?id=1` and a marker are ignored,
  `/votes/1` is 404, and there is no SQL error.

A **clean project** (`webgoat-clean-20261115`, empty database) did not reproduce
the problem: 148 browser endpoints, 39 links opened, zero `id` findings, zero
`idor-swap` suggestions. That isolates the cause to stale project state rather
than the corrected recorder.

Scope of the gap:

- it is a data-lifecycle problem, not a target-specific detector bug;
- it affects any broad bridge that reads historical endpoint inputs without a
  scan/observation generation marker;
- a clean project is a valid workaround, but it is not a fix for an existing
  engagement;
- a future fix should mark/reconcile stale inputs (for example, scope the bridge
  to inputs observed in the current scan, or explicitly retire old inputs when
  the endpoint is re-observed). Do not silence the bridge without preserving
  that distinction.

Status: **known, documented, deliberately not patched here.**

## Remaining precision gaps after the 118 review (classified and fixed, 2026-11-15)

The post-fix set was **5 true, 20 false, 22 inconclusive**. The 20 false rows
split into two different defects; treating them as one class was the mistake:

| Family | Rows | Classification | General fix | Commit |
|---|---:|---|---|---|
| Login-form SQLmap | 11 | **wrong context** — a credential identity slot is not a data-bearing SQL parameter | removed the login credential-field SQLi branch; login-throttle remains | `2b8910d` |
| File upload | 4 | **correct context, weak discrimination** — the upload POST was accepted but the guessed fetch-back URL did not serve the marker; that is not a clean negative | accepted-write with no marker at the derived URL is now `inconclusive` and asks for the exact `fetch_url` | `5ce407c` |
| Forged feedback | 2 | **wrong context** — CSRF feedback forms do not expose the JSON `UserId`/`comment`/`rating` body | `forged-feedback` now requires an observed `json-document` body | `93ac300` |
| Opencode4 JSON/form confusion | 2 | **wrong context** — crypto encoding HTML forms are not JSON endpoints | same required `json-document` observation | `93ac300` |
| Open redirect | 1 | **wrong context** — a form field named `url` is stored data, not navigation; no redirect was observed | form bridge no longer queues redirects by field name; value-shape/Location bridge unchanged | `1c97264` |

The **11 second-order inconclusive** rows now have a real write path, not just
a suggestion: `second-order-injection-candidate` exposes `mode=write`, writes
one fresh random canary through the approved form, and reads every same-service
discovered endpoint for that exact canary. The write is behind the shared
mutation gate, an explicit confirmation, credential/token field refusal and a
one-POST/twenty-GET cap. Read mode is unchanged. Implementation commits:
`75809f9`, `5debb48`. **No live canary write was executed in this round**; the
new path is covered by offline transport tests only, so its live verdict is
still unmeasured.

**Post-fix rescan:** after refreshing the Kali runtime copy from the share, a
new clean project (`webgoat-rescan-20261115-v2`) produced **31** suggestions,
down from **47**; the removed 16 are exactly 11 login SQLmap, 2 forged-feedback,
2 opencode4 and 1 open redirect. The 4 real SQLmap rows, 11 login-throttle, 11
second-order, 4 file-upload and 1 CSRF row remain; no new false family
appeared.

**Live second-order:** one operator-approved manual canary write on the
non-sensitive CSRF review/feedback form stored
`udjat-so-manual-1794778121-5889d032` and a read-only GET of
`/WebGoat/csrf/review` returned it raw. That confirms storage, not script
execution; evidence is in `evidence/second-order-canary-2026-11-15.txt`.

Status: **the 20 false families are classified and fixed, and the rescan shows
the expected 16 removals with no new false family.** The second-order write
path has one manual storage confirmation; broader live validation remains
open. The 31-suggestion result is still not a clean queue.

## Phase 2 (same day): 31 → 22, second-order 11 → 2

The three remaining families were narrowed as general patterns:

- **login-throttle** still uses exactly three wrong attempts. `Retry-After` /
  `RateLimit-*` headers are recorded as indirect evidence, never as a
  confirmation; wall-clock timing is not a verdict. No additional attempts
  were made. (`56729bf`)
- **file-upload** requires a direct stored URL (operator, `Location`, JSON or
  a body URL with the exact filename) plus the marker and `text/html` before
  `confirmed`; otherwise it remains inconclusive. (`a5d2c06`)
- **second-order** now excludes auth/validation endpoints, security answers,
  progress/result fields and secret-bearing names, and requires a
  content-shaped field. The previous 10 rows are gone. (`f0dd7d6`, `86573ef`,
  `0103d42`)

A clean rescan (`webgoat-rescan-20261115-v5`) produced **22** suggestions:
11 throttle, 4 upload, 4 SQLmap, 2 second-order, 1 CSRF. The two remaining
second-order fields were exercised once each: `reviewText` confirmed storage
on `/WebGoat/csrf/review` (`udjat-so-41826ad2c30f`), `message` accepted but no
sink hit (inconclusive). Evidence:
`evidence/second-order-canary-2026-11-15-v5.txt`.

**Still open:** throttle and upload are intentionally inconclusive; `message`
is now classified as wrong context (the CSRF feedback controller discards the
map and stores only a session UUID); the clean scan is `partial` only because
the collector's parameter-coverage gate is 3 < 10. No push was performed.

The anonymous 302 pass is also explained by code: `WebSecurityConfig` permits
only nine static/registration/actuator matchers and applies
`.anyRequest().authenticated()`, so the csrf lesson controller is never
reached. A content-field census found no additional safe untested field; write
mode now stops on an explicit 2xx JSON failure envelope (`2102a02`).
