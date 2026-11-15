# 118 browser-discovery suggestions — manual precision review

Date: 2026-11-15
Target: WebGoat 2025.3, `http://127.0.0.1:8080/WebGoat/`
Project: `webgoat-clean-20261115`, scan 1
Fixed re-scan: `webgoat-clean-20261115-fixed`, scan 2

**خلاصة الرحلة:** من 118 اقتراحًا خامًا، 4 فقط كانوا صح (3.4%)؛ بعد 3 إصلاحات جذرية في منطق الفحص نزلنا إلى 47 اقتراحًا بدقة 10.6%–20%. الباقي — وsecond-order خصوصًا — محتاج تحسينات إضافية في جولة لاحقة، موثقة في `DETECTOR-GAPS-2026-11-15.md`.

## Standard

A suggestion is **true** only when a human confirms that the named parameter on
the named endpoint has the vulnerability class the suggestion asks about. A
login form, a 200 response, a JSON parser error caused by a malformed field,
or an endpoint that merely exists is not confirmation.

Three other outcomes are recorded separately:

- **false** — the suggested class was tested and is absent, or the request is
  structurally not what the playbook claims (a profile write queued as a
  login, a crypto encoding form queued as a JSON endpoint);
- **inconclusive** — the class cannot be decided without a write, a valid
  account, or a much larger throttle sample; this is not a pass and not a
  failure;
- **other** — the suggestion's class is wrong but the same surface carries a
  different, real vulnerability (the `column` case).

No valid WebGoat credentials, no actual RCE, no destructive SQL, and no
target-specific lesson-solving code were used. All credentials submitted were
placeholders (`udjat`, `udjat-user`). The one CSRF POST sent
`password=udjat` to the form and did not submit a lesson solution.

## Original 118 suggestions

| Family | Count | True | False | Inconclusive | Other |
|---|---:|---:|---:|---:|---:|
| `dalfox-xss-probe` | 64 | 0 | 63 | 0 | 1 (`column`) |
| `sqlmap-injection-probe` | 18 | 3 | 15 | 0 | 0 |
| `login-throttle-probe` | 15 | 0 | 4 | 11 | 0 |
| `second-order-injection-candidate` | 11 | 0 | 0 | 11 | 0 |
| `file-upload-probe` | 4 | 0 | 4 | 0 | 0 |
| `forged-feedback` | 2 | 0 | 2 | 0 | 0 |
| `opencode4-json-accepts-form` | 2 | 0 | 2 | 0 | 0 |
| `csrf-detection-methodology-state-changing-endpoint-with-no-a` | 1 | 1 | 0 | 0 | 0 |
| `open-redirect-probe` | 1 | 0 | 1 | 0 | 0 |
| **Total** | **118** | **4** | **91** | **22** | **1** |

Strict precision as emitted:

- **4 / 118 = 3.4%** true;
- **4 / 96 = 4.2%** of the 96 suggestions that have a true/false answer;
- if `column` is accepted as a real SQLi lead rather than scored as a bad XSS
  suggestion: **5 / 118 = 4.2%**, and **5 / 96 = 5.2%**.

The 22 inconclusive rows are 11 login-throttle forms and 11 second-order
storage fields. Keeping them out of both numerator and denominator is the only
fair way to state a precision; counting them as false would make the tool look
worse than the evidence supports, and counting them as true would be
dishonest.

## Evidence by family

### `dalfox-xss-probe` — 0/64 true

Every suggestion was driven through the form/parameter bridge with a unique
placeholder marker. For each endpoint/parameter, the response was checked for
the marker in raw HTML, not for the marker inside escaped JSON or a JSON error
trace. No response contained a raw reflection of the submitted value. The
64 results are in `/tmp/udjat_dalfox.json`; the one exception in the class
sense is finding 103 (`column`), which is a SQLi and is counted under **other**.

The bridge had queued dalfox from the input **type** (`text`), not from an
observed reflection. That was the cause of the 64 false suggestions.

### `sqlmap-injection-probe` — 3/18 true

True: **87**, **89**, **91** on `/WebGoat/SqlInjection/attack2`,
`/attack3`, `/attack4`, parameter `query`. A single quote produced a real SQL
parser error in the response (`Syntax error ...`), while the benign query did
not. These are read-only probes; no data was extracted and no assignment was
solved.

False: **17, 20, 40, 49, 51, 56, 58, 66, 68, 83, 96** (11 login credential
fields; placeholder login produced normal application answers, no SQL error)
and **75, 77, 79, 81** (4 profile-upload forms; the field is `fullName`, not a
credential and not a query sink).

### `login-throttle-probe` — 0 true, 11 inconclusive, 4 false

The 11 real login surfaces are **16, 19, 39, 48, 50, 55, 57, 65, 67, 82, 95**.
Three placeholder attempts each returned HTTP 200 and no throttle marker.
Three attempts are not a throttle test: the playbook has no confirmed verdict
by design, so these stay **inconclusive**.

The four false rows are **74, 76, 78, 80**: profile-upload, profile-upload-fix,
profile-upload-remove-user-input and zip-slip. Each carries a `fullName`
identity-looking field, a password field and a file input; none is a login.

### `second-order-injection-candidate` — 11 inconclusive

**107–117**. Proving these needs a canary written by the operator and a
separate consuming page; the tool correctly does not write the canary itself.
No write was performed, so no verdict is claimed.

### `file-upload-probe` — 0/4 true

**69** (`profile-upload`) accepted a safe text upload with HTTP 200, but the
returned path was fetched as 400 with no `text/html` marker. **70, 71, 73**
returned 400 (missing/invalid multipart part). No upload was fetched back as
HTML, so none is a confirmed file-upload issue.

### `forged-feedback` — 0/2 true

**1, 2** (`/WebGoat/csrf/feedback/message`, `/WebGoat/csrf/feedback`). The
forms do not contain `UserId`, `comment` or `rating`; they are CSRF feedback
forms, not the JSON feedback endpoint the playbook expects. Repeating the form
payload does not test the suggested class.

### `opencode4-json-accepts-form` — 0/2 true

**3, 4** (`/WebGoat/crypto/encoding/basic-auth`,
`/WebGoat/crypto/encoding/xor`). These are crypto encoding forms, not JSON
endpoints. The 200 answers to form fields are the lesson UI, not evidence of
JSON/form confusion.

### CSRF — 1/1 true

**47** (`POST /WebGoat/SecurePasswords/assignment`, field `password`). A fresh
`JSESSIONID` had `Path=/WebGoat; HttpOnly` and no `SameSite`; the form had no
token field; a POST with `password=udjat` was accepted with HTTP 200. This is
a structural CSRF lead and was not turned into a lesson solution.

### Open redirect — 0/1 true

**11** (`/WebGoat/IDOR/profile/alt-path`, field `url`). A GET with a
placeholder `url` returned 200 JSON, no `Location` header, and no
`example.org`; there is no redirect evidence.

### `column` — other, not XSS

Finding **103** on
`/WebGoat/SqlInjectionMitigations/servers?column=` was emitted as a dalfox XSS
suggestion. It is **not** XSS, but it is a real read-only SQL injection:

- `?column=id desc` reverses the row order (the injected `desc` reaches the
  `ORDER BY`);
- `?column=id'` gives HTTP 500 with `malformed string: ' in statement`;
- the authenticated quote probe also returns 500 with `column=...'`; the
  anonymous probe returns 200, which is why the gate initially hid it.

No data was extracted; this is an `ORDER BY` injection.

## Fixes made from the review

All three are general; none contains a WebGoat route, lesson name or parameter
name.

### 1. Dalfox requires observed raw reflection

`_reflection_slots()` reads the scan's `reflected_input_raw` findings and
returns `(endpoint_id, parameter)` pairs. `_bridge_form_inputs()` now queues
`dalfox-xss-probe` only for a matching pair. `reflected_input_escaped` is
excluded because it is a negative for XSS; POST reflection records are
excluded because they list every submitted field, not the reflected one.

Effect: **64/64 dalfox suggestions removed** from the clean re-scan.

### 2. A form with a file input is not a login

`_login_forms()` now skips any form whose fields include `type=file`. The
profile-upload forms were matching the broad `fullName` identity regex and
were being sent to both `login-throttle-probe` and the login branch of
`sqlmap-injection-probe`.

Effect: all **8** profile-upload/login suggestions removed (4 throttle + 4
SQLmap), while the 11 real login forms remain.

### 3. Quote probes carry the scan's bound session

`_quote_probe()` now asks `sessions.headers_for()` for the active session and
passes those host/scheme-bound headers to both the initial GET and same-host
redirect hops. This is what turns the `column` quote into the authenticated
500 instead of the anonymous 200 that concealed the SQL error. The session is
never borrowed for a different host.

Effect: the re-scan emits SQLmap **35** for `column` with a 500 quote signal,
so the real SQLi is not lost when the false dalfox suggestion is removed.

## Regression tests

- `tests/test_endpoint_inputs.py`
  - `test_profile_upload_form_with_password_is_not_a_login`
  - `ReflectionGateTests` (no reflection → no dalfox; raw reflection for the
    same parameter → dalfox; escaped reflection does not admit it)
- `tests/test_quote_reject_gate.py`
  - `test_quote_probe_carries_the_bound_session`

Targeted run on Kali:
`python3 -m pytest -q tests/test_quote_reject_gate.py tests/test_endpoint_inputs.py`
→ **109 passed**.

Full suite on Kali: **3292 passed, 1 skipped, 3 warnings, 283 subtests** in
1552.30s. That run included the profile-login and reflection-gate tests; the
final quote-session hunk was added afterwards and is covered by the targeted
109-test run above.

## Post-fix clean re-scan

A seeded project (`webgoat-clean-20261115-fixed`) was scanned with the same
`browser_discovery` collector and `clean` session. Browser discovery opened
39 pages and persisted 133 endpoints; the run is `partial` because it recorded
3 parameters, below the collector's 10-parameter coverage gate.

| Family | Before | After |
|---|---:|---:|
| dalfox | 64 | **0** |
| SQLmap | 18 | **15** (11 login + 3 real SQLi + `column`) |
| login-throttle | 15 | **11** (real login forms only) |
| second-order | 11 | 11 |
| file-upload | 4 | 4 |
| forged-feedback | 2 | 2 |
| opencode4 | 2 | 2 |
| CSRF | 1 | 1 |
| open redirect | 1 | 1 |
| **Total** | **118** | **47** |

Post-fix verdicts:

- **true: 5** — SQLmap 30/31/32 (attack2/3/4), SQLmap 35 (`column`), CSRF 47;
- **false: 20** — 11 SQLmap login forms, 4 file-upload, 2 forged-feedback,
  2 opencode4, 1 open redirect;
- **inconclusive: 22** — 11 login-throttle + 11 second-order;
- **other: 0** — the `column` class mismatch is gone.

Post-fix strict precision: **5 / 47 = 10.6%**; among the 25 decidable rows,
**5 / 25 = 20%**. This is a precision measurement of a smaller, cleaner queue,
not a claim that the remaining 20 false suggestions are acceptable. The
remaining known false families are documented above and were not changed in
this round because they need endpoint-shape evidence, not another name gate.

The post-fix scan did not repeat the two old errors: zero dalfox and zero
profile-upload-as-login suggestions. It did preserve the real SQLi (`column`)
with a new, evidence-backed SQLmap suggestion.

## Limits

- 22 rows remain inconclusive by design: no canary was stored, and no
  credential brute force was performed.
- The post-fix run is `partial` on the collector's parameter-coverage gate
  (3 < 10) even though it opened the same 39 pages. The counts are for the
  recorded surface, not a claim of complete coverage.
- No RCE, no destructive SQL, no valid known credentials, and no custom
  WebGoat solver. The manual requests used placeholders only.
- The `column` finding is a read-only `ORDER BY` SQLi; no extraction was
  attempted.

## Follow-up round: second-order write path and the 20 false families

This section is the next review pass, not a rewrite of the measurements above.
No new live scan was run; the classification uses the already-reviewed 47-row
set from the clean WebGoat crawl.

### Second-order detector

The old read-only check made the 11 storage rows permanently inconclusive:
it could read a sink but could not place the value it was looking for. The
check now has two explicit modes:

- **read** — unchanged operator-supplied page + marker;
- **write** — one approved POST places a fresh random canary in the suggested
  storage field, then read-only GETs look for that exact value on every
  same-scheme/host/port endpoint the same discovery recorded (or an explicit
  `sinks` list, capped at 20). The write target is read first, so the page the
  form lives on cannot be dropped by the cap. Static files and logout/delete
  paths are excluded.

Safety properties: `mode` is required with no default (so `auto_checks` cannot
invent it), write mode requires `confirm`, the POST passes through
`app.mutation`, password/secret/token/CSRF field names are refused before any
request, and no exploit payload, deletion, credential change or sink-URL
canary is used. A raw hit is `confirmed`; an escaped-only hit is `not_found`;
an absent hit is `inconclusive` because the value may persist somewhere the
inventory did not reach.

### The 20 false rows

| Family | Rows | Kind | Fix |
|---|---:|---|---|
| Login-form SQLmap | 11 | wrong context | no SQLi suggestion for login credential fields |
| File upload | 4 | correct context, weak verdict | missing marker at the guessed fetch URL is `inconclusive`, not `not_found` |
| Forged feedback | 2 | wrong context | requires a served `json-document` body |
| Opencode4 | 2 | wrong context | same JSON-document precondition |
| Open redirect | 1 | wrong context | field name alone no longer queues; URL-value/Location bridge remains |

Every fix has its own commit and a regression test. The second-order work did
not execute a live canary write; that remains the honest limit of this round.

### Clean post-fix rescan (new project, 2026-11-15)

The runtime copy on Kali was refreshed from the share first; the first rescan
was discarded because `/home/kali/udjat-run` still held the old code. The
measurement below is from the refreshed tree, project
`webgoat-rescan-20261115-v2`, scan 1 (`partial`, 39 pages, 130 recorded
requests, 130 endpoints, 3 parameters).

| Family | Before | After | Delta |
|---|---:|---:|---:|
| login-form SQLmap | 11 | **0** | -11 |
| forged-feedback | 2 | **0** | -2 |
| opencode4 | 2 | **0** | -2 |
| open redirect | 1 | **0** | -1 |
| SQLmap real SQLi (`attack2/3/4`, `column`) | 4 | **4** | 0 |
| login-throttle | 11 | **11** | 0 |
| second-order | 11 | **11** | 0 |
| file-upload | 4 | **4** | 0 |
| CSRF | 1 | **1** | 0 |
| **Total** | **47** | **31** | **-16** |

No new false family appeared. The 4 retained SQLmap rows are the three real
`query` parser-error leads plus `column`; the 11 second-order rows remain
evidence-only suggestions until an operator runs the approved write path.

### One manual canary write (approved follow-up)

The operator explicitly approved one manual attempt on a non-sensitive
comment/feedback form. On the CSRF review form, one POST stored
`udjat-so-manual-1794778121-5889d032`; one read-only GET of
`/WebGoat/csrf/review` returned that exact string in the stored JSON. This is
**storage confirmed**, not script execution (the canary carried no markup).
Exact request/response evidence: `evidence/second-order-canary-2026-11-15.txt`.

**Residual state (explicit):** the WebGoat lab account `udjat777773` now has
**one extra inert review** at `/WebGoat/csrf/review`, text
`udjat-so-manual-1794778121-5889d032`, created by this approved canary test.
There is no review-delete endpoint, so it was intentionally left in place. It
is a lab-state change, not a vulnerability or a credential/auth change; any
later reviewer of this environment must expect that row.

### Verification

Kali targeted rerun of the affected suites: **175 tests, OK**. The first full
gate stopped on a stale `curriculum/CURRICULUM_INDEX.md`; after rebuilding it,
the full gate is **3311 tests in 1402.735s — OK (skipped=1)**. Generated docs
are current. No push was performed during the measurement; the reviewed
branch is pushed only after this report.
