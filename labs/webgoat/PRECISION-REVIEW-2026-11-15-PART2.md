# Precision review, part 2 — 2026-11-15

Scope: the 26 unconfirmed suggestions from the clean WebGoat scan, addressed
as three general patterns (not WebGoat-specific fixes). No push was performed.

## Result in one line

The live queue went **47 → 31 → 22** suggestions. The second-order family went
**11 → 2**; both remaining rows are content fields, one confirmed storage and
one inconclusive. Login-throttle (11) and file-upload (4) remain deliberately
inconclusive, but both now have a written precondition and regression tests.

## 1. Login-throttle (11 rows, still inconclusive)

**Pattern change:** exactly three deliberately wrong logins remain the whole
sample. A `Retry-After` or `RateLimit-*` header on the login response is
recorded as indirect limiter evidence, together with numeric `remaining` when
present. It never upgrades the verdict: the header proves a limiter exists,
not that the credential check is covered or that its threshold was exhausted.
Wall-clock timing variance is explicitly not a verdict. Absence of a limiter
header after three attempts remains inconclusive, never "no throttling".

**Why not more attempts:** increasing the sample would conflict with the
non-aggressive testing rule and risks locking the disposable account. The
playbook now says the permanent inconclusive case out loud.

**Tests:** `tests/test_detection_probes.py` includes a three-attempt test and a
new header-evidence test proving the request count does not grow.

**Measured:** 11 suggestions remain. No live throttle run was performed this
round; each would still be three wrong logins, and the verdict would still be
inconclusive unless a signal appears.

**Commit:** `56729bf`.

## 2. File-upload (4 rows, precondition made explicit)

**Pattern change:** `confirmed` now requires one direct stored URL, named by
the response (`Location`, a JSON URL field, or a body URL containing the exact
filename) or supplied by the operator as `fetch_url`. That URL must return 200
with the marker intact and `text/html`. A guessed directory, a generic 200, or
a fetch-back without the marker is `inconclusive` and asks for the exact URL.
The evidence records `fetch_source=operator|location|json|body`.

**Tests:** `tests/test_a22_upload.py` pins the source label for location,
JSON and operator paths; accepted-write-without-marker remains inconclusive.

**Measured:** 4 suggestions remain. No live upload POST was performed this
round; running them would write files into the lab account, so the pattern is
documented and tested rather than exercised further.

**Commit:** `a5d2c06`.

## 3. Second-order (11 → 2 rows)

**Pattern changes, in order:**

1. Auth questions, recovery answers, OTP/MFA and secret-bearing names are not
   content sinks; they are refused.
2. Auth/validation endpoints (`verify-account`, `frontendValidation`,
   `FieldRestrictions`, login/reset/register) decide pass/fail, not store a
   record; they are excluded before a candidate is created.
3. Progress/result fields (`flag`, `successMessage`, `confirmFlagVal`,
   `number`) are excluded. Only content-shaped names (comment/message/review/
   bio/note/description/text/etc.) are considered.
4. `secretText` is caught as credential material even without a separator.
5. Write mode repeats the same gates before any POST, so an operator cannot
   bypass the bridge with a manually named dangerous field.

**Measured effect:** the previous 10 rows (`secQuestion0`, `secQuestion1`,
`shortInput`, `readOnlyInput`, `field1..field7`) are gone; the refreshed scan
found 10 new rows, of which 8 were lesson flags/result/progress and
`secretText`. The content allowlist leaves exactly two:

| Field | Form | Verdict |
|---|---|---|
| `reviewText` | `POST /WebGoat/csrf/review` | **confirmed storage** |
| `message` | `POST /WebGoat/csrf/feedback/message` | **inconclusive** |

**Live canaries (one effective POST per field):**

- `reviewText`: POST 200; 19 sinks checked, 1 raw hit on `/WebGoat/csrf/review`;
  canary `udjat-so-41826ad2c30f`; `raw=1; escaped=0`. This is storage, not
  script execution; the canary carried no markup.
- `message`: POST 200; 18 sinks checked, 2 gated/failed, no raw or escaped hit.
  The write was accepted but storage is unproven; do not call it a negative.

Evidence: `labs/webgoat/evidence/second-order-canary-2026-11-15-v5.txt`.

**Runner limitation (explicit):** the first runner pass omitted the session
name from `run_context`, so its POSTs returned 302 with `cookie=none`. That was
an anonymous control; the session-aware pass is the effective attempt. Total
traffic was therefore two POSTs per field, not one.

The 302 had **no application-side effect**, not merely "no canary seen": in
the running WebGoat 2025.3 artifact, `WebSecurityConfig` permits only nine
static/registration/actuator matchers and then applies
`.anyRequest().authenticated()`. `/csrf/review` and
`/csrf/feedback/message` are not in that permit list, so Spring Security
redirects an anonymous POST before the lesson controller runs. The controller
that inserts a review/feedback row is never reached. Code excerpt:
`labs/webgoat/evidence/webgoat-302-security-proof-2026-11-16.txt`. This is
code-level proof, not a database audit; no anonymous canary appeared in any
read-back.

**Residual state:** account `udjat781747` has one inert review with text
`udjat-so-41826ad2c30f`; there is no delete endpoint. No password, token, auth
answer, progress flag or credential value was changed.

**Commits:** `f0dd7d6` (auth/validation gate), `86573ef` (content allowlist),
`0103d42` (`secretText`), `2102a02` (application-rejection gate).

### Follow-up audit (2026-11-16)

**`message` is wrong context, not a storage inconclusive.** The endpoint
`/WebGoat/csrf/feedback/message` is `CSRFFeedback.completed`: a form-encoded
POST gets `200` with `lessonCompleted:false` and a JSON parse exception. The
controller parses a JSON map, checks the session cookie, `text/plain` content
type and a host/Referer condition, then stores only a random UUID under the
session key `csrf-feedback`; the map content (including `message`) is never
stored or rendered. A read-only sweep of the CSRF lesson, review, feedback,
start, welcome and lesson-info pages found only the reviewText canary; there
is no message rendering page. Evidence:
`evidence/second-order-message-audit-2026-11-16.txt`.

The write path now detects explicit 2xx JSON failure envelopes
(`success:false`, `lessonCompleted:false`, exception/failure feedback) and
stops before the sink GETs (`2102a02`). This turns a rejected write into a
precise "application rejected" result instead of a storage inconclusive.

**Content-field census:** after the gates, the only allowlisted POST fields in
the rescan are `subject` (select, not free text), `message` (wrong context),
`reviewText` (confirmed), three `successMessage` values (progress),
`secretText` (secret) and `signature` (auth/validation). There is no additional
safe content field left to test. `fullName` in the profile-upload form is in a
password/email/file context and was deliberately not selected.

### Other families in the 22

- **SQLmap (4):** three `query` rows have a repeatable quote/parser-error
  differential, and `column` has a server error; these are real leads, not a
  family to filter. The existing quote-measure precondition already suppresses
  a baseline echo and a transport-only signal, so no change was made.
- **CSRF (1):** `/WebGoat/SecurePasswords/assignment` is a password-only form
  with no token and no SameSite. The rule is precise for a state-changing
  form, but the action is credential-sensitive; it stays a suggestion with
  second confirmation and was **not executed**. Removing every password form
  would hide a real CSRF class, so the safer decision is to keep the pattern
  and leave the auth change to explicit operator review.
- **Dalfox:** zero dalfox rows in this rescan; the reflection gate remains the
  historical false-positive control. No new change was justified without a
  measured false row.

## Clean rescan

Runtime copy refreshed from the share before the measurement. Project
`webgoat-rescan-20261115-v5`, scan 1 (`partial`, 39 opened routes, 137
endpoints, 3 parameters, 219 captures). The "partial" label is the collector's
own parameter-coverage gate (3 < 10), the same limitation as the previous
rescan; it is not a login failure.

| Family | Before (v2) | After (v5) | Delta |
|---|---:|---:|---:|
| login-throttle | 11 | **11** | 0 |
| file-upload | 4 | **4** | 0 |
| SQLmap (3 real + `column`) | 4 | **4** | 0 |
| second-order | 11 | **2** | -9 |
| CSRF | 1 | **1** | 0 |
| **Total** | **31** | **22** | **-9** |

No new false family appeared. The four SQLmap rows are the three real
`query` parser-error leads plus `column`. The remaining 11 throttle and 4
upload rows are still evidence-only suggestions.

## Verification

- `tests.test_detection_probes`: 39 tests, OK.
- `tests.test_a22_upload`: 17 tests, OK.
- `tests.test_second_order_write` + `tests.test_endpoint_inputs`: 113 tests, OK.
- Full gate on Kali: **3319 tests in 1363.763s — OK (skipped=2)**, exit 0.
  The log is `/tmp/udjat-full-20261116b.log`; this was a full discover run, not
  a filtered set, after the application-rejection gate (`2102a02`).

## Limits / open items

- Login-throttle cannot be confirmed safely in three attempts; it is designed
  to stay inconclusive unless an explicit signal appears.
- File-upload remains inconclusive unless a direct stored URL is available.
- `message` is not a storage sink (wrong context); only `reviewText` is
  confirmed. The automation still calls its candidate row inconclusive until
  the endpoint is filtered by a future general storage precondition.
- The first no-session runner pass is recorded rather than hidden; it is extra
  traffic, though it stored nothing.
- No push: the branch is for review only.
