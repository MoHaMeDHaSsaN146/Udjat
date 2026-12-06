# Round closeout — browser_discovery to 22 suggestions

Date: 2026-11-16  
Target: PracticeD 2025.3 at `http://127.0.0.1:8080/PracticeD/`
Branch: `precision-review-2026-11-15`  
Scope: the whole precision round, from the first opt-in
`browser_discovery` crawl to the final `PracticeD-rescan-20261115-v5`
measurement. `main` is not part of this round and is untouched.

## One-line result

The queue moved **118 → 47 → 31 → 22** suggestions. The round confirmed **four
SQL injection surfaces** (`attack2`, `attack3`, `attack4`, and the `column`
parameter), **one CSRF surface** (`SecurePasswords/assignment`), and
**storage for `reviewText`**. The 15 remaining actionable rows are deliberately
inconclusive (11 login-throttle + 4 file-upload), and one row (`message`) is
wrong context, not a second-order storage sink. No RCE, no data extraction, no
destructive SQL, and no lesson solution was used.

## Funnel

| Stage | Measurement | Total | What changed |
|---|---|---:|---|
| Baseline | `PracticeD-clean-20261115`, clean `browser_discovery` scan | **118** | Raw queue: dalfox 64, SQLmap 18, login-throttle 15, second-order 11, file-upload 4, forged-feedback 2, opencode4 2, CSRF 1, open-redirect 1 |
| First fixes | `PracticeD-clean-20261115-fixed` | **47** | Removed 64 dalfox suggestions that had no observed raw reflection and 8 profile-upload/login suggestions; restored `column` as a SQLmap lead via the bound session |
| False-family cleanup | `PracticeD-rescan-20261115-v2` | **31** | Removed 11 login-SQLmap, 2 forged-feedback, 2 opencode4, 1 open-redirect; retained all 4 real SQLmap leads |
| Precision narrowing | `PracticeD-rescan-20261115-v5` | **22** | Second-order 11 → 2; SQLmap 4, login-throttle 11, file-upload 4 and CSRF 1 unchanged |

The first scan reported **4 strict true** suggestions out of 118 (3.4%);
`column` was emitted as a dalfox XSS suggestion but is a real SQLi, so the
real-lead count is **5/118** once its class is corrected. The 47-row scan
reported **5 true, 20 false, 22 inconclusive** (10.6% strict, 20% of the 25
decidable rows). These precision percentages are **not** carried forward to
the 22-row queue: the remaining rows are not a random sample, and most of them
are inconclusive by policy rather than false.

## Confirmed results

### SQL injection — four surfaces

- `/PracticeD/SqlInjection/attack2`, field `query` — a single quote produces a
  real SQL parser error; the benign query does not.
- `/PracticeD/SqlInjection/attack3`, field `query` — same reproducible parser
  error.
- `/PracticeD/SqlInjection/attack4`, field `query` — same reproducible parser
  error.
- `/PracticeD/SqlInjectionMitigations/servers?column=` — **ORDER BY injection**:
  `column=id desc` reverses the row order, and `column=id'` returns HTTP 500
  with `malformed string: ' in statement`. The authenticated quote probe is
  what exposes the error; the anonymous response was 200 and initially hid it.

The attack2/3/4 rows were finding ids **87/89/91** in the original review; the
`column` row was id **103** as a dalfox suggestion and **35** as a SQLmap lead
in the fixed rescan. These probes were read-only: no data was extracted and no
assignment was solved.

### CSRF — one surface

- `/PracticeD/SecurePasswords/assignment`, field `password`.
- A fresh `JSESSIONID` had `Path=/PracticeD; HttpOnly` and **no SameSite**; the
  form had no token. A POST with the placeholder `password=udjat` was accepted
  with HTTP 200. This is a structural CSRF lead, not a solved lesson and not a
  credential change.

Because the action is credential-sensitive, it stays a **suggestion with
second confirmation** and was not executed further. Removing every
password-only form would hide a real CSRF class.

### Second-order storage — confirmed for `reviewText`

- Endpoint/form: `/PracticeD/csrf/review`, field `reviewText`.
- The effective attempt stored `udjat-so-41826ad2c30f`; a read-only GET of the
  same page returned the exact value in the stored JSON.
- This proves **storage**, not execution: the canary carried no markup and no
  script was executed.
- Evidence: `labs/PracticeD/evidence/second-order-canary-2026-11-15-v5.txt`.

The earlier manual canary `udjat-so-manual-1794778121-5889d032` on
`/PracticeD/csrf/review` is also still present in the earlier disposable lab
account. Both accounts are disposable lab state; there is no review-delete
endpoint.

## Why second-order stopped at 2

This was a technical limit, not skipped work. Two independent conditions are
required, and the lab does not offer both on more than one safe field:

1. **A state-changing write is required.** Storage cannot be proven from a
   read-only response. The safety contract permits one operator-approved
   canary per content field and excludes auth answers, validation actions,
   progress/result flags and secret-bearing fields. The 11 original candidates
   were narrowed to 2 content-shaped fields; the other 9 were excluded by those
   gates, not ignored.
2. **A separate consuming sink must exist and render the same value.** Storing
   a canary is not enough. The only reachable sink in this rescan was the
   review page for `reviewText`. `message` is a CSRF challenge: its controller
   parses a JSON map, rejects the form-encoded body with
   `lessonCompleted:false`/`JsonParseException`, and stores only a random
   session UUID under `csrf-feedback`; the message is never stored or rendered.
   A read-only sweep of the CSRF lesson, review, feedback, start, welcome and
   lesson-info pages found only the reviewText canary.

The anonymous 302s are also explained at code level: PracticeD 2025.3's
`WebSecurityConfig` permits only nine static/registration/actuator matchers,
then applies `.anyRequest().authenticated()`. `/csrf/review` and
`/csrf/feedback/message` are not permitted, so Spring Security redirects
**before** the lesson controller and the anonymous POST has no application
effect. Proof:
`labs/PracticeD/evidence/PracticeD-302-security-proof-2026-11-16.txt`.

## Final 22-row classification

| Class | Rows | Detail |
|---|---:|---|
| Confirmed vulnerability finding | **5** | 4 SQLi (`attack2/3/4`, `column`) + 1 CSRF (`SecurePasswords/assignment`) |
| Confirmed storage | **1** | `reviewText` on `/PracticeD/csrf/review` |
| Inconclusive by design | **15** | 11 login-throttle + 4 file-upload |
| Wrong context | **1** | `message` on `/PracticeD/csrf/feedback/message` |
| **Total** | **22** | |

The automation still carries both second-order rows as candidates until a
future general storage precondition filters the feedback challenge; the manual
closeout above is the authoritative verdict.

## Documented limits

### Login-throttle — 11 rows, no verdict by design

Exactly three attempts per login form, no `Retry-After`/`RateLimit-*` signal,
no timing inference and no credential brute force. Three attempts cannot
distinguish "no limiter" from "threshold above three"; the rows stay
**inconclusive**. Limiter headers are recorded as indirect evidence but never
promote a verdict.

### File-upload — 4 rows, no confirmed stored HTML

`profile-upload` accepted a safe text upload with HTTP 200, but the returned
path fetched as 400 without a `text/html` marker; the other three returned 400
for missing/invalid multipart data. A direct stored URL plus marker and
`text/html` is required. No web shell or executable payload was uploaded, so
these stay **inconclusive**, not "clean" and not "vulnerable".

### Collector coverage

The 118- and 47-row runs are `partial` on the collector's parameter-coverage
gate (3 recorded parameters < 10) even though browser discovery opened 39
pages. The 22-row rescan v5 recorded 39 routes, 137 endpoints, 3 parameters and
219 captures. Counts describe the recorded surface, not complete PracticeD
coverage.

### Safety boundary

No RCE, no destructive SQL, no data extraction, no valid known credentials,
and no PracticeD-specific solver. Manual requests used placeholders; the only
real account writes were the two documented inert review canaries. The
`column` finding is read-only ORDER BY injection.

## Fixes and commits (whole round)

| Commit | Change |
|---|---|
| `29d0f99` | A form with a file input is not a login |
| `9803ce1` | Dalfox requires an observed raw reflection for the same endpoint+parameter |
| `0a014b6` | Quote probes carry the scan's host/scheme-bound session |
| `2b8910d` | Login credential fields are wrong context for SQLmap |
| `5ce407c` | Accepted upload + missing marker is inconclusive, not `not_found` |
| `93ac300` | Forged-feedback/opencode4 require a served JSON document |
| `1c97264` | A form field name alone is not open-redirect navigation evidence |
| `75809f9`, `5debb48` | Bounded second-order write path and hardening |
| `56729bf` | Login-throttle uses limiter headers without extra attempts |
| `a5d2c06` | Upload confirmation requires a direct stored URL |
| `f0dd7d6` | Auth/validation forms excluded from second-order canaries |
| `86573ef` | Second-order requires a content-shaped field |
| `0103d42` | Camel-case secret fields excluded |
| `a64b68d` | 302 proof: unauth POST cannot reach the lesson controller |
| `2102a02` | Stop before sink GETs on an explicit 2xx JSON failure envelope |
| `28526b5`, `0a8b1ca` | Final proof/audit and full-suite documentation |

## Verification

- Focused second-order write tests after `2102a02`: **14 OK**.
- Full discover run on Kali after `2102a02`:
  **3319 tests in 1363.763s — OK (skipped=2)**, exit 0,
  log `/tmp/udjat-full-20261116b.log`.
- `scripts/update_docs.py --check`: **Documentation is current**.
- No test was run on Windows; all execution was on Kali.
- `main` was not checked out and was not modified. Push is limited to
  `precision-review-2026-11-15`.

## Final state

The round is closed for review. The result is a smaller, honestly classified
queue plus six confirmed surfaces (five vulnerability findings and one storage
proof), not a claim that the remaining 15 rows are clean. The next useful work
would need a safe way to test throttling beyond three attempts, a direct
uploaded-file sink, or a general second-order storage precondition; none of
those is invented here.
