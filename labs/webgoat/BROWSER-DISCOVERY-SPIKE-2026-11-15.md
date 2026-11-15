# Browser discovery spike — final summary (2026-11-15)

Status: **closed for operator review; not merged into the default pipeline.**

## Scope

The spike added an opt-in, managed-browser discovery path for SPA targets:

1. `RequestRecorder` — records same-origin XHR/fetch request shapes, methods,
   query names, JSON/form body names, and identifier-shaped path segments.
   Query values are removed before storage; no cookies, tokens, or secret
   values are retained.
2. `DiscoveryNavigator` — reads same-origin fragment anchors from the DOM,
   clicks them, waits for a settle window, and re-reads the DOM for newly
   exposed routes. No lesson name, application route, or target is embedded in
   the strategy.
3. `browser_discovery` — an explicit opt-in collector (`OPT_IN_DEPS`, outside
   `DEFAULT_ORDER`) that binds the saved operator session, runs the navigator,
   persists endpoints through `add_endpoint`, persists input names through
   `replace_endpoint_inputs`, and emits `discovered_param` findings.
4. Generic AUTHZ bridge — identifier-shaped inputs queue `idor-swap`;
   boolean-gate names queue `boolean-param-access`. Both reuse the existing
   approval/prefill surface; no new execution path was added to the scanner.

Commits in this spike:

| Commit | Change |
|---|---|
| `8de741e` | bounded same-origin request recorder |
| `e36523c` | DOM fragment navigation strategy |
| `32ed73b` | opt-in collector, DB persistence, AUTHZ prefill bridge |
| `2dd7298` | read-only DOM form census diagnostic |
| `ac009e0` | one-shot placeholder login probe (experimental) |

No push was performed.

## Live WebGoat measurement

Run: `webgoat-2025-3`, scan 4, authenticated session `webgoat-udjatlab`.

| Measure | Result |
|---|---:|
| DOM links opened | **39** |
| Recorded XHR/fetch requests | **119** |
| Endpoint shapes | **119** |
| GET / POST | **118 / 1** |
| Endpoints with at least one parameter | **5** |
| Total parameter pairs | **6** |
| Distinct parameter names | **4** |
| Named surfaces present | **4/4** (IDOR, SQLi, XSS, JWT) |
| `idor-swap` prefill | **2 matches; url + param present in both** |
| `boolean-param-access` prefill | **0 matches** |

The only POST was `JWT/refresh/login`, an application-issued login/refresh
request; there were **zero assignment submissions**. The stop rule was applied:
`endpoint_params=6 < 10`, and also `endpoints_with_param=5 < 25` and
`param_pairs=6 < 40`. No attempt was made to widen navigation or repair the
target numbers.

## Phase A — DOM form census (read-only)

The same stored session and cookie material were used. One IDOR lesson URL was
opened directly; no click, fill, or submit occurred. The guard allowed GET/HEAD
only.

- final URL: `/WebGoat/IDOR.lesson`, HTTP 200, `readyState=complete`
- total `<form>` elements: **2**
- visible forms: **1**
- visible form: action `/WebGoat/IDOR/login`, method `post`,
  fields `username` (text), `password` (password), `submit` (submit)
- XHR/fetch: 0
- POST: 0
- console/page errors: 0

The visible login form is the IDOR lesson's own login step, not a global login
gate. The page did not redirect to the global login page, so this did not
demonstrate a session-management failure. The hidden second form was not
included in the visible-field census.

## Phase B — one placeholder login submit (review result)

This was a single, explicitly approved experiment:

- same session/cookie as the crawler;
- one login-shaped form only;
- `username` and `password` filled with `udjat-probe-1`, never `tom/cat` or any
  real credential;
- exactly one POST allowed, to the selected form action; all other POSTs were
  blocked by the guard;
- no click, fill, or submit after the one submit.

Result:

| Measure | Result |
|---|---:|
| selected form | `/WebGoat/IDOR/login` (POST) |
| POST attempts allowed | **1** |
| POST status | **200** |
| additional/off-target POSTs blocked | **0** |
| XHR/fetch after submit | **0** |
| console errors | **0** |
| final URL | `/WebGoat/IDOR/login` |
| forms after submit | **0** |
| anchors after submit | **0** |

The placeholder submit was sent, but it did not establish a valid lesson
session and did not expose an assignment form or assignment XHR. No retry,
alternate values, or second submit was attempted.

## What the spike proved

- A target-agnostic managed-browser layer can discover endpoints and their
  request input shapes on a real SPA without hard-coded lesson names or paths.
- The recorder is not biased against POST: it correctly recorded the
  application-issued login POST and its body names. The absence of assignment
  submissions is therefore meaningful, not a filter artefact.
- The generic identifier/boolean bridge can attach the existing assisted
  `idor-swap` and `boolean-param-access` checks to discovered inputs and
  prefill `url` and `param` without new traffic.

## Ceiling

- Lessons that expose a simple interaction (a click or ordinary form action)
  without requiring a hidden, lesson-specific value can be covered later using
  the same narrow, explicitly approved interaction pattern.
- Lessons whose progression depends on known credentials or other semantic
  knowledge that exists only outside the page (for example, a fixed lab
  credential) cannot be discovered automatically by generic interaction. This
  is a **theoretical autonomy limit**, not a defect in the discovery design.
  Guessing credentials, spraying, or embedding lesson knowledge would be a
  different and unsafe feature.
- The observed `.lesson.lesson` request shapes and the missing
  `lessoninfo`/`lessonoverview` calls in the crawl remain a routing/rendering
  question. The direct IDOR census showed a rendered page, so the crawl path
  and the direct-load path are not equivalent; this needs a separate read-only
  investigation before any broader interaction feature.

## Recommendation

- Keep `browser_discovery` as an **experimental opt-in**; do not add it to
  `DEFAULT_ORDER`.
- Do **not** merge the generic submit probe into `browser_discovery`. It
  remains a separate, high-risk, per-case spike requiring explicit approval.
- The current discovery collector has **no submit path**. It does allow the
  application's own POSTs to be observed and recorded (for example, a refresh
  login); it does not initiate a POST itself. If a stricter GET-only network
  guard is required, that is a separate, explicit decision.
- The existing assisted checks remain suggest-and-approve only; no automatic
  execution was added.

## Commands actually run

- Unit suites for recorder, navigation, collector, and AUTHZ bridge:
  **27 tests, OK**.
- Live WebGoat browser discovery run: measured above.
- Phase A census: read-only, one URL, zero POST.
- Phase B probe: one POST, zero follow-up interaction.
- No full regression suite, matrix, `test_target_map`, or `scan_liveness` run
  after the stop condition; those remain outstanding for a later,
  separately approved step.
