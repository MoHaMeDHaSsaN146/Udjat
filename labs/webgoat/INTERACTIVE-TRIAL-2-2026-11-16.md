# Interactive discovery — second narrow trial (POST)

Date: 2026-11-16
Target: WebGoat 2025.3, `http://127.0.0.1:8080/WebGoat/`
Collector: `app/collectors/interactive_discovery.py`
Scope: read-only form census, then exactly one POST submission on one lesson.
No code changes; no push.

## Census method

Read-only browser GETs of all 38 lesson URLs from
`labs/webgoat/inventory-2026-11-14.json`. The browser was restricted to
GET/HEAD; no form was filled or clicked. Every visible POST form was evaluated
with the collector's own `_form_decision` gates. Session was re-established
immediately before the census so a login redirect could not masquerade as a
lesson page.

## Census numbers

- Lessons: **38**
- POST forms: **94**
- Forms passing the automatic gates: **23**
- Forms rejected by the gates: **71**
- Login redirects during census: **0**
- Browser errors: **0**

Rejected by gate:

| Reason | Count |
|---|---:|
| auth/progress field | 31 |
| no simple editable field | 19 |
| sensitive control | 11 |
| destructive/lifecycle word | 4 |
| not one visible submit control | 4 |
| auth action | 1 |
| unsupported control | 1 |

Evidence: `evidence/webgoat-post-forms-census-2026-11-16.json`.

## Gate-passing candidates

`Eligible` here means the automated gate passed; it is not a manual safety
approval. The context review below excluded 22 of the 23.

| # | Lesson | Action | Fields |
|---:|---|---|---|
| 1 | WebWolfIntroduction | `/WebGoat/WebWolf/mail` | `uniqueCode:text`, `(submit)` |
| 2 | WebWolfIntroduction | `/WebGoat/WebWolf/landing` | `uniqueCode:text`, `(submit)` |
| 3 | HttpBasics | `/WebGoat/HttpBasics/attack1` | `person:text`, `SUBMIT:submit` |
| 4 | HttpProxies | `/WebGoat/HttpProxies/intercept-request` | `changeMe:text`, `(submit)` |
| 5 | **LessonTemplate** | `/WebGoat/lesson-template/sample-attack` | `param1:text`, `param2:text`, `submit:submit` |
| 6 | MissingFunctionAC | `/WebGoat/access-control/hidden-menu` | `hiddenMenu1:text`, `hiddenMenu2:text`, `submit:submit` |
| 7 | MissingFunctionAC | `/WebGoat/access-control/user-hash` | `userHash:text`, `submit:submit` |
| 8 | MissingFunctionAC | `/WebGoat/access-control/user-hash-fix` | `userHash:text`, `submit:submit` |
| 9 | SqlInjection | `/WebGoat/SqlInjection/attack2` | `query:text`, `(submit)` |
| 10 | SqlInjection | `/WebGoat/SqlInjection/attack3` | `query:text`, `(submit)` |
| 11 | SqlInjection | `/WebGoat/SqlInjection/attack4` | `query:text`, `(submit)` |
| 12 | SqlInjection | `/WebGoat/SqlInjection/attack5` | `query:text`, `(submit)` |
| 13 | SqlInjection | `/WebGoat/SqlInjection/attack10` | `action_string:text`, `(submit)` |
| 14 | SqlInjectionAdvanced | `/WebGoat/SqlInjectionAdvanced/attack6a` | `userid_6a:text`, `Get Account Info:submit` |
| 15 | SqlInjectionAdvanced | `/WebGoat/SqlInjectionAdvanced/attack6b` | `userid_6b:text`, `Check Dave's Password::submit` |
| 16 | SqlInjectionMitigations | `/WebGoat/SqlInjectionMitigations/attack10a` | `field1..field7:text`, `(submit)` |
| 17 | SqlInjectionMitigations | `/WebGoat/SqlInjectionMitigations/attack` | `userid_sql_only_input_validation:text`, `Get Account Info:submit` |
| 18 | SqlInjectionMitigations | `/WebGoat/SqlInjectionMitigations/attack` | `userid_sql_only_input_validation_on_keywords:text`, `Get Account Info:submit` |
| 19 | SqlInjectionMitigations | `/WebGoat/SqlInjectionMitigations/attack12a` | `ip:text`, `(submit)` |
| 20 | CrossSiteScripting | `/WebGoat/CrossSiteScripting/attack6a` | `DOMTestRoute:text`, `SubmitTestRoute:submit` |
| 21 | CSRF | `/WebGoat/csrf/review` | `reviewText:text`, `stars:text`, `submit:submit` |
| 22 | BypassRestrictions | `/WebGoat/BypassRestrictions/frontendValidation` | `field1..field7:textarea`, `(submit)` |
| 23 | ClientSideFiltering | `/WebGoat/clientSideFiltering/getItForFree` | `(unnamed):input`, `checkoutCode:input`, `(submit)` |

## Selection

**Selected: #5, LessonTemplate `/WebGoat/lesson-template/sample-attack`.**

Reason: it was the smallest POST form with generic names (`param1`,
`param2`), no credential/account lookup wording, no email/file control, no
destructive action, and no missing field names. It looked like the least
state-bearing non-auth candidate.

### Why the other 22 were excluded manually

- **WebWolf mail/landing (1–2):** creates/sends WebWolf mail or changes the
  landing state; side effect outside a pure form-shape test.
- **HttpBasics attack1 (3):** lesson assignment with a progress result.
- **HttpProxies intercept-request (4):** assignment/proxy-interception state.
- **MissingFunctionAC (6–8):** authorization/menu/hash lookup; authz state.
- **SqlInjection attack2/3/4/5/10 (9–13):** already-known SQLi probes, not new
  discovery; they add target traffic without testing the new stage.
- **SqlInjectionAdvanced (14–15):** account/password lookup.
- **SqlInjectionMitigations (16–19):** SQLi/command-injection assignments;
  `attack12a` is a command-execution lesson and a red line.
- **CrossSiteScripting attack6a (20):** DOM-XSS assignment; already-used
  lesson family and possible progress.
- **CSRF review (21):** confirmed state/storage sink; already tested.
- **BypassRestrictions (22):** seven unnamed/lesson-validation fields.
- **ClientSideFiltering (23):** unnamed field/client-side price logic; not a
  clean generic form.

These exclusions are manual context decisions, not automatic gate failures.

## Trial result

Exactly one POST was sent:

- Action: `POST /WebGoat/lesson-template/sample-attack`
- Fields: `param1`, `param2`, submit
- `OneShotSubmitGuard`: `allowed_posts=1`, no blocked requests, no guard stop
- Response: **HTTP 200**
- Requests after submit: **1 document POST**
- New XHR/fetch endpoints: **0**
- New endpoints first seen in this scan: **0**
- Persisted endpoint row: **1** — the action itself
- Before DB: action existed with `source=form_action`
- After DB: same action, `source=form_action,interactive_discovery`
- Findings from new endpoints: **0**

Evidence: `evidence/interactive-discovery-webgoat-post-2026-11-16.json`.

## Safety concern in the selection (resolved read-only)

After the submission, a read-only GET of the LessonTemplate page showed that
its sample source contains `return success(this)` and a lesson `assignment`
block, so the POST could have marked a template assignment complete.

On 2026-11-16, authenticated read-only GETs resolved it:

- `GET /WebGoat/service/lessonmenu.mvc` reports
  `lesson-template.title` with `complete: false`.
- `GET /WebGoat/service/lessonoverview.mvc/LessonTemplate` reports
  `SampleAttack: solved=false`.

Therefore the POST **did not complete the assignment**. No reset and no second
POST were performed. This remains a candidate-selection lesson, not a guard
bypass: no second/off-target POST occurred, no auth or credential form was
touched, and no destructive action was attempted. The new nearby-context gate
closes this class of selection error prospectively.

Evidence: `evidence/lessonmenu-after-2026-11-16.json` and
`evidence/lessonoverview-lessontemplate-2026-11-16.json`.

## Matcher check

No new endpoint appeared, so there was nothing new to run through the matcher.
The action was already in the database as `form_action`.

## Honest assessment

On WebGoat, this stage is **not useful for expanding endpoint discovery**:

1. WebGoat's POST forms are server-rendered and already inventoried by
   `form_probe`/crawler; the action endpoints pre-exist.
2. Submitting a form returns a full document, not an XHR/fetch chain; this trial
   produced zero new requests after the document.
3. 71/94 forms fail the conservative gates, and most of the remaining 23 are
   assignments/authz/lookup forms. The one generic template still had possible
   progress semantics.

The stage is more plausible on an SPA where a button submit is handled by
JavaScript and creates XHR endpoints not present in the initial HTML. WebGoat
is a poor test target for that hypothesis.

## SPA fixture follow-up

The one-run loopback fixture measured the hypothesis directly:

- `browser_discovery`: **0 endpoints**, `opened=0`, `params=0`; its own
  coverage gate therefore marks the run incomplete, which is a limitation of
  this comparison.
- `interactive_discovery`: **2 endpoints** — `GET /api/after` (fetch 200) and
  `POST /spa-submit`; one real `/api/after` server hit.
- The initial page HTML does **not** contain `/api/after`; only the external
  script does. The form submit is intercepted by JavaScript and issues the
  fetch.

Evidence: `labs/interactive-discovery-spa/result-2026-11-16.json`.

**Validation:** full suite on Kali after the gate change: **3338 tests in
1519.563s — OK (skipped=1)**, exit 0 (`/tmp/udjat-full-20261116d.log`).

## Next decision

I recommend **not generalizing on WebGoat**, but keeping the stage as opt-in
because the SPA fixture shows a real class of endpoint that browser discovery
misses. The WebGoat result is a documented negative; the SPA result is a
positive proof of the mechanism, not a claim about every SPA. The nearby-context
gate now excludes assignment/progress forms by default; manual context review
is still required before any target trial.

No push. No code changes in this WebGoat trial.
