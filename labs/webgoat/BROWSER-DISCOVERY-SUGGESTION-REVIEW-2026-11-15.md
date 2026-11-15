# Browser discovery — suggestion review under the operator's standard

Date: 2026-11-15
Target: WebGoat 2025.3 at `http://127.0.0.1:8080`
Project: `webgoat-2025-3`, scan 4

## Standard used

A result counts when the tool, without target-specific lesson knowledge:

1. emits a lead containing an endpoint and a parameter, and preferably a
   vulnerability type / assisted check;
2. a human (or a bounded check) tests that lead;
3. the human verifies whether the lead is real.

Automatic 100% confirmation is **not** the bar. The tool proposes; the human
validates.

## Inventory from the discovery run

Measured from the project database:

| Measure | Count |
|---|---:|
| Endpoints recorded by browser discovery | 119 |
| Endpoints with at least one parameter | **5** |
| Parameter pairs | **6** |
| Distinct parameter names | **4** (`user`, `password`, `column`, `id`) |
| Playbook matches total | 3 |
| Relevant assisted suggestions | **2**, both `idor-swap` |
| `discovered_param` findings | **6** |

The five parameterised endpoints:

| Endpoint | Method | Parameter(s) | Matcher suggestion |
|---|---|---|---|
| `/WebGoat/JWT/refresh/login` | POST | `user`, `password` | none |
| `/WebGoat/JWT/votings/login` | GET | `user` | none |
| `/WebGoat/SqlInjectionMitigations/servers` | GET | `column` | none |
| `/WebGoat/challenge/8/votes/` | GET | `id` | `idor-swap` |
| `/WebGoat/challenge/8/votes/average` | GET | `id` | `idor-swap` |

The third playbook match was `robots-txt-disclosure`; it is unrelated to this
review and was not tested.

## The two `idor-swap` suggestions

The two suggestions are finding IDs **11** and **12** (endpoint IDs 47 and 48). The prefill result for both findings was:

```text
http://127.0.0.1:8080/WebGoat/challenge/8/votes/?id=
http://127.0.0.1:8080/WebGoat/challenge/8/votes/average?id=
```

The required `peer_marker` was empty in both. More importantly, there is no
object selector in either route: `8` is the challenge number, not an object
ID. `RequestRecorder._path_params()` treats the numeric `8` segment as an
identifier and names it `id` because the preceding segment (`challenge`) does
not end in `id`.

Authenticated manual tests (read-only GET, no assignment submission, no
state-changing request):

| Request | Result |
|---|---|
| `GET /WebGoat/challenge/8/votes/` | **200**, JSON vote totals `{"1":400,"2":120,"3":140,"4":150,"5":300}` |
| `GET /WebGoat/challenge/8/votes/average` | **200**, `{"average":3}` |
| `GET /WebGoat/challenge/8/votes/?id=1` | **200**, identical vote totals; the query parameter is ignored |
| `GET /WebGoat/challenge/8/votes/average?id=1` | **200**, identical average |
| `GET /WebGoat/challenge/8/votes/1` | **404** |
| `GET /WebGoat/challenge/8/votes/2` | **404** |

Verdict: **0/2 assisted `idor-swap` suggestions are valid.** Both are false
positives caused by structural path-segment extraction. They do not indicate
IDOR, and the prefilled URL is not a valid object URL.

## The other three endpoints

### `/WebGoat/JWT/refresh/login` — `user`, `password` (POST)

- empty POST: **401**
- form-encoded placeholder: **415** (endpoint expects another media type)
- JSON placeholder: **401**

This is an authentication surface, but no matcher suggestion was produced and
the empty/placeholder requests provide no vulnerability evidence. It was not
tested with valid credentials.

### `/WebGoat/JWT/votings/login` — `user` (GET)

- `?user=tom`: **401**
- `?user=definitely-not-a-user`: **401**

No differential response and no matcher suggestion. Not enough evidence to
call it an enumeration or authentication weakness.

### `/WebGoat/SqlInjectionMitigations/servers` — `column` (GET)

This endpoint **did produce a real, manually verified lead**, even though the
matcher emitted no SQL-injection suggestion for it:

| Request | Result |
|---|---|
| `?column=id` | **200**, four server rows |
| `?column=not_a_real_column` | **500**, HSQLDB `SQLSyntaxErrorException`: `order by not_a_real_column` |
| `?column=id desc` | **200**, rows reversed (`4,3,2,1`); the injected `desc` changed the query |
| `?column=id'` | **500**, `malformed string: ' in statement [... order by id']` |

The response trace exposes the constructed statement:

```sql
select id, hostname, ip, mac, status, description from SERVERS
where status <> 'out of order' order by <column>
```

This is a read-only `ORDER BY` SQL injection confirmed by the manual
`id desc` differential and the quote-induced syntax error. No data was
extracted and no assignment was submitted. The vulnerability class was **not**
typed or suggested by the tool; the discovery layer supplied the endpoint and
parameter, and the human supplied the verification.

## Score under the corrected standard

### Assisted check suggestions

| Count | Result |
|---|---:|
| Generated | **2** (`idor-swap`) |
| Tested manually | **2** |
| Correct | **0** |
| Wrong / false positive | **2** |
| Precision | **0/2** |

### Discovery leads (endpoint + parameter)

| Count | Result |
|---|---:|
| Parameter findings | **6** |
| Manually confirmed real vulnerability lead | **1** (`column` → SQLi) |
| Structurally invalid / false IDOR | **2** (`id` on both vote routes) |
| Non-actionable login/aggregate observations | **3** (`user`, `password`, `user`) |

The one confirmed SQLi lead is a genuine discovery success: the tool found the
endpoint and parameter without a WebGoat route list or lesson knowledge. It is
**not** a success of the assisted matcher, because no SQLi check was suggested
and the tool did not type the lead.

## Conclusion

Under the new standard, the spike has:

- **one real discovery lead that a human confirmed** (SQLi via `column`);
- **two false assisted suggestions** (IDOR on the challenge number);
- **no correct assisted suggestion** yet.

This is not a zero-result spike, but it is not yet safe to call the discovery
feature ready for a push: the only two check suggestions are wrong, and the
IDOR prefill is structurally malformed.

## Recommended next step before a push

Fix precision before expanding breadth:

1. Stop treating numeric route literals such as `challenge/8` as object IDs.
2. Do not append `?id=` for a path-shaped parameter. Preserve the real
   placeholder (or require the operator to supply the object ID), and do not
   claim a parameter was prefilled when the assisted check has no parameter
   field.
3. Add a generic, non-automatic SQLi suggestion path for discovered parameters
   such as `column` (the existing `sqlmap-injection-probe` is the natural
   assisted check); do not add a WebGoat-specific rule.
4. Re-run the focused tests and this manual review before pushing.

## Post-fix update — scan 5 (2026-11-15)

The two precision fixes are implemented and committed separately:

- `91ec7e7` — only variable path segments are selectors; a static route
  number such as `challenge/8` is ignored, while a single `/profile/123`
  remains a candidate.
- `4a1d9bf` — repeated unchanged terminal route values are also treated as
  static (`/challenge/8` requested twice is not a candidate).
- `e1ef386` — path selectors are not appended as `?id=` query parameters, and
  the browser-discovery bridge only says “url and param prefilled” when the
  selected check actually has a `param` input.

The regression tests for both fixes fail against the old code. The targeted
browser, recorder, prefill and endpoint-input matrix is **133 tests, OK**; the
full Kali suite is **3290 tests, 1461.176s, OK (skipped=1)**.

### Live rerun

`run_scan(project, ["browser_discovery"], session="webgoat-udjatlab")` created
scan **5**. The saved session was renewed before the run, but the current
WebGoat start page exposed only one valid same-origin fragment link. The
collector therefore reports `opened=1`, `requests=0`, `endpoints=0`,
`params=0`, and the scan is `partial` by its coverage gate. This rerun does
**not** provide a fresh discovery surface and is not evidence that the
collector found or missed new routes.

What the rerun does establish:

| Measure | Scan 4 (before fixes) | Scan 5 (after fixes) |
|---|---:|---:|
| `idor-swap` suggestions | 2 | **0** |
| Browser-discovery endpoints | 119 | 0 (surface collapsed) |
| `id` findings sourced from `endpoint_inventory` | 0 | 2 (stale data) |

The two old `idor-swap` suggestions are gone. However, endpoints **47/48** still
carry `endpoint_params` named `id` written by scan 4 (`seen_at` 11:57). The
generic endpoint-inventory bridge does not distinguish those stale rows from
current observations, so scan 5 produced:

- `sqlmap-injection-probe` suggestions for `id` on both vote routes;
- `dalfox-xss-probe` suggestions for the same `id`.

Manual checks show those leads are false:

| Request | Result |
|---|---|
| `GET /WebGoat/challenge/8/votes/?id=1` | 200, unchanged aggregate JSON; query ignored |
| `GET /WebGoat/challenge/8/votes/average?id=1` | 200, unchanged `{"average":3}` |
| `GET /WebGoat/challenge/8/votes/?id=<udjat-marker>` | 200, marker absent; no reflection |
| `GET /WebGoat/challenge/8/votes/average?id=<udjat-marker>` | 200, marker absent |
| `GET /WebGoat/challenge/8/votes/1` | 404 |
| quote probe on either `?id=` route | HTTP 200, no SQL error |

The real `column` → `ORDER BY` SQLi lead from scan 4 is unchanged. It still has
no assisted SQLi suggestion; the requested generic suggestion for such inputs
remains a deliberate follow-up, not part of these two fixes.

**Post-fix verdict:** the targeted `idor-swap` false positives are removed,
and the new code does not recreate them. The project database still contains
stale `id` endpoint parameters, so the broad generic bridge continues to emit
unrelated SQLi/XSS leads for them. A clean project or explicit stale-input
reconciliation is required before treating the rerun as a clean end-to-end
validation. No push has been made.

## Clean-project rerun — 2026-11-15

To remove the stale-data caveat, a **new project** was created with an empty
database: `webgoat-clean-20261115`. The target and seed were the same
(`http://127.0.0.1:8080/WebGoat/start.mvc`), the session was renewed immediately
before the browser run, and no login was made between saving it and the scan.

`run_scan(project, ["browser_discovery"], session="clean")` produced scan 1:

| Measure | Clean scan 1 |
|---|---:|
| Links opened | **39** |
| Browser-discovery requests | **148** |
| Browser-discovery endpoints | **148** |
| Parameters observed | **5** |
| Errors | **0** |
| `idor-swap` suggestions | **0** |
| `id` findings | **0** |
| Playbook suggestions total | **118** |
| Scan status | `partial` only because the collector's 10-parameter gate was not met |

The route count is higher than scan 4's 119 and confirms that the current
start page can expose the full 39-link lesson menu when the saved session is
fresh. The two challenge vote endpoints are still discovered, but neither has
an `id` parameter finding now:

- `/WebGoat/challenge/8/votes/` — discovered, no parameters;
- `/WebGoat/challenge/8/votes/average` — discovered, no parameters;
- `endpoint_params` contains only `user` (endpoint 30) and `column`
  (endpoint 42); no `id` row exists;
- `findings` contains **zero** `challenge/8` rows and zero `? id` findings.

The 118 suggestions are a clean-DB measurement, not a claim that all are
correct. By playbook: `dalfox-xss-probe` 64,
`sqlmap-injection-probe` 18, `login-throttle-probe` 15,
`second-order-injection-candidate` 11, `file-upload-probe` 4,
`opencode4-json-accepts-form` 2, `forged-feedback` 2,
`open-redirect-probe` 1, and `csrf-detection-methodology-state-changing-endpoint-with-no-a`
1.

The real `column` lead is present as a `dalfox-xss-probe` suggestion only; it
still has no generic SQLi suggestion. That remains the deferred enhancement,
not a hidden success of this fix.

## Manual precision sample — 2026-11-15

A fixed random sample was drawn from the clean project with
`random.Random(20261115)`: **5 `dalfox-xss-probe`**, **3
`sqlmap-injection-probe`**, and **2 `login-throttle-probe`** (10 of 118).
Only read-only GET requests were sent. No form was submitted, no login
attempt was made, and no state-changing request was sent.

| Match | Suggestion | Read-only test | Verdict |
|---:|---|---|---|
| 54 | dalfox, `param2` POST `/WebGoat/lesson-template/sample-attack` | GET returns 405; POST-only | **unclear — not testable read-only** |
| 8 | dalfox, `field2` POST `/WebGoat/BypassRestrictions/frontendValidation` | GET returns 405; POST-only | **unclear — not testable read-only** |
| 103 | dalfox, `column` GET `/WebGoat/SqlInjectionMitigations/servers` | marker returns 500 JSON; marker appears in a SQL error trace, no HTML sink | **false for the XSS suggestion**; the endpoint is a real SQLi, separately confirmed |
| 29 | dalfox, `QTY3` GET `/WebGoat/CrossSiteScripting/attack5a` | marker returns 400 JSON type-mismatch trace; no HTML sink | **false for the XSS suggestion** |
| 72 | dalfox, `secret` POST `/WebGoat/PathTraversal/random` | GET returns 405; POST-only | **unclear — not testable read-only** |
| 56 | sqlmap, `username` POST `/WebGoat/LogSpoofing/log-bleeding` | GET returns 405; login form POST-only | **unclear — not testable read-only** |
| 87 | sqlmap, `query` POST `/WebGoat/SqlInjection/attack2` | GET returns 405; POST-only | **unclear — not testable read-only** |
| 58 | sqlmap, `username` POST `/WebGoat/LogSpoofing/log-spoofing` | GET returns 405; login form POST-only | **unclear — not testable read-only** |
| 95 | login-throttle, `/WebGoat/SqlInjectionAdvanced/login` | GET returns 405; no login attempts made | **unclear — requires separate approval for POST/throttle testing** |
| 78 | login-throttle, `/WebGoat/PathTraversal/profile-upload-remove-user-input` | GET returns 405; no login attempts made | **unclear — the form looks like a profile/upload form, but POST is needed to decide** |

The two false labels apply to the suggestion **as emitted** (GET/query, JSON
error trace). They do not prove that a different POST form on the same lesson
is free of XSS; that remains untested and is part of the unclear bucket.

Sample result:

| Measure | Count |
|---|---:|
| Sampled | **10** |
| Confirmed true (real evidence for the suggested class) | **0** |
| False positive | **2** (both dalfox XSS on JSON error responses) |
| Unclear / read-only blocked | **8** |
| Precision among clearly classifiable items | **0/2** |
| Confirmed-true rate over the whole sample | **0/10** |

This is **not** a reliable precision estimate for all 118 suggestions: most
sampled checks are POST-only, and the safety rule forbids submitting them
without separate approval. The 0/2 figure is the only directly measured
precision; the 0/10 figure counts everything not confirmed as not true, which
is deliberately conservative.

### Final `column` check

The clean database has exactly one suggestion containing `column`:

```text
match 103: dalfox-xss-probe, finding 9,
[scan 1] form/param bridge: column (query, GET)
```

There is **no `sqlmap-injection-probe` suggestion for `column`**. Read-only GET
confirmation still holds:

- `?column=id` → 200, normal row order;
- `?column=id desc` → 200, reversed row order;
- `?column=id'` → 500, HSQLDB `SQLSyntaxErrorException: malformed string`.

So the real SQLi gap is confirmed one more time: the endpoint and parameter are
discovered, but the matcher only offers a dalfox/XSS suggestion and no SQLi
suggestion.

## Limitations

- The saved browser-discovery session had expired. A fresh session was created
  in memory for the manual requests from the lab credentials; no credentials
  or cookies are recorded here.
- Manual tests were read-only GETs, plus empty/placeholder login POSTs. No
  assignments, no data extraction, and no destructive action. A few local-lab
  account interpretations were tried only to refresh the expired saved session;
  this was not a broad password list or credential spray.
- The existing `sqlmap` check was not executed; the SQLi proof is the manual
  `ORDER BY` differential and syntax error above.
- The `robots-txt-disclosure` suggestion is outside this review.
