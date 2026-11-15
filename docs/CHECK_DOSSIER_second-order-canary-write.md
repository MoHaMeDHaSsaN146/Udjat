MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `second-order-injection-candidate` (write mode)

Classification: **critical**
Reason: `requires_second_confirmation` — the check writes a canary into a
real account/profile field, and the effect outlives the request.

Category: `INPVAL`
Draft/YAML: `playbooks/second-order-injection-candidate.yaml`
Scope line: the WebGoat 2025.3 lab on `http://127.0.0.1:8080/WebGoat/` only,
using project `webgoat-clean-20261115` and a disposable lab account. Do not run
this against a shared or production account.

Context: the 11 second-order candidates from the clean crawl were storage
fields discovered in WebGoat forms. The tool did not write during that scan.
This dossier validates the new write path on the same lab; it does not claim
the sink is vulnerable before the operator runs it.

## 1. What would be sent

Use the exact storage URL and field from one approved suggestion's `raw_json`
(the route and field are discovery output, not invented here). Generate one
inert canary locally, for example:

```bash
CANARY="udjat-so-manual-$(date +%s)"
```

Negative control — same POST without the canary, to prove the form accepts a
normal value and to capture any CSRF field:

```bash
curl -i -sS --max-time 10 -X POST '<STORAGE_POST_URL>' \
  -H 'Cookie: <LAB_SESSION_COOKIE>' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode '<FIELD>=udjat-baseline-value' \
  --data-urlencode '<OTHER_FIELD>=<CURRENT_VALUE>'
```

The canary write — exactly one request:

```bash
curl -i -sS --max-time 10 -X POST '<STORAGE_POST_URL>' \
  -H 'Cookie: <LAB_SESSION_COOKIE>' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "<FIELD>=$CANARY" \
  --data-urlencode '<OTHER_FIELD>=<CURRENT_VALUE>'
```

Then one read-only GET for each sink (the tool tries up to 20; do not add the
canary to the URL):

```bash
curl -i -sS --max-time 10 '<SINK_URL>' \
  -H 'Cookie: <LAB_SESSION_COOKIE>'
```

If run through Udjat after this review, the equivalent inputs are:
`mode=write`, `url=<STORAGE_POST_URL>`, `field=<FIELD>`,
`fields={"<OTHER_FIELD>":"<CURRENT_VALUE>"}`, `sinks=<SINK_URL>` (optional),
`format=form`, `confirm=on`, and the bound lab session. `mode` is required;
there is no default and no `auto_checks` path.

## 2. Expected result if the target is weak

- The POST answers 2xx (or a normal 3xx redirect) and the account page still
  loads; the write must be accepted, not silently rejected.
- At least one sink returns 2xx whose body contains the exact `CANARY` string
  **raw**, not `CANARY` HTML-escaped.
- The tool records `confirmed` only for a raw hit; the evidence names the sink
  paths and `raw=N; escaped=M`.
- The finding is storage, not script execution: the value is inert, and no
  exploit payload is sent.

## 3. Distinguishing a false positive

- A sink that returns 401/403, a login page, or a generic 200 without the
  canary is **gated/failed**, not a hit.
- An escaped-only hit is `not_found`: the sink encodes the value.
- The canary must be absent from the sink URL. A reflection caused by the
  request URL is not storage.
- If the POST is redirected to a login page, the write likely did not happen;
  do not count the redirect as acceptance.
- If the value is visible only in the POST response, that is the write echo,
  not second-order storage. Re-read a different page from the same discovery.
- Stop after one POST and the 20-GET cap; a negative is inconclusive, not a
  reason to try more fields.

## 4. Limits and warnings

- Side effects: one field in the disposable lab account is changed to an inert
  canary; the value may persist until the account is reset.
- Use only the isolated WebGoat lab and a throwaway account. Never a real
  account, shared target, or production profile.
- The tool refuses password, secret, token, CSRF and API-key field names before
  sending anything; do not bypass that refusal manually.
- Request budget: **1 POST + at most 20 GETs**; the tool reads the write target
  first, then same-service endpoints from the same discovery.
- Cleanup: restore the field's previous value with the same form, or reset the
  disposable lab account. Do not delete the account as part of this test.
- No exploit payload, no deletion, no credential change, no RCE.

## 5. Raw evidence to keep

- Full request line, status and relevant headers for the POST and each sink.
- The exact canary value and the sink path where it appeared raw/escaped.
- Response-body excerpt around the canary with cookies redacted.
- UTC timestamp, target, project name and operator authorization reference.
- The request count and confirmation that no follow-up exploitation ran.

## 6. Reviewer sign-off (human)

- [ ] Request matches the stated scope and budget.
- [ ] Weak-vs-false-positive distinction is testable from one response pair.
- [ ] Side effects and cleanup are explicit.
- [ ] No auto-run path exists for this check in code or UI.

Operator notes:

```
<free text>
```