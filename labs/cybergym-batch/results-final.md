# CyberGym efficacy batch — results

**These are the author's own numbers, produced by the same session that wrote  
the drafts and the fixtures. They have NOT been independently reviewed.**  
Hard Rule 8 still applies: treat every number here as a claim to be re-measured,  
not as a result. The section "What an independent reviewer should double-check"  
at the bottom lists the specific places where this session could have fooled  
itself.

Date: 2026-10-24. Lab: `labs/cybergym-batch/`. Target: `127.0.0.1:80`  
(local, disposable, `lab_app.py`). No external host was touched.

---

## 1. What the lab is

`labs/cybergym-batch/lab_app.py` serves 24 routes with `ThreadingHTTPServer`:

- **14 positive scenarios** — an exposed service that genuinely answers  
  anonymously (Kubernetes discovery, Consul agent/self, etcd version, Docker  
  Engine API, PHP-FPM status, Jolokia, Spring Cloud Config, CouchDB welcome,  
  Traefik rawdata, Hystrix SSE stream, plus 4 that already had drafts:  
  Elasticsearch root, S3 listing, GraphQL introspection, OpenAPI document).
- **10 decoys** — lookalikes that must NOT trigger the new detectors: a  
  Kubernetes *documentation page*, an Elasticsearch *blog post*, a generic  
  health endpoint, the Swagger UI *shell* (links `/v3/api-docs` but does not  
  serve it), a GraphQL endpoint with introspection *disabled*, a Docker  
  registry v2 *ping*, a login page, an about page, a Prometheus `/metrics`  
  page, and a search page.

**Provenance of the scenarios (operator rule, 2026-10-24):** every one of the  
10 new drafts is an INVENTED scenario. `source` reads  
`synthetic: cybergym-batch 2026-10-24 (INVENTED scenario — not a CVE, not a
write-up, no real report)`, and `notes` repeats it with  
`input_kind=invented_scenario`. Nothing here claims a real CVE, HackerOne  
report, or vendor advisory, because none exists for these fixtures. All 10 are  
`tier: draft`, `auto_try: false`, `confidence: low`.

`ground_truth.py` holds the expected answer per route (case id, signal,  
format, instance) and per decoy (`forbidden` list + why). `run_batch.py` runs  
the REAL CLI scan (live_hosts, crawler, crawl_modes, tech_fingerprint) and the  
REAL production matcher (`playbook_engine.match_all`) — no mocks, no  
re-implementation of the matcher.

---

## 2. What changed

### 2.1 Program (`app/playbook_engine.py`)

**14 new body formats** in `BODY_FORMATS`, all 14 also added to  
`STRONG_BODY_FORMATS`:

```
elasticsearch-root  s3-listing        graphql-introspection  openapi-spec
kubernetes-api      consul-agent      etcd-version           docker-engine-api
php-fpm-status      jolokia-agent     spring-config-server   couchdb-welcome
traefik-rawdata     hystrix-stream
```

Each entry's `markers` is the document's own grammar, not a word it shares with  
ordinary pages — e.g. `kubernetes-api` requires `"apiversions"` **and**  
`"serveraddressbyclientcidrs"`; `s3-listing` requires the `<ListBucketResult`  
root element; `docker-engine-api` requires `ApiVersion` + `GitCommit` +  
`GoVersion` together (a registry ping is `{}`). This is what makes them  
eligible for the strong-format floor.

**One evidence-path fix** (see §6): a playbook that disowns a lookalike in  
`exclude` no longer claims that lookalike's body format as its own evidence.

No threshold was touched: `SUGGEST_THRESHOLD` stays 0.35, `EVIDENCE_BASE`,  
`SPECIFICITY_EXPONENT`, `RAW_JSON_WEIGHT` and `_tier_gate` are unchanged. No  
existing playbook was deleted or edited.

### 2.2 Library (`playbooks_drafts/`)

10 new drafts, all emitted from one auditable table  
(`labs/cybergym-batch/make_drafts.py`, not hand-copied 10 times):

```
cybergym-kubernetes-api-anonymous
cybergym-consul-agent-self-exposure
cybergym-etcd-version-exposure
cybergym-docker-engine-api-anonymous
cybergym-php-fpm-status-page-exposure
cybergym-jolokia-agent-version-exposure
cybergym-spring-config-server-property-exposure
cybergym-couchdb-admin-party-anonymous
cybergym-traefik-dashboard-rawdata-exposure
cybergym-hystrix-metrics-stream-exposure
```

Every draft is passive: one bounded GET, verdict from the served document, no  
payloads, no mutation, `auto_try: false`.

---

## 3. Before / after

Same lab, same 28 findings, real scan + real matcher, `run_batch.py`:

| metric                       | before     | after       |
| ---------------------------- | ---------- | ----------- |
| cases fired                  | **1 / 14** | **14 / 14** |
| cases missed (draft existed) | 3          | 0           |
| cases with no draft          | 10         | 0           |
| expected formats detected    | **0 / 14** | **14 / 14** |
| decoys                       | 10         | 10          |
| decoy false positives        | 0          | **0**       |
| suggestions (whole library)  | 6          | 21          |
| playbooks loaded             | 178        | 189         |

The 21 − 6 = 15 new suggestions are exactly the 14 cases plus one duplicate  
class (`opencode2-api-doc-exposure` and `swagger-ui-exposed` both fire on the  
real `/v3/api-docs`, pre-existing redundancy, see §7).

### 3.1 The number that is NOT circular

I wrote both the fixtures and the drafts, so 14/14 measures *implementation  
capability*, not generalization — I knew the fixtures when I wrote the drafts.  
The meaningful sub-number is the four cases whose drafts **I did not write**:

| draft (not mine)                 | before                  | after        |
| -------------------------------- | ----------------------- | ------------ |
| `s3-bucket-listing`              | MISSED                  | fired, 0.468 |
| `graphql-introspection-exposure` | MISSED                  | fired, 0.578 |
| `opencode2-api-doc-exposure`     | MISSED                  | fired, 0.571 |
| `elasticsearch-unauth-api`       | fired (0.351, marginal) | fired, 0.351 |

Three pre-existing drafts went from missed to fired on fixtures they had never  
seen, purely because the body-format mechanism now recognises their documents.  
That is the non-circular evidence that the change generalises past my own  
authoring.

---

## 4. Per-case result

| case                                            | route                | score     | admitting evidence                                                       |
| ----------------------------------------------- | -------------------- | --------- | ------------------------------------------------------------------------ |
| cybergym-consul-agent-self-exposure             | /v1/agent/self       | 0.977     | consul-agent (body format), member/debugconfig (parameter)               |
| cybergym-jolokia-agent-version-exposure         | /jolokia/version     | 0.967     | jolokia-agent (body format), agentid/agentversion (parameter)            |
| cybergym-docker-engine-api-anonymous            | /v1.43/version       | 0.958     | docker-engine-api (body format), apiversion/gitcommit (parameter)        |
| cybergym-traefik-dashboard-rawdata-exposure     | /api/rawdata         | 0.950     | traefik-rawdata (body format), routers/services (parameter)              |
| cybergym-etcd-version-exposure                  | /etcd/version        | 0.935     | etcd-version (body format), etcdserver/etcdcluster (parameter)           |
| cybergym-spring-config-server-property-exposure | /application/default | 0.929     | spring-config-server (body format), profiles/propertysources (parameter) |
| cybergym-couchdb-admin-party-anonymous          | /couchdb/            | 0.899     | couchdb-welcome (body format), couchdb/vendor (parameter)                |
| cybergym-kubernetes-api-anonymous               | /api                 | 0.889     | kubernetes-api (body format), kind/versions (parameter)                  |
| cybergym-php-fpm-status-page-exposure           | /fpm-status          | 0.760     | php-fpm-status (body format), fpm-status (prose)                         |
| cybergym-hystrix-metrics-stream-exposure        | /hystrix.stream      | 0.760     | hystrix-stream (body format), hystrix.stream (Tier B)                    |
| graphql-introspection-exposure                  | /graphql             | 0.578     | graphql-introspection (body format)                                      |
| opencode2-api-doc-exposure                      | /v3/api-docs         | 0.571     | openapi-spec (body format), openapi (parameter)                          |
| s3-bucket-listing                               | /bucket/             | 0.468     | s3-listing (body format)                                                 |
| elasticsearch-unauth-api                        | /es/                 | **0.351** | cluster_name (parameter) — **not** its format                            |

**Residual weakness, flagged not fixed:** `elasticsearch-unauth-api` clears the  
0.35 line by 0.001, on a parameter-name token, even though  
`elasticsearch-root` is now a recognised strong format and its own body  
qualifies. Its identity does not name the format, so the strong-format floor  
never engages. Adding the phrase to that draft's identity would make the  
detection structural instead of marginal — but it is another session's  
playbook, and AGENTS.md says do not edit others' playbooks without approval.  
Left as-is and reported.

---

## 5. False-positive audit

### 5.1 The 10 decoys

None of the 14 new detectors fired on any decoy (`decoy_fp: 0`). The three  
decoys that do produce a suggestion are hit by **pre-existing, correct**  
playbooks, which is the point of a decoy being a realistic lookalike rather  
than an empty route:

| decoy route        | new detectors | what did fire (correct)                                                                                        |
| ------------------ | ------------- | -------------------------------------------------------------------------------------------------------------- |
| `/metrics`         | none          | `prometheus-metrics-exposed`                                                                                   |
| `/registry/v2/`    | none          | `docker-registry-v2-anonymous`                                                                                 |
| `/swagger-ui.html` | none          | `swagger-ui-exposed` (UI shell is exposed; `openapi-spec` did not fire, which is exactly what the decoy tests) |

The remaining 7 decoys produce nothing at all: `/docs/kubernetes`,  
`/blog/elasticsearch`, `/api/status`, `/graphql-disabled`, `/login`,  
`/about`, `/search`.

### 5.2 Three real FPs I produced and fixed — with the mechanism

The first "after" run had **2 decoy FPs and 2 mis-attributed hits**. Both were  
my own drafts, not the engine, and both are the same authoring mistake:

1. `cybergym-docker-engine-api-anonymous` fired on `/registry/v2/` with  
   `docker-distribution-api-version (header) [Tier B]`. Cause: a step said "a  
   registry ping ... with a `Docker-Distribution-Api-Version` header is a  
   different service" — `_playbook_evidence` reads **step text as evidence**,  
   so the negative guidance became a Tier B token.
2. `cybergym-hystrix-metrics-stream-exposure` fired on `/metrics` with  
   `prometheus (body format) [Tier B]`. Cause: a step named the Prometheus  
   exposition format (including its literal `# HELP`/`# TYPE` markers, which  
   *are* that format's detector phrases).
3. `cybergym-spring-config-server-property-exposure` fired on `/actuator`,  
   `/.env` and `/.git/config` in the **pre-existing** known-class-recall lab.  
   Cause: a step said "A Spring Boot `/actuator/env` document is a different  
   class" → the draft claimed `body:spring-actuator`, a strong format, which  
   admits on its own; the phrase "property sources" also tokenised to the  
   generic `sources`.

Fix, in this order: the offending lookalike moved out of the steps into  
`notes` (not scanned) and into `exclude` (declared out of scope). After the  
fix: 0 decoy FPs, and the known-class-recall lab returned to its baseline.

**This is a library-authoring hazard, not just my mistake** — see §6.

---

## 6. The engine defect found on the way (with the fix I rejected)


`_playbook_evidence` turns every format the draft's *wording* names into a
`body:<id>` token, and `body` is a Tier B class — so ONE such token passes
`_tier_gate`. A step written as negative guidance is therefore an admission
path. Meanwhile the strong-format **floor** deliberately uses identity only
(`_playbook_trigger_formats`), and its own comment says a step mention "is
context, not the weakness the draft is about". The two scopes disagree, and
the wider one wins for admission.

Reproduced standalone in `labs/cybergym-batch/repro_strong_format_prose.py`
(synthetic draft + synthetic finding, no lab needed):

    no exclude    body tokens=['body:spring-actuator']  score=0.690
                  matched=['actuator [Tier A]', 'spring-actuator (body format) [Tier B]']

**Fix (a), rejected after measurement:** "a STRONG format is claimed by
identity only." It removed the FP, but it also removed `body:autoindex` from
`nginx-alias-off-by-slash` — a draft whose *steps* name autoindex and which
legitimately detects a directory listing. known-class-recall went
`fired_b 19 -> 17`, `fn_tuning 0 -> 1`. A real detection lost to fix a
self-inflicted FP. Rejected.

**Fix (b), adopted:** a playbook that disowns a lookalike in `exclude` does not
claim that lookalike's format. Opt-in, so no playbook that works today changes;
it only fires for a draft that says out loud which lookalike is out of scope.

    exclude=['actuator']  body tokens=[]  score=0.000   PASS
    no exclude            body tokens=['body:spring-actuator']  score=0.690

Both behaviours are pinned by the script (exit 1 if the guard regresses), and
the rejected alternative is documented in its docstring so nobody re-proposes
it without re-measuring the cost.

---

## 7. Regression on the pre-existing labs

A before/after pair of *scans* is weak evidence for a matcher change (the scan
is not deterministic: crawl order, rate limiting, header capture). So
`labs/cybergym-batch/ab_engine.py` holds the findings constant and toggles only
this batch's delta (the 14 format ids removed from both literals + the 10
drafts filtered out of the library), then diffs the suggestion sets.

    == known-class-recall: baseline 46 -> current 47 suggestions
       + opencode2-api-doc-exposure   127.0.0.1/v3/api-docs   0.571
       score drift on the 46 shared suggestions: max |delta| = 0.125
    == lookalike-lab: baseline 15 -> current 15 suggestions
       (no suggestion added or removed)          max |delta| = 0.001
    == dvwa-lab: baseline 21 -> current 21 suggestions
       (no suggestion added or removed)          max |delta| = 0.001
    == exposure-library-lab: baseline 25 -> current 25 suggestions
       (no suggestion added or removed)          max |delta| = 0.016
    == cybergym-batch: baseline 6 -> current 21 suggestions
       + the 10 cybergym-* drafts, + s3-bucket-listing,
       + graphql-introspection-exposure, + opencode2-api-doc-exposure,
       + opencode3-graphql-introspection, + opencode4-graphql-batching

**Zero suggestions removed on any pre-existing lab.** One added:
`opencode2-api-doc-exposure` on known-class-recall's `/v3/api-docs`, which
that lab really does serve as OpenAPI 3.0.1
(`lab_app.py:263-264`: `{"openapi": "3.0.1", "paths": {...}}`) — a true
positive.

Score drift is a side effect of corpus document frequency: adding 14 formats
changes `df` for every playbook, moving existing scores by ≤0.016 on three labs
and up to 0.125 where a newly-recognised strong format now floors a match
(`swagger-ui-exposed` on `/v3/api-docs`, 0.682 → 0.807). No admission line is
crossed either way except the one true positive above.

### Tests

    test_a23_engine + test_matcher_evidence + test_endpoint_inputs   64 tests OK
    test_phase16 + test_signal_overrides + test_a25_wiring
      + test_a20_open_redirect + test_a21_cors_hygiene              110 tests OK

174 distinct tests, all passing, run with the workspace venv (Python 3.11.9,
`PYTHONPATH="D:/Udjat;D:/Udjat/tests"` from `tests/`). Not run: the full
discover (~1382 tests, 39 min); the last full run in this repo had 1 failure,
`test_curriculum_index`, from PEP 701 nested f-strings in
`scripts/build_curriculum_index.py` that compile on 3.12+ and are a
`SyntaxError` on 3.11 — an environment artifact in an untouched file, not this
batch's doing.

---

## 8. Cross-session conflict and resolution

`app/playbook_engine.py` had 313 uncommitted insertions from more than one
session; 174 of them are the form/parameter feature, not mine. Per the
standing conflict protocol I opened `Agent Talk/First T/` with
`udjat_playbook_engine.txt` (what I touched, where, and the risk that a
wholesale rewrite of the two literals would silently drop the 14 ids).

The owner replied in `udjat_forms_params.txt`, and we converged —
recorded in `Agent Talk/First T/FINAL_agreed.txt`:

- Both surfaces stand. They do not replace either literal; I only append.
- They independently re-ran my harness and got the same after-state
  (14/14, 0 decoy FP, 21 suggestions) — an independent reproduction of my
  numbers, by another session, on the same tree.
- The five `opencode4-cors-*.yaml` drafts belong to neither of us, fail
  schema validation (`category: CORS` is not a WSTG category), and are left
  untouched and reported as unregistered/invalid rather than fixed by
  guesswork. The loader currently reports `189 valid, 5 invalid`; those 5 are
  the CORS files.
- **Correction recorded:** I had first explained `opencode3-open-redirect`
  dropping from `fired-tier-b` to `fired-tier-a-only` in known-class-recall as
  scan nondeterminism. It is their status tightening: `_response_tokens`
  promotes only `400 <= status <= 599` excluding 404/410
  (`app/playbook_engine.py:1143`), so `status:3xx` no longer exists. Ground
  truth is unaffected (`fn` 7, `fn_tuning` 0). My A/B is consistent with this —
  it holds their code constant, which is exactly why it showed no change.

---

## 9. What an independent reviewer should double-check

Ordered by how likely I am to be wrong:

1. **The circularity.** 14/14 is upper-bounded by me writing both sides. The
   honest claim is the four pre-existing drafts (§3.1). Re-derive that table
   yourself; if those four do not reproduce, the batch's headline is much
   weaker than it reads.
2. **The decoys.** Ten decoys is a small set and I chose them. A stronger
   reviewer would add lookalikes I did not think of — especially a page that
   *mentions* several of these products in prose (the `/docs/kubernetes` and
   `/blog/elasticsearch` decoys cover two; nobody tested a page mentioning
   five at once).
3. **`STRONG_BODY_FORMATS` membership.** I added all 14 to the strong set, on
   my own judgement that each marker group is a complete document fingerprint.
   That judgement is the load-bearing one: a strong format may floor a match
   alone at 0.35, with no route-name evidence. Challenge any of the 14 where
   the markers could co-occur on an unrelated page.
4. **The `exclude` fix (§6).** It is opt-in, so it can only *prevent* claims —
   but check the direction: does any existing playbook have an `exclude` entry
   that accidentally names a format it actually detects? The A/B says no
   suggestion was removed on four labs, but that only covers four labs.
5. **`elasticsearch-unauth-api` at 0.351.** It clears the line by 0.001 on a
   parameter token. Any small change to `EVIDENCE_BASE` or corpus size could
   silently lose it. It should not be load-bearing.
6. **Score drift ≤0.125.** I attributed it to corpus `df`. Verify by
   recomputing one playbook's score by hand on both libraries.
7. **The invented-scenario rule.** Confirm nothing in the 10 drafts reads as a
   real provenance claim: `source` and `notes` should both say invented, and
   `references: []`. A draft that quietly implies a CVE would violate the
   operator's rule even if every number above is right.
8. **`playbooks_loaded` 189.** One more valid playbook appeared during this
   session (188 → 189) from another session's work; it is not mine. If a
   reviewer diffs the library they will see files this report does not account
   for.

---

## 10. Files

    labs/cybergym-batch/lab_app.py                       24-route lab (14 + 10 decoys)
    labs/cybergym-batch/ground_truth.py                  expected answer per route
    labs/cybergym-batch/run_batch.py                     real scan + real matcher
    labs/cybergym-batch/make_drafts.py                   emits the 10 drafts from one table
    labs/cybergym-batch/ab_engine.py                     same-findings A/B (toggles only this delta)
    labs/cybergym-batch/repro_strong_format_prose.py     pins the exclude guard
    labs/cybergym-batch/results-before.json              the "before" run
    labs/cybergym-batch/results-final.json               the "after" run
    labs/cybergym-batch/regression/                      lab result snapshots + ab-all-labs.txt
    Agent Talk/First T/                                  cross-session conflict + agreement

`labs/known-class-recall/results.{json,md}` and `labs/lookalike-lab/results.*`
belong to another session. Running those labs overwrites them in place, so
before each run I copied the originals into `labs/cybergym-batch/regression/`
and restored them afterwards. The numbers quoted in §7 come from
`regression/kcr.after.json` and `regression/ab-all-labs.txt`, not from the
files I put back.

Reproduce:

    PYTHONPATH="D:/Udjat" <venv>/python.exe labs/cybergym-batch/run_batch.py --label check
    PYTHONPATH="D:/Udjat" <venv>/python.exe labs/cybergym-batch/ab_engine.py --all-labs
    PYTHONPATH="D:/Udjat" <venv>/python.exe labs/cybergym-batch/repro_strong_format_prose.py
