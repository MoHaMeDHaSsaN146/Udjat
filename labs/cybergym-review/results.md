# Independent review — CyberGym batch and P1-P5 fixes

Reviewer session, 2026-10-27. Working tree at `D:\Udjat` (uncommitted), Python
3.14.7. `results-final.md` and `PROGRESS.md` were not read until every
measurement below was finished (one slice of `results-final.md` was read
afterwards, only to identify the Python 3.11 reference in Task 7).

Reproduce:

    python labs/cybergym-batch/run_batch.py --label reviewer-task1
    python labs/cybergym-review/review.py
    cd tests && PYTHONPATH=/d/Udjat python -m unittest discover -p 'test_*.py'

The reviewer harness, its decoy bodies, and its raw results are in
`labs/cybergym-review/` (`review.py`, `results.json`). It uses the production
`detect_body_formats` and `_score_with`, and it adds the reviewer pages to the
finding population so the specificity numbers are not flattered by a tiny
population.

## 1. Re-derived non-circular evidence (Task 1)

Independent run of the batch harness:

    {"cases": 14, "fired": 14, "missed": 0, "no_draft": 0,
     "formats_detected": 14, "decoys": 10, "decoy_fp": 0,
     "findings": 28, "suggestions_total": 21, "playbooks_loaded": 191}

Raw per-case result for the four pre-existing drafts:

| draft | route | status | score | matched tokens |
|---|---|---|---|---|
| elasticsearch-unauth-api | `/es/` | fired | **0.351** | `cluster_name (parameter) [Tier B]` |
| s3-bucket-listing | `/bucket/` | fired | **0.468** | `s3-listing (body format) [Tier B]` |
| graphql-introspection-exposure | `/graphql` | fired | **0.579** | `graphql [Tier A]`, `graphql-introspection (body format) [Tier B]` |
| opencode2-api-doc-exposure | `/v3/api-docs` | fired | **0.571** | `openapi-spec (body format) [Tier B]`, `openapi (parameter) [Tier B]` |

The finding JSON the collector stored for `/es/` (quoted from
`projects/cybergym-batch/project.db`, scan 1, finding 14):

    "formats": ["elasticsearch-root"],
    "json_keys": ["name", "cluster_name", "cluster_uuid", "version", "tagline"],
    "status": 200, "content_type": "application/json"

Pre-batch simulation (drop the 10 `cybergym-*` drafts and the 14 new format ids
from `BODY_FORMATS`/`STRONG_BODY_FORMATS`, same findings, same corpus model):

| draft | pre-batch score | pre-batch matched |
|---|---|---|
| elasticsearch-unauth-api | **0.351** | `cluster_name (parameter) [Tier B]` |
| s3-bucket-listing | 0.000 | — |
| graphql-introspection-exposure | 0.000 | — |
| opencode2-api-doc-exposure | 0.000 | — |

**Verdict: 3 of the 4 are genuine batch wins; 1 is not.** `s3-bucket-listing`,
`graphql-introspection-exposure`, and `opencode2-api-doc-exposure` go from 0.0
to 0.468/0.579/0.571 only because the new format ids exist. `elasticsearch-unauth-api`
was already firing before the batch, at the identical 0.351, on the identical
parameter token. The new `elasticsearch-root` format is detected
(`formats: ["elasticsearch-root"]`) but contributes nothing: its inventory has
no `body:elasticsearch-root` token at all (see §5).

## 2. Adversarial decoys (Task 2)

Nine reviewer-authored pages, none copied from the batch's decoy list. Seven
are HTML documentation/tutorial pages; one is the raw XML sample a docs host
would serve next to its explanation.

| page | formats detected | suggestions fired |
|---|---|---|
| `/blog/self-hosted-api-cheatsheet` (one page naming all 14 products, quoted fields) | 13 of 14 | **14** (all 10 new drafts + graphql-introspection-exposure, opencode2, opencode3, opencode4) |
| `/docs/openapi-sample` (tutorial quoting a minimal spec) | openapi-spec | 1 (`opencode2-api-doc-exposure`) |
| `/blog/s3-pagination` (HTML article, escaped XML) | none | 0 |
| `/blog/s3-listing-sample.txt` (raw XML sample) | s3-listing | 1 (`s3-bucket-listing`) |
| `/handbook/graphql-introspection` (sample introspection answer) | graphql-introspection | 3 |
| `/notes/etcd-version-check` (runbook quoting `/version`) | etcd-version | 1 |
| `/kb/docker-version-json` (reference quoting `/version`) | docker-engine-api | 1 |
| `/tutorials/spring-config-server` (tutorial quoting the envelope) | spring-config-server | 1 |
| `/blog/php-fpm-tuning` (post quoting the status page) | php-fpm-status | 1 |

Totals: **9 pages, 8 with at least one false positive, 23 false-positive
suggestions**. Every one of the 10 new drafts fires on the single cheat-sheet
page. Every score is exactly `0.3500`, i.e. the strong-format floor is what
admits them in this mixed population; in a docs-only scan the body token alone
would score `0.55 × 0.85 = 0.4675`, also above the line.

The batch's own 10 decoys all pass. They are per-product prose pages that name
one product without quoting its document; they do not cover the case above,
where one page quotes every document's field names. That is the shape a
security blog / detection cheat sheet actually has.

## 3. Challenging STRONG_BODY_FORMATS membership (Task 3)

One plausible page per format, each a tutorial/reference quoting a sample
response (the mechanism the task names). **14 of 14 marker groups were
satisfied.**

| format | page | detected | owning draft fires |
|---|---|---|---|
| elasticsearch-root | root-response tutorial with a quoted document | yes | **no** (inventory gap, §5) |
| s3-listing | raw `ListBucketResult` sample, `text/plain` | yes | yes (0.350) |
| graphql-introspection | handbook with a sample introspection answer | yes | yes ×3 |
| openapi-spec | tutorial with a minimal spec | yes | yes |
| kubernetes-api | reference with the discovery document | yes | yes |
| consul-agent | reference with `DebugConfig`/`Coord`/`Member` | yes | yes |
| etcd-version | runbook quoting `/version` | yes | yes |
| docker-engine-api | reference quoting `/version` | yes | yes |
| php-fpm-status | status-page format documentation | yes | yes |
| jolokia-agent | agent-version payload reference | yes | yes |
| spring-config-server | config-envelope tutorial sample | yes | yes |
| couchdb-welcome | CouchDB getting-started page | yes | yes |
| traefik-rawdata | gateway config-dump explanation | yes | yes |
| hystrix-stream | stream-consumer note quoting the ping frame | yes | yes |

Nothing is genuinely strong in the claimed sense ("cannot be true of an
unrelated HTML page"). `s3-listing` is the strongest: escaped XML in HTML does
not satisfy it, so it needs a raw `text/plain`/`application/xml` sample. The
other 13 are satisfied by any `<pre>` block quoting the document.

## 4. Exclude-fix blind spot (Task 4)

Scanned all **191** loaded playbooks:

- 3 have a non-empty `exclude`;
- all 3 mention at least one body format in their trigger/technique/steps;
- **0 formats are dropped by the exclude rule**;
- **0 playbooks suppress a format they legitimately detect** (identity or
  step-derived).

Control that the check works: giving `nginx-alias-off-by-slash` (which
legitimately detects `autoindex` via its steps) `exclude: ["autoindex"]` makes
the rule drop `body:autoindex`. Note that this control is **not** caught by a
`dropped ∩ trigger_formats` test, because that playbook's `trigger_formats` is
empty — the broader "any dropped format" metric is the correct one. It is 0
today.

## 5. elasticsearch-unauth-api at 0.351 (Task 5)

Exact score decomposition (`_score_with`, current library):

    param:cluster_name   weight 0.85   class param   specificity 1.000000   p 0.350625
    score = 1 - (1 - 0.350625) = 0.350625
    threshold 0.35 -> margin 0.000625 (0.179 %)

Sensitivity, measured:

| change | score | still admitted |
|---|---|---|
| EVIDENCE_BASE −0.1 % | 0.350274 | yes (margin 0.000274) |
| EVIDENCE_BASE −0.2 % | 0.349924 | **no** |
| EVIDENCE_BASE −1 % | 0.347119 | no |
| one more playbook/finding naming `cluster_name` (`df` 1→2) | 0.224387 | no |

It is fragile, exactly as suspected. But the format is not merely unused: the
draft's evidence inventory is

    status:200, status:2xx, param:cluster_name, param:version,
    form-param:cluster_name, form-param:version

with **no `body:` token**, while `trigger_formats` claims
`{"elasticsearch-root"}`. `_playbook_trigger_formats` (line 914) includes the
playbook id; `_playbook_body_formats` (line 900) does not. So the floor's
condition (`format token in matched` **and** `format in claimed`) can never be
true for this draft. The draft's own steps name only `cluster_name` and
`version`, not the product or the tagline.

This should be flagged for the format-floor fix, but the fix is not "floor it":
adding the format to the draft's steps would make it fire on the Elasticsearch
tutorial page in §3 (a false positive). The actual inconsistency is that
`trigger_formats` and the evidence inventory disagree about id-only formats.

## 6. Invented-scenario provenance (Task 6)

All 10 `playbooks_drafts/cybergym-*.yaml`:

- `tier: draft` — 10/10; `auto_try: false` — 10/10;
- `references: []` — 10/10;
- `source` begins `synthetic: cybergym-batch 2026-10-24 (INVENTED scenario — …)` — 10/10;
- no `CVE-`, `hackerone`, `h1-#`, `GHSA-`, `advisory`, or numeric report
  reference in `source`/`notes`/`references` — 0 hits.

No draft implies a real CVE or report.

## 7. Tests (Task 7)

Full discover, Python 3.14.7:

    Ran 1404 tests in 566.433s
    OK (skipped=1)

The P1-P5 pin suites specifically:

    test_endpoint_inputs test_crawl_modes test_endpoint_capture
    test_matcher_evidence test_scan_session
    Ran 100 tests in 41.591s
    OK

The claimed Python 3.11 failure is real and unrelated: `py -3.11` running
`test_curriculum_index` fails with

    File "D:\Udjat\scripts\build_curriculum_index.py", line 163
        lines.append(f"| Pack | {f'[`{pack.get("id", pack["_dir"])}`]…
    SyntaxError: f-string: unterminated string

(a PEP 701 nested f-string). On 3.14 that file compiles and the test passes.
`git status --porcelain scripts/build_curriculum_index.py tests/test_curriculum_index.py`
is empty, so the file is untouched by this batch. The 3.11 interpreter also
lacks `yaml` (2 errors in that module), which is an environment artifact, not
this code.

## 8. Defects and measured fixes

**R1 (high) — the strong-format premise does not hold for these 14.** A single
plausible page that quotes the documents' field names triggers all 10 new
drafts (14 suggestions total). The batch's decoys are too weak to detect this.
Any docs/blog host scanned by Udjat will produce this page class.

**R2 (medium) — `trigger_formats` and the evidence inventory disagree.**
Formats named only in a playbook id are claimed by
`_playbook_trigger_formats` but never added to the inventory by
`_playbook_body_formats`. `elasticsearch-unauth-api` is the concrete case: it
claims `elasticsearch-root`, carries no `body:` token, and its 0.351 comes
solely from `cluster_name` with a 0.000625 margin.

**R3 (evidence) — downgrading membership is not a fix.** Removing the 14 from
`STRONG_BODY_FORMATS` leaves the 10 new drafts' scores unchanged (0.7604 to
0.9771); their admission comes from the body token, not the floor. A
weak-membership change would gain 0 false-positive reduction. A "require one
non-format token" rule would lose `php-fpm-status` (0.0 without the format) and
still keep 9 of the 10 false positives. Both rejected.

**Measured proposal (applied in §9) — content-type guard.** The 14 formats are
machine documents, never HTML. All 14 positive routes in the batch were served
`application/json` (11), `application/xml` (1), `text/plain` (1), or
`text/event-stream` (1); none was `text/html`. Suppressing these format tokens
when the captured `content_type` is `text/html`:

- reviewer decoys: 23 false positives → **1** (the remaining one is the raw
  `text/plain` S3 sample; a content-disposition/path signal would be needed to
  drop that too, or accept it as a sample file);
- batch positives: 14/14 formats still detected; 3/3 format-driven pre-existing
  wins preserved; `elasticsearch-unauth-api` unchanged.

The guard is a scoring/collector change, not a playbook edit; §9 records the
applied version and its re-validation.

## Reviewer conclusion

Batch recall is real (14/14 on its own lab, 3 genuine pre-existing wins), and
the provenance/safety posture is clean. Precision is not yet demonstrated: the
author's decoy set is self-selected and per-product, and a single realistic
multi-product reference page defeats all 10 new drafts. The elasticsearch
"win" is not a win, its score is a 0.000625 parameter coincidence, and the
format it claims cannot be used because of the id-vs-evidence mismatch.

---

# 9. Applied fix and re-validation (2026-10-27, second pass)

The reviewer's proposal was applied, plus the R2 consistency fix and a
task-specific S3 signal. No playbook was edited, no rule was relaxed, and
nothing was pushed.

## 9.1 What changed

**Content-type guard** (`app/playbook_engine.py`):

- `NON_HTML_FORMATS` names the 14 CyberGym formats, eight pre-existing strong
  formats with the same documentation-copy exposure (`git-config`,
  `prometheus`, `passwd-file`, `spring-actuator`, `rabbitmq-overview`,
  `win-ini`), and the machine-document half of the error batch
  (`cloud-metadata`, `private-key`).
- `phpinfo`, `autoindex`, `apache-status` are deliberately NOT guarded: their
  genuine answer is an HTML page.
- `sql-error` and `stack-trace` are deliberately NOT guarded: a verbose error
  is routinely rendered inside an HTML error page.
- `_response_tokens` drops a guarded `body:<format>` token when the captured
  `content_type` is `text/html` or `application/xhtml+xml`. Missing content
  type keeps the old behaviour (allow), so the guard only removes evidence on
  a positive observation.

**S3 service-header signal**: `s3-listing` additionally requires one of
`x-amz-request-id`, `x-amz-id-2`, `x-amz-bucket-region`,
`x-minio-deployment-id`, or `Server: AmazonS3` / `MinIO` / `Ceph`. The lab's
`/bucket/` fixture now sends the headers a real bucket answer carries
(`lab_app.py`), so the positive remains a positive for the right reason.

**R2 consistency**: `_formats_named_in()` is now the single matcher used by
both format functions. `_playbook_body_formats()` reads id + trigger +
technique + tool hint + steps, so `_playbook_trigger_formats()` is a subset for
the formats that use the strong floor. `elasticsearch-unauth-api` now carries
`body:elasticsearch-root` and its score moved from 0.350625 (parameter only,
0.000625 margin) to **0.6542078** with both tokens.

Only STRONG formats are granted from the id alone. The first attempt included
all id-derived formats; it made `tomcat-manager-reachable` fire on the recall
lab's home page at 0.6591 (the page merely links "tomcat manager"), which is
exactly the FP class this change is meant to remove. That variant was rejected;
weak formats still require the format to be named in the draft's text.

The review harness itself had a modeling bug: it marked the raw `.txt` S3
sample as `text/html`. It now models `text/plain`/`text/html` honestly, which
is why the S3 header rule is exercised rather than hidden by the content-type
guard.

## 9.2 CyberGym batch and reviewer decoys

| run | cases | formats | decoy FP | suggestions | playbooks |
|---|---|---|---|---|---|
| before (reviewer run) | 14/14 | 14/14 | 0/10 | 21 | 191 |
| after | **14/14** | **14/14** | **0/10** | **21** | **191** |

`elasticsearch-unauth-api` now cites both
`elasticsearch-root (body format) [Tier B]` and `cluster_name (parameter)
[Tier B]`.

Reviewer's 9 adversarial pages:

| metric | before | after |
|---|---|---|
| pages with a false positive | 8 / 9 | **0 / 9** |
| false-positive suggestions | 23 | **0** |
| format challenges detected | 14 / 14 | **14 / 14** |
| challenges that fired a draft | 13 / 14 | **0 / 14** |

The raw `text/plain` ListBucketResult sample is now silent; the batch's
`/bucket/` positive still fires at 0.468 because it carries the service
headers.

## 9.3 Regression labs (same recorded findings, old vs new engine)

| lab | before suggestions | after suggestions | gains | losses |
|---|---|---|---|---|
| known-class-recall | 49 (44 playbooks) | **49 (44)** | 0 | 0 |
| lookalike-lab | 16 | **16** | 0 | 0 |
| exposure-library-lab (`exposure-review`) | 38 (36 playbooks) | **38 (36)** | 0 | 0 |
| dvwa-auth-high-fixed, saved scan 8 | 4 (4) | **4 (4)** | 0 | 0 |

Full lab details:

- **known-class-recall**: 44 findings, 49 suggestions; `fired_b` 18,
  `fired_a` 1, `fn` 7, `reached` 26. The 7 FNs are 1 collector gap and 6
  by-design behavior/absence classes; 0 tuning FNs.
- **lookalike-lab**: 9 pairs, exact 4, renamed 4, **0 false positives**, 4
  behavioral misses; 35 findings, 30 endpoints, 28 routes, 16 suggestions.
- **exposure-library-lab**: 87 findings, 38 suggestions; path recall **22/31**,
  content recall **1/7**; negative routes `/about` and `/home` produce no
  suggestion; one non-planted suggestion remains
  (`opencode4-web-inf-web-xml-exposed` 0.74, the known duplicate).
- **dvwa-lab**: cannot be re-run (port 8099 closed, `DVWA_SESSION` unset). The
  saved `dvwa-auth-high-fixed` scan 8 (73 findings) re-scores 4 -> 4 with no
  gains or losses; this is a re-score, not a fresh authenticated scan.

A pre-existing lookalike finding is unchanged and NOT introduced by this fix:
`cybergym-docker-engine-api-anonymous` scores 0.612 on `/api/openapi.yaml`
with only `api [Tier A]; auth [Tier A]` (no body format). It was present in
the before run and is a batch-draft precision item for its owner.

## 9.4 Tests

    test_body_format_guard + the five P1-P5 suites     109 tests OK
    full discover                                      1413 tests OK (skipped=1) in 516.259s

The 9 new tests pin: an HTML page quoting an OpenAPI spec is not evidence; a
JSON answer still is; phpinfo on HTML is untouched; an S3 sample without
service headers is silent; AWS and MinIO headers keep the real listing; a
strong id-only format is in the inventory and a weak id-only format is not.

## 9.5 Remaining limitations

- A genuine machine document served with a wrong `text/html` content type is
  now suppressed. The guard trades that misconfiguration for the measured
  documentation-copy FP class; the route/path can still match normally.
- An S3 listing behind a proxy that strips the service headers loses the
  body-format evidence. The XML still exists in the capture; only the token is
  withheld.
- HTML-native strong formats (phpinfo, autoindex, apache-status) still rely on
  their marker groups alone; they cannot use this guard without losing their
  real HTML positives.
- The fix is trust-boundary-adjacent (it changes what can become evidence), so
  it still needs independent review (Hard Rule 8). No `cybergym-*` or
  `opencode4-cors-*` draft was edited.
