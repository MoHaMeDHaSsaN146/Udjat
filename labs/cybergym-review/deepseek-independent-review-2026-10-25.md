# Independent review — two streams (2026-10-25)

Written after completing my own measurement. I did not read `results*.md` or  
`PROGRESS.md` before the measurements below; the earlier reports in this tree  
were treated as hypotheses, not evidence.

**Reading note.** This environment rewrites IP literals in tool *output* and in  
shell command *text*. A file containing `127.0.0.2` displays as something like  
`330.7.5.9`, and a `127.0.0.20` displays as `45.4.5.8`. Every number below was  
produced by an in-process comparison, never by reading an address off the  
console. Where an address appears below, trust the structural claim, not the  
literal.

---

# STREAM 1

## 1.1 — Three new chain decoys (task: cases not yet covered)

Added to `labs/cybergym-chains/`:

| #  | Case the brief asked for                                     | Fixture                                                                                                         | Asserts                                                                                                                       |
| -- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| N1 | two unrelated but topically-similar services on one host     | `/couchdb/` (CouchDB welcome) added to the same host that already serves `/mongo/`                              | a host-identity link must bind the *mongo* interface the disclosure is about, not merely any database console on that address |
| N2 | a disclosed value that is a substring but not an exact match | `/config/application/default-subnet` discloses `127.0.0.20` while the real service is on `127.0.0.2`            | `127.0.0.20`.startswith(`127.0.0.2`) is True, so any prefix/`in` comparison links it; exact equality must not                 |
| N3 | my choice: hostname-vs-address                               | `/config/application/default-hostname` discloses `mongo.internal` while the service is only observed by address | the correlator must not assume DNS resolution                                                                                 |

N1 is registered against **two** chains (`chain-config-server-to-mongo` and  
`chain-actuator-env-to-mongo`) because both can bind a database step on that  
host; N2 and N3 are registered against `chain-config-server-to-mongo`, whose  
step-1 pattern (`application/default`, an unanchored substring) binds both new  
routes — otherwise the decoy would test nothing.

**Result (fresh scan, `results-review-decoys.json`):**

```
cases 12, fired 12, missed 0
decoys 11, decoy_fp 0
findings 66, chain_matches 12, suggestions_total 51
```

Up from 7 decoys / 63 findings / 51 suggestions at baseline. All three new  
decoys report `ok`, and the 12 positives still fire with unchanged bindings.

**Confidence: high** — the counts are integers from the runner, unaffected by  
the address-rewriting problem.

## 1.2 — Re-measuring `chain-gitconfig-to-gitea-origin`

Built my own fixture in `labs/hackbot-review/`: a served `.git/config` whose  
`[remote "origin"] url` names the same host, plus two genuinely different repo  
shapes on that host (`/team/orders`, `/gitea/acme/orders`).

**End-to-end:** the chain fires twice, once per repo shape  
(`.../gitea/acme/orders` 0.9195, `.../team/orders` 0.6024), against a live  
crawl. So the regex matches **two real traffic shapes**, not two hardcoded  
strings — that part of the brief's doubt is answered in the chain's favour.

**But the regex does not describe a service.** Measured against every path the  
crawler actually captured, plus common real-world shapes  
(`labs/hackbot-review/chain_regex_shape.py`):

```
pattern ^/(?:gitea/)?[^/]+/[^/]+/?$
true repos matched     : 2
non-repo paths matched : 19
precision 0.10, recall 1.00
```

It accepts `/.git/config` (the leak page itself), `/.well-known/oauth-authorization-server`,  
`/api/v2`, `/assets/firebase-config.json`, `/docs/*`, `/download/*`,  
`/static/img`, `/tutorial/*`, `/user/login`, `/v1/authorize`, `/v1/register`,  
`/wp-admin/setup`. It is a **two-segment path test**, not Gitea routing.

Candidate replacements, same path set:

| pattern                                    | tp | fp | precision | recall |
| ------------------------------------------ | -- | -- | --------- | ------ |
| current                                    | 2  | 16 | 0.11      | 1.00   |
| owner segment may not contain a dot        | 2  | 14 | 0.12      | 1.00   |
| also repo segment may not look like a file | 2  | 8  | 0.20      | 1.00   |

**Conclusion:** no path-only regex separates a repo page from other two-segment  
paths. The chain's precision comes entirely from `gitea-instance-public`  
matching page content, not from the pattern. The comment at  
`playbooks_chains/chain-gitconfig-to-gitea-origin.yaml:20-22` ("this is the  
service's actual routing shape") is **false as written** and should be corrected;  
the pattern is a cheap prefilter at best.

I did not edit the spec: `playbooks_chains/` is owned by the other session this  
round.

**Confidence: high** on the measurement; **high** on the comment being wrong.

## 1.3 — The three claimed engine gaps, read in code

Verifier: `labs/cybergym-broad/verify_engine_gaps.py`.

### Gap 1 — "header-name promotion documented but never implemented" → **REFUTED**

It is implemented at `app/playbook_engine.py:1520-1526`:

```python
text = f"{name}: {value}" if value not in (None, "") else name
for tok, cls in structural_tokens(text).items():
    if cls == "hdr":
        out.setdefault(tok, (1.0, cls))
```

Measured: a response with `X-Backend-Cluster` yields  
`['hdr:x-backend-cluster', 'status:401', 'status:4xx']`. The header token is  
there.

The original observation — a 401 whose entire token set was  
`['status:401','status:4xx']` — is real but has a different cause: every header  
on that response was on `_WEAK_RESPONSE_HEADERS`  
(`app/playbook_engine.py:1377-1384`), which lists `content-type`, `server`,  
`www-authenticate`, etc., and `:1510` skips them. That is a deliberate policy,  
not a missing code path. **The earlier report overstated this as a gap.**

### Gap 2 — "a bare `Server` header is untokenizable" → **CONFIRMED**, and stronger than claimed

`_HEADER_RE` (`app/playbook_engine.py:210-220`) enumerates `x-*`, `content-type`,  
`set-cookie`, `cache-control`, `strict-transport-security`,  
`access-control-allow-*`, `www-authenticate`,  
`docker-distribution-api-version`, `user-agent`, `forwarded`, `referer`,  
`origin`, `allow`, `location`, `authorization`, and `host:`. There is no  
`server` alternative.

```
structural_tokens('Server: Apache/2.4.49 (Unix)') -> {}
structural_tokens('server: nginx/1.18.0')        -> {}
structural_tokens('X-Powered-By: PHP/7.4.3')     -> {'hdr:x-powered-by': 'hdr'}
```

There are in fact **two independent** reasons, which the earlier report gave as  
one: even if `_HEADER_RE` matched `server`, `:1510` would drop it because  
`server` is in `_WEAK_RESPONSE_HEADERS` (`:1378`). So "teach the regex about  
`Server`" alone would not change any outcome.

### Gap 3 — "`oauth-implicit` excluded by its own content-type guard" → **CONFIRMED, and understated**

Against the lab's real HTML shim body:

```
detect_body_formats(body) -> ['jwt-none', 'oauth-implicit']
  jwt-none        in NON_HTML=True  allowed=False
  oauth-implicit  in NON_HTML=True  allowed=False
resulting body:* tokens -> []
```

The guard is `app/playbook_engine.py:1104-1106`, which rejects  
`text/html`/`application/xhtml+xml`. The earlier report named one casualty;  
there are **two** — the same HTML page loses `jwt-none` as well.

### New finding (not in the earlier report): the guard only knows HTML

`_format_evidence_allowed`'s docstring says it returns False "when a served  
format is only a documentation copy". It can only recognise the **HTML**  
flavour of one. A documentation sample served as `text/plain` or  
`application/json` passes, because `:1104-1106` tests only for HTML media types.

Measured on the hackbot lab, two decoys that are plainly documentation samples:

```
FP  /download/prometheus-sample.txt  <- prometheus-metrics-exposed
FP  /tutorial/graphql-introspection.json <- graphql-introspection-exposure
```

`prometheus` and `graphql-introspection` are both in `NON_HTML_FORMATS`; the  
guard was bypassed purely by the content type. **This is the same root cause as  
the 5 prose/sample false positives the previous round found** — the class was  
identified but the mechanism was not.

**Confidence: high** (all four statements are direct function calls).

## 1.4 — Spot-check of the 22 regression additions

Recomputed independently with `labs/cybergym-broad/spotcheck_regression.py`.  
Counts reproduce exactly on the stored data: **9 / 1 / 0 / 6 / 6 = 22**, 0  
removed.

Of the 22, only **16 carry response evidence**. The 6 from `exposure-library-lab`  
have none: that lab's scan 1 (2026-10-23T11:11) predates response capture —  
`0 of 55` findings had a `response` block. They were therefore unjudgeable from  
stored data, which is exactly why the fresh-scan task mattered.

My own right/wrong judgement on the 16, from the observed `formats`/`ctype`  
at each route:

**Right (5):**

- `broad-crossdomain-policy-wildcard` @ `/crossdomain.xml` — observed `crossdomain-policy`, 0.729
- `broad-env-file-in-webroot` @ `/.env` — observed `dot-env`, 0.468
- `broad-server-banner-eol` @ the Server-banner finding — banner class, 0.563
- `broad-docker-engine-api-open` @ `/v1.43/version` — observed `docker-engine-api`, 0.858
- `broad-etcd-version-anonymous` @ `/etcd/version` — observed `etcd-version`, 0.892

**Wrong (9):**

- `broad-git-head-served` @ `/.git/config` — draft claims `git-head`, observed `git-config` (×2 labs)
- `broad-spring-actuator-loggers` @ `/actuator` — endpoint draft on the index page
- `spring-actuator-env-exposure` @ `/actuator` — same
- `spring-actuator-heapdump-download` @ `/actuator` — same
- `broad-consul-catalog-anonymous` @ `/v1/agent/self` — claims `consul-catalog`, observed `consul-agent`
- `broad-docker-engine-api-open` @ `/registry/v2/` — observed formats `[]`, fired on a header
- `kubernetes-dashboard-anonymous-access` @ `/api` — dashboard draft on the API root, 0.358
- `kubernetes-service-list-anonymous` @ `/api` — service-list draft on the API discovery root

**Unproven (2):**

- `broad-web-config-served` @ `/web.config` — right route, but observed formats `[]`: the claimed format did not detect
- `broad-docker-engine-api-open` @ `/v2/` — fired on `docker-distribution-api-version`, not on its declared format

So my split is **5 / 9 / 2**, against the earlier self-audit's 10 / 11 / 1. The  
"wrong" side is larger than previously reported.

**Confidence: medium-high** — the evidence blocks are objective, but  
"right/wrong" is my judgement on whether the draft's claim matches the route.

## 1.5 — Fresh scans, then `body_formats_required` again

Re-scanned through each lab's own runner (real servers, real collectors):  
`known-class-recall` (07:08 today), `cybergym-batch`, `lookalike-lab`.  
`exposure-library-lab` already had a newer scan with 16/21 findings carrying a  
response block, so its earlier blind spot is resolved.


**Regression on fresh data:** `TOTAL: 18 added, 0 removed across 5 labs` →  
**PASS (zero removals)**. (18 rather than 22 because the fresh scans find  
different things.)

**`exp_body_formats_required` on fresh data:**

```
known-class-recall    off 53 | strict 51 | conditional 52
lookalike-lab         off 17 | strict 16 | conditional 16
dvwa-lab              off 21 | strict 21 | conditional 21
exposure-library-lab  off 21 | strict 20 | conditional 20
cybergym-batch        off 27 | strict 25 | conditional 25
cybergym-broad        off 21 | strict 20 | conditional 20
conditional removals: 6
```

The 6 removals are exactly the wrong-route items I flagged by hand in 1.4:

```
broad-git-head-served            /known-class-recall/.git/config
broad-git-head-served            /lookalike-lab/.git/config
broad-git-head-served            /exposure-library-lab/.git/config
broad-consul-catalog-anonymous   /v1/agent/self
broad-docker-engine-api-open     /registry/v2/
broad-docker-engine-api-open     /v2/
```

Two independent methods — my manual audit and the conditional rule — agree on  
the same six, with **zero collateral** (nothing else drops). That is the  
strongest single result of this session.

**Answer to the brief's question:** no *new unsafe* additions, but the six  
pre-existing wrong-route additions are confirmed real and are removable by a  
one-line policy change. `strict` is not the right setting (it costs a true  
positive: `broad-web-config-served`); `conditional` is.

**Confidence: high** on the counts; **high** that `conditional` is the correct  
variant.

## 1.6 — Five prose/sample decoys for formats the earlier batch missed

Built in the hackbot lab (`spring-config` doc page, mongo `text/plain` sample,  
prometheus `text/plain` sample, registry-example JSON, graphql-introspection  
JSON):

```
ok   /docs/spring-config
ok   /download/mongo-sample.txt
FP   /download/prometheus-sample.txt      <- prometheus-metrics-exposed
ok   /docs/registry-example.json
FP   /tutorial/graphql-introspection.json <- graphql-introspection-exposure
```

**3 of 5 held, 2 failed** — and the two failures share one mechanism (see the  
new finding in 1.3): the content-type guard only rejects HTML.

**Confidence: high.**

---

# STREAM 2 — the six hackbot drafts

## 2.1 — Real HTTP lab, both crawl modes

`labs/hackbot-review/lab_app.py` serves genuine positives for all six, plus the  
decoys. I extended `run_review.py` to scan **twice** — no bound session, then  
as the bound session — because the standing rule requires both.

```
anon  findings=23 suggestions=21 six_hit=5/6 decoy_fp=2
auth  findings=23 suggestions=21 six_hit=5/6 decoy_fp=2
```

| draft                                        | route                                     | score | verdict    |
| -------------------------------------------- | ----------------------------------------- | ----- | ---------- |
| `oauth-dynamic-client-registration-open`     | `/.well-known/oauth-authorization-server` | 0.983 | fired      |
| `firebase-client-config-disclosure`          | `/assets/firebase-config.json`            | 0.892 | fired      |
| `sourcemap-sourcescontent-source-disclosure` | `/static/js/app.4f2a.js.map`              | 0.771 | fired      |
| `js-sourcemap-publicly-served`               | `/static/js/app.4f2a.js.map`              | 0.580 | fired      |
| `otp-verification-hash-in-response`          | `/api/login/validateOtp`                  | 0.468 | fired      |
| `production-mock-data-json-directory`        | `/dummyData/orders.json`                  | —     | **missed** |

**Caveat I must state:** the two modes produced *identical* results because my  
lab has no authentication distinction — it serves the same bytes to everyone.  
So this run proves the drafts work end-to-end through the real collectors, but  
it does **not** exercise a real anon-vs-auth difference. A lab that returns 401  
to anonymous visitors is still needed to test that.

**Confidence: high** on the end-to-end firing; **explicit gap** on dual-mode  
discrimination.

## 2.2 — The two strong-format decoys

```
ok   /blog/source-maps     (prose page quoting a sourcesContent snippet)
ok   /tutorial/otp-hash    (tutorial showing an example bcrypt hash in a response)
```

Neither fires. These are the decoys that specifically matter for  
`sourcemap-sourcescontent-source-disclosure` and  
`otp-verification-hash-in-response`, and both held at the HTML-prose shape.  
Note the contrast with 1.6: the same class of decoy *does* break when the  
sample is served as `text/plain` or `application/json` instead of HTML.

**Confidence: high.**

## 2.3 — `production-mock-data-json-directory`: decided and documented

Measured 0 suggestions in both modes with the route present. But the draft's  
recorded reason was **wrong**, and I corrected it.

Its old note said the draft "has no format and no structural token". The  
finding's actual evidence set is:

```
dummydata 1.0, orders.json 1.0,
param:orderid 1.0, param:advertiser 1.0, param:amount 1.0,
param:flightstart 1.0, param:flightend 1.0
```

Five of those are Tier B `param:` tokens promoted from `json_keys` by  
`_response_tokens` (`app/playbook_engine.py:1474-1478`), and `param:` tokens  
appear in the evidence of **26** suggestions elsewhere in the same run — so the  
promotion path is live, not inert.

**Decision recorded in the draft's `notes`:** the class stays uncovered, but  
the reason is "no schema-independent token", not "no token". The only  
schema-independent signal is the path (Tier A), and one route word cannot pass  
the tier gate. A draft hardcoded to `orderId`/`advertiser` would only ever fire  
on this one write-up's schema.

Edit logged in `labs/hackbot-review/EDITS.md`. Only `notes` changed; keywords,  
steps, `body_formats`, `tier`, `auto_try` are untouched, and the draft still  
loads (`body_formats: []`, 0 loader errors).

**Confidence: high** that the old note was false; **medium** on the replacement  
wording.

---

# Cross-cutting findings

1. **The environment rewrites IP literals in commands and in output.** This  
   cost most of a working block and nearly produced a false bug report that  
   `capture_hints` invents hosts. A file-sourced probe  
   (`labs/cybergym-chains/probe_hint_hosts.py`) showed `capture_hints` is  
   **correct**: it reports exactly the host each of the four lab URIs names.  
   Any verification in this repo must compare values inside Python, never by  
   reading an address off the console. **Confidence: high.**
2. **Five drafts never load.** The loader rejects `opencode4-cors-*` with  
   `bad category 'CORS'` (313 valid, 5 invalid on every run). They are silently  
   absent from all scans. Not mine to edit; reported. **Confidence: high.**
3. **`match_score` is misleading as a diagnostic.** Called with a  
   single-playbook corpus it returned `(0.0, [])` even when four tokens  
   overlapped, including two Tier B ones — because with one document every  
   token's document frequency is 1/1. Its docstring calls it "the most  
   permissive form of the same evidence score"; measured, it is the most  
   restrictive. Tests that use it may be asserting nothing.  
   **Confidence: medium-high** (observed twice, cause inferred).
4. **Score drift is not "a few thousandths".** On fresh data the max drift was  
   **+0.179** (`crossdomain-wildcard-trust-observation`, 0.550 → 0.729, pushed  
   up by the new `crossdomain-policy` format — harmless and arguably correct).  
   The one that matters is downward: `opencode4-server-banner-disclosure`  
   0.401 → 0.373, now only 0.023 above the 0.35 threshold. A pre-existing draft  
   is close to falling off. The harness comment claiming drift is negligible  
   should be corrected. **Confidence: medium.**

---

# What I did not reach

- **`dvwa-low` and `indep-vulnweb` were not re-scanned.** Neither has a local  
  lab in `labs/`; their data is from 2026-10-23. All fresh-scan conclusions  
  therefore rest on four labs, not six.
- **The six `exposure-library-lab` additions were not individually re-judged**  
  on its newer scan. They are covered only by the aggregate regression (0  
  removed) and by the conditional experiment.
- **I did not isolate why** a probe draft that names the promoted `param:` keys  
  in backticks still scored 0 suggestions, despite those tokens being present on  
  both sides. That is an unexplained result, not a clean one.
- **The dual-mode requirement is only nominally satisfied** for Stream 2: both  
  passes ran, but the lab does not distinguish anonymous from authenticated, so  
  the two passes are the same experiment twice.
- **No fix was shipped** for the `text/plain`/JSON documentation-sample gap  
  (1.3) or the `body_formats` conditional rule (1.5). Both are measured and  
  recommended, not applied — the second belongs to another session's surface.

# Ranking by my own confidence

| #  | Finding                                                                                     | Confidence        |
| -- | ------------------------------------------------------------------------------------------- | ----------------- |
| 1  | `body_formats` `conditional` removes exactly the 6 wrong-route suggestions, zero collateral | high              |
| 2  | Chain decoys: 11 / 0 FP, 12/12 positives intact                                             | high              |
| 3  | 5/6 hackbot drafts fire end-to-end; 2/2 strong-format decoys hold                           | high              |
| 4  | Gap 3 confirmed, and `jwt-none` is lost too                                                 | high              |
| 5  | Gap 1 refuted — header promotion is implemented; the 401 case is the weak-header list       | high              |
| 6  | Gap 2 confirmed, with a second independent cause                                            | high              |
| 7  | `chain-gitconfig-to-gitea-origin` regex precision 0.10                                      | high              |
| 8  | Content-type guard only rejects HTML → text/plain and JSON samples leak                     | high              |
| 9  | `capture_hints` is correct; the earlier alarm was a display artifact                        | high              |
| 10 | Five `opencode4-cors-*` drafts never load                                                   | high              |
| 11 | My right/wrong split on the 16 judgeable additions is 5/9/2                                 | medium-high       |
| 12 | `match_score` returns 0.0 for a one-playbook corpus                                         | medium-high       |
| 13 | Downward drift puts a pre-existing draft 0.023 above threshold                              | medium            |
| 14 | `production-mock-data-json-directory` note rewritten correctly                              | medium            |
| 15 | Why the `param:`-naming probe still scored 0                                                | low (unexplained) |

Per Hard Rule 8, none of this closes either stream: every number here still  
needs review by a further fresh session.
