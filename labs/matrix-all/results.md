# The class matrix — one lab, every vulnerability class anyone built detection for

Author's own numbers, **not yet independently reviewed**. This is the broadest
single-pass validation run in the tree so far: 187 deduplicated vulnerability
classes, each served as an EXACT / RENAMED / DECOY triplet (561 routes) on one
loopback server, scanned by the real CLI (live_hosts, crawler, crawl_modes,
tech_fingerprint) and scored by the real matcher.

Nothing here is exploitative. Every body is a synthetic fixture harvested from
the project's own labs; the server is `127.0.0.1`; no draft, playbook or lab
was edited.

## 1. Headline numbers (results-v7.json, current engine)

| metric | value |
|---|---|
| classes (deduplicated) | **187** |
| classes scored for recall (behavioural/probe classes excluded) | **153** |
| EXACT fired | **135 / 153** (88.2 %) |
| RENAMED fired | **129 / 153** (84.3 %) |
| DECOY clean | **161 / 187** (86.1 %) |
| decoy pages that fired | 26, producing **52 suggestions** |
| every decoy suggestion's score | **0.350 – 0.468** (41 in 0.35–0.40, 11 in 0.40–0.47) |
| real scans | 3 (one per role), 561 routes, 755 s wall clock |

Per source lab:

| source | EXACT | RENAMED | DECOY clean |
|---|---|---|---|
| cybergym-batch | 11/11 | 11/11 | 11/11 |
| cybergym-broad | 41/44 | 40/44 | 33/44 |
| cybergym-round3 (single-step only) | 57/57 | 56/57 | 49/57 |
| error-evidence-lab | 0/0 (probe classes) | 0/0 | 8/9 |
| exposure-library-lab | 7/19 | 5/19 | 20/21 |
| hackbot-review | 4/4 | 4/4 | 5/5 |
| known-class-recall | 14/17 | 12/17 | 16/21 |
| lookalike-lab | 1/1 | 1/1 | 4/4 |
| multi-vuln-pilot-lab | 0/0 (probe classes) | 0/0 | 15/15 |

34 of the 187 classes are behavioural/probe classes (differential comparisons,
method swaps, consent flows) or a lab fixture with no expectation at all; they
are excluded from the recall denominator and only their decoy page is scored,
which is why the denominator is 153 and the decoy denominator is 187.

## 2. What the harness actually does

`build_fixtures.py` (build step):

- Reads the fixture tables of cybergym-round3, cybergym-broad, cybergym-batch,
  error-evidence-lab and hackbot-review directly, and starts
  known-class-recall, exposure-library-lab, lookalike-lab and
  multi-vuln-pilot-lab on loopback to fetch what they actually serve (their
  handlers build bodies inline, so a copy of the code is not a copy of the
  response).
- Scores each candidate once **in memory** to name the draft it earns, then
  merges candidates that earn the same draft into one class (the highest
  priority source wins, the others' expectations are unioned).
- Deduplicates a second hazard: cybergym-broad serves some scenario ids from
  two hosts, one with the evidence header and one without (`/health` with and
  without `X-Backend-Server`). Keeping both produced a second, permanently
  missing "class" for the same scenario; 18 such twins are dropped.

`lab_app.py` serves each class three times:

- **EXACT** — the fixture's own path, headers and body.
- **RENAMED** — byte-identical body under a path that shares no word with the
  draft's trigger (`/x/086/qzkvbnr…`). A class whose detection IS its filename
  (`.env.production`, `/debug.log`, `/app.js.map`) is renamed in *shape*
  instead — same basename, other directory (`/alt/020/.env.production`) —
  because deleting the filename deletes the vulnerability, not the name.
- **DECOY** — an HTML reference page: prose about the product plus the first
  600 bytes of the fixture quoted in a `<pre>` block, under
  `/docs/<class>` or `/guide/<class>`. That is what a tutorial or a vendor page
  actually looks like; the point is that it must not fire.

`run_matrix.py` runs the production CLI three times, **one role per scan**, and
merges the results. That is not stylistic: endpoint capture fetches every
registered endpoint twice (anonymous + bound session) at 5 req/s and the scan
only waits `endpoint_capture.MAX_CLOSE_WAIT` (120 s) at close. 561 routes need
~225 s of capture, so a single scan silently truncated the queue — the first
attempt captured 192 routes and left the rest with an empty response block.
187 routes need ~75 s, which fits with margin.

## 3. Harness defects found and fixed during this exercise

All six were mine, found by reading captures and databases rather than trusting
the run, and each one changes what the numbers mean. They are listed because a
reviewer should be able to reproduce the discovery, not just the result.

1. **Capture window truncation.** 561 routes in one scan → most routes had no
   captured response, so "misses" were transport, not detection. Fixed by
   scanning one role at a time (187 routes, ~75 s of capture).
2. **Content-Type never reached the wire.** `lab_app._send` skipped every
   `Content-Type` header it was given (the name was in the "already sent" set)
   and only sent a default when the fixture had none — so every route was
   served without a media type and the content-type half of the matcher's guard
   was never exercised. Caught by reading a capture: `content_type` was empty
   for a route whose fixture declares `text/plain`. Verified after the fix:
   `/container/` → `application/xml`, a decoy → `text/html`.
3. **Expected draft ids did not exist.** cybergym-broad names scenarios
   `allow-header-methods` but writes drafts `broad-allow-header-methods`; five
   cybergym-round3 scenarios have no draft at all (the duplicate/merge policy
   folded them into pre-existing drafts). 56 of 192 classes were scored against
   a non-existent id and reported as misses. Fixed by resolving each expected
   id to a living draft and by accepting the draft the fixture actually earns.
4. **Same-scenario twins.** See §2; 18 candidates collapsed.
5. **Path-named classes renamed into nonsense.** `/.env.production` served at
   `/x/086/qzkvbnr…` is not a renamed vulnerability, it is a deleted one.
   Rename shape is now chosen from the measured dependency (in-memory score at
   an opaque path): path-named classes keep their basename.
6. **`match_score` (one playbook) is not `match_all` (whole corpus).**
   Single-pair scores overstate: `broad-env-file-in-webroot` scores 0.4675 on
   the renamed route in single-pair scoring and does not fire in the real scan,
   because the corpus-wide specificity of `dot-env` is lower than the
   one-playbook model's. Every claim below is from the real scan unless it says
   "in memory".

## 4. Root cause of every miss

`(a)` = my fixture/harness, `(b)` = already-documented engine gap, `(c)` = new
engine issue. All 18 EXACT misses are listed; the 7 RENAMED-only misses follow.

### EXACT misses (18)

| class | cause | detail |
|---|---|---|
| `cybergym-broad:server-banner-eol` | (b)+(a) | The draft's keywords are `apache`/`eol`; the only observation is `Server: Apache/2.4.29` and header **values** are never tokenized (§5, P2). The draft is also undetectable as written: `server` is a deliberately weak header, so even the name is dropped. |
| `opencode2-info-auth-bypass-header` | (b) | Needs a `WWW-Authenticate` challenge; that header is in `_WEAK_RESPONSE_HEADERS` by design (a 401 challenge is true of every protected route). Measured: no draft can see a realm. |
| `server-version-banner-fingerprint-scan` | (b) | Same header-value gap (`X-Varnish`, ASP.NET version). The page did fire four *unrelated* drafts at 0.550 (`php-config`, `phpmyadmin`) — a precision symptom of the single-token problem in §6. |
| `exposure-library-lab:apache-config-info-page-anonymous-access` | (a) | The draft has **zero keywords** and names no format, so no passive evidence can ever match it. Library defect, not engine (13 such drafts, §5 P4). |
| `…:docker-build-file-web-root-exposure` | (a) | Zero keywords, no format claim. |
| `…:jenkins-script-console-reachable` | (a) | Zero keywords, no format claim. |
| `…:tomcat-manager-reachable` | (a) | `tomcat-manager` IS detected in the body, but the draft never names the format and has no keywords, so `_playbook_body_formats` finds nothing to grant. |
| `…:jsonp-callback-reflection-probe` | (a) | Probe class (needs `?callback=` and a reflected response); scored as recall because the lab's own ground truth lists a draft. |
| `…:login-error-message-username-enumeration-differential` | (a) | Differential probe class (two logins compared). |
| `…:method-based-access-control-bypass` | (a) | Probe class (method swap). |
| `…:missing-response-security-headers-baseline` | (a) | Absence class (needs a baseline across routes). |
| `…:oauth-state-parameter-missing` | (a) | Consent-flow class. |
| `…:unauth-protected-endpoint` | (a) | Probe class. |
| `…:web-cache-deception-path-confusion` | (a) | Probe class (`.css` suffix vs HTML body). |
| `…:xpath-query-error-differential-probe` | (a) | Differential probe class. |
| `known-class-recall:oauth-state-parameter-missing` | (a) | Its fixture route returns a redirect with an empty body (nothing to capture). |
| `known-class-recall:unauth-protected-endpoint` | (a) | Probe class. |
| `solr-admin-panel-reachable` | (a) | The class was merged with a fixture that earned `opencode3-open-redirect`; the expectation names both, and the second (`solr-admin-panel-reachable`) has zero keywords. The route did fire CRLF/SSRF drafts at 0.477/0.358 — unrelated. |

So of 18: **3 are the documented header-evidence gap (2 of those three are also
draft defects: no keywords, or keywords that name an observation the engine
cannot make), and 15 are harness taxonomy (probe classes) or zero-keyword
drafts.**

### RENAMED-only misses (7)

| class | cause | detail |
|---|---|---|
| `broad-env-file-in-webroot` | (a)/(c) | Fires EXACT at 0.608 on `env.production` + `dot-env`, but the `dot-env` body format **alone** is below threshold in the full corpus, so an `.env` served at a path that does not name it is invisible. This is the generalisation cost of content-only detection for a filename class; a real deployment that renames its env file loses the detection. |
| `broad-session-id-in-url` | (a) | The RENAMED route drops the query string, which is where the session id lived; the fixture cannot be renamed without deleting the evidence. |
| `r3-nextjs-error-page-exposure` | (a)/(c) | Fires EXACT, not on the opaque route: its format (`nextjs-error`) is detected, but the draft's `body_formats_required` gate needs the format to be in its declared set and the renamed route lost the path label the draft also requires. |
| `exposure-library-lab:grafana-anon-dashboards` | (a) | Zero-keyword draft; exact fired only through a *second* class (`grafana-anon-dashboards` is also the name of a class whose fixture is the exposure lab page). |
| `exposure-library-lab:password-reset-user-enumeration` | (a) | Probe class; the exact hit came from the path-based signal override, which the renamed route (by design) does not carry. |
| `exposed-debug-log-file` | (a) | Filename class: the draft's evidence is `debug.log` in the route. Renamed path keeps the basename only when the *measured* dependency says path-only; here the body (stack trace) also matches other drafts, so the class measured as content-driven and got the opaque path. |
| `nginx-alias-off-by-slash` | (a) | Behaviour class (403 vs 200 with a trailing slash); the decoy and exact both fire only `directory-listing` neighbours. |

## 5. New engine issues (c) — what was implemented, what was not

### Implemented (3), each measured against every stored scan

Re-scoring the latest scan of **47 projects** (1,565 suggestions) before/after
each change, plus the 187 in-memory fixtures, plus the full test suite.

1. **YAML OpenAPI documents were invisible.** `openapi-spec`'s markers required
   quoted JSON keys (`"openapi"` + `"paths"`). A real `openapi: 3.0.3` /
   `paths:` document served as `text/yaml` was not detected, and the draft that
   names OpenAPI could not see it either because its route token is the dotted
   filename `openapi.yaml`, not the word `openapi`. Added two YAML marker
   groups. **Effect: `lookalike-lab:openapi` 0 → fires (both expected drafts);
   0 suggestions lost across 47 stored scans; full suite 1465 tests OK.** This
   is the only change in this round that raises detection.
2. **A CVE id on a documentation route is a citation, not evidence.** The two
   CVE drafts fired at 0.550 on `/guide/cve-2021-41773-…`, a page explaining the
   vulnerability. Suppressed `cve:` tokens when the route is a doc-copy route.
   **Effect: 2 decoy pages clean, 0 real detections lost.**
3. **The password-reset override fired on documentation routes.** The override
   deliberately admits a suggestion with score 0 for any route that looks like
   a reset endpoint; `/guide/password-reset-user-enumeration` is a page *about*
   the class. Skipped the override when the route reads as documentation.
   **Effect: 6 suggestions on 3 decoy pages removed, 0 real detections lost.**

After all three: decoy suggestions **63 → 55** on the same pages (v4 before the
changes → v7 after them; the lab's Content-Type fix in between changed nothing
here — v6, which had the engine changes but not the lab fix, is also 55). The
full suite still passes (1465 tests, 1 skipped, 554 s).

### Proposed, NOT implemented (need a reviewer's decision)

**P1 — a lone weak body-format token still decides a suggestion.**
All 52 remaining decoy suggestions score 0.350–0.468 with exactly one token:
`<name> (body format) [Tier B]`. The content-type and doc-route guards cover
machine documents; HTML-native formats (`phpinfo`, `autoindex`/`apache-status`,
`gitea-instance`, `jmx-console`, `rails-debug`, `graphql-suggestions`, …) cannot
be guarded that way because their genuine answer IS HTML. Measured surface: 8
EXACT detections also rest on a single format token — but all 8 are **STRONG**
formats (`s3-listing`, `elasticsearch-root`, `sourcemap-sourcescontent`,
`otp-hash-response`, `firebase-*`, `build-manifest`, `mongo-http-interface`)
at 0.468, i.e. the strong floor. A rule that demotes a **weak** format token in
an HTML response to corroboration-only (weight ~0.5, so 0.55 × 0.5 ≈ 0.28 alone
and ≥ 0.35 beside any second token) would therefore remove most of the 52
decoys while leaving all 8 measured single-format true positives untouched.
Not applied because it changes scoring for the whole library (>300 drafts) and
that is an operator/reviewer decision, not a lab decision.

**P2 — header values are never tokenized.**
`_response_tokens` promotes header NAMES only, and `_WEAK_RESPONSE_HEADERS`
drops `server` and `www-authenticate` entirely. Consequences measured here: a
`Server: Apache/2.4.29` banner, an `X-Backend-Server: app-01.internal` value and
a `WWW-Authenticate: Basic realm="lab"` challenge are all invisible; 4 EXACT
misses and 1 renamed miss trace to it. A narrow fix would promote the *value*
for a small allowlist (`server` version substring, `x-backend-server`,
`x-varnish`) as Tier B, with a specificity floor so `apache` alone cannot admit.
That is a new evidence class and needs its own decoy work; not applied.

**P3 — in-memory scoring overstates single-pair evidence** (see §3.6). Not an
engine defect; a measurement trap worth writing down.

**P4 — dead drafts.** 13 drafts have `keywords: []` and no `body_formats`
claim, so no passive evidence can ever reach them regardless of the engine:
`apache-config-info-page-anonymous-access`, `docker-build-file-web-root-exposure`,
`grafana-anon-dashboards`, `jenkins-script-console-reachable`,
`tomcat-manager-reachable`, `unauth-protected-endpoint`, `solr-admin-panel-reachable`,
`swagger-ui-exposed`, `oauth-state-parameter-missing`,
`missing-response-security-headers-baseline`, `xpath-query-error-differential-probe`,
`web-cache-deception-path-confusion`, `jsonp-callback-reflection-probe`.
Some are behavioural by nature and are excluded above; the exposure ones are
not, and they are silently undetectable. Adding keywords would be a draft edit,
which this round forbids — flagged for the draft owners.

## 6. Decoy false positives (26 classes, 52 suggestions)

| mechanism | classes | suggestions | note |
|---|---|---|---|
| one weak HTML body-format token (0.350–0.468) | 20 | 41 | P1 |
| marker-pair formats quoted in `<pre>` (`stack-trace`, `sql-error`, `autoindex`, `phpinfo`, `apache-status`, `apache-info`) | 6 | 11 | deliberately outside the content-type guard (a real verbose error is HTML); all still single-token |

The decoy URL carries the class slug (`/guide/gitea-instance-public`), which is
realistic for a documentation page and does supply a route word to path-named
classes. That inflates the path-named rows (phpinfo, gitea, apache-status) and
is stated rather than hidden; the pure-content rows (axis2, jmx, h2-console,
spring-boot-admin, rails-debug, symfony-profiler) fire from the `<pre>` quote
alone and are not affected by the URL.

## 7. Regression evidence

| check | before | after |
|---|---|---|
| stored scans re-scored (47 projects) | 1,565 suggestions | 1,549 (−16, all on matrix decoy pages) |
| matrix decoy suggestions | 63 | 55 |
| matrix EXACT (current engine) | 132/153 (v4) | 135/153 (v7) |
| matrix RENAMED | 128/153 | 129/153 |
| matrix DECOY clean | 156/187 | 161/187 |
| `python -m unittest discover -s tests -t tests` | 1,465 tests OK (1 skipped) | 1,465 tests OK (1 skipped), 554 s |
| known-class-recall / cybergym-batch / cybergym-broad / cybergym-round3 / dvwa / exposure scans | unchanged per-project counts | unchanged (delta table in `measure_precision.py` output) |

## 8. What an independent reviewer should check first

Ranked by how likely I am to be wrong, lowest confidence first.

1. **The three engine changes** (YAML markers, CVE-on-doc-route, override-on-doc-route).
   They change what fires; my regression evidence is stored-scan re-scoring, not
   a fresh scan of every lab. Confirm each on a fresh scan of
   known-class-recall, exposure-library-lab and the multi-vuln pilot, not just
   my re-score. Also confirm the YAML marker cannot fire on a YAML snippet in a
   page whose route is not a doc route (that case is not in any fixture).
2. **The RENAMED design.** I chose path-faithful renames from a measured
   dependency, which is a judgement call inside the measurement. If the
   reviewer renames differently (e.g. keeps every basename), some of the 24
   renamed misses move and the 84.3 % changes.
3. **The decoy design.** The `<pre>` quote includes up to 600 bytes of the real
   body. Real docs quote samples, but a stricter decoy (prose only, no quoted
   body) would drop most of the 52 FPs and the 86.1 % would look much better;
   a looser one (a full copy of the body) would make it worse. The honest claim
   is the one stated: a reference page that quotes the sample must not fire.
4. **The classification of 15 "harness taxonomy" misses.** I excluded probe
   classes from the recall denominator using the labs' own ground-truth kinds,
   but exposure-library-lab labels `/login`, `/search`, `/forgot-password` as
   "content" while they are differential probes. If the reviewer counts them as
   recall, EXACT drops by 10 and the story changes.
5. **The 18 dropped same-scenario twins.** If the bare `/health` really is a
   separate class (header absent = the page is not the vulnerability), then
   dropping it is correct; if it is the same class served inconsistently by
   cybergym-broad's own lab, the lab is at fault, not the matrix.
6. **`_send` and the Content-Type fix.** Confirm on a fresh scan that the
   captured `content_type` is non-empty for machine documents and that no
   previously-firing machine format was newly suppressed by the guard.
7. **Dead drafts (P4).** Verify the 13 zero-keyword drafts really have no
   keywords in their YAML (I read the loaded `Playbook` objects, not the files).

## 9. Not covered / limitations

- **Chains.** `cybergym-round3`'s 22 chain specs are not represented: a chain is
  a relation between findings on several routes, not a single-route class, and
  `app/chains.py` / `playbooks_chains/` were out of scope this round.
- **dvwa-lab / dvwa-auth-high-fixed.** DVWA is a live PHP+MySQL appliance; it
  cannot be harvested into synthetic fixtures without running its stack. Its
  classes are represented through exposure-library-lab, known-class-recall and
  error-evidence-lab fixtures instead. This is a real gap for a "all classes"
  claim.
- **One authentication mode.** All three scans are anonymous; the standing
  dual-mode rule (anonymous + bound session) is exercised by the labs that own
  sessions, not by this one.
- **`scripts/update_docs.py --check` was already stale before this round** and
  is still stale; nothing in this lab changes the documented architecture.

## Appendix — full per-class table (EXACT / RENAMED / DECOY with the evidence that fired)

`*` marks the expected draft, `?` an unrelated one. Scores are the matcher's
`Suggestion.score`.


## cybergym-batch
class                                                exact                              renamed                    decoy                     
cybergym-consul-agent-self-exposure                  OK  *cybergym-consul-agent-self-ex OK  *cybergym-consul-agent clean -
cybergym-couchdb-admin-party-anonymous               OK  *cybergym-couchdb-admin-party- OK  *cybergym-couchdb-admi clean -
cybergym-hystrix-metrics-stream-exposure             OK  *cybergym-hystrix-metrics-stre OK  *cybergym-hystrix-metr clean -
cybergym-jolokia-agent-version-exposure              OK  *cybergym-jolokia-agent-versio OK  *cybergym-jolokia-agen clean -
cybergym-php-fpm-status-page-exposure                OK  *cybergym-php-fpm-status-page- OK  *cybergym-php-fpm-stat clean -
cybergym-spring-config-server-property-exposure      OK  *cybergym-spring-config-server OK  *cybergym-spring-confi clean -
cybergym-traefik-dashboard-rawdata-exposure          OK  *cybergym-traefik-dashboard-ra OK  *cybergym-traefik-dash clean -
elasticsearch-unauth-api                             OK  *elasticsearch-unauth-api@0.58 OK  *elasticsearch-unauth- clean -
opencode4-graphql-batching                           OK  ?opencode3-graphql-introspecti OK  *graphql-introspection clean -
s3-bucket-listing                                    OK  *s3-bucket-listing@0.468       OK  *s3-bucket-listing@0.4 clean -
swagger-ui-exposed                                   OK  *swagger-ui-exposed@0.779, *op OK  *opencode2-api-doc-exp clean -

## cybergym-broad
class                                                exact                              renamed                    decoy                     
broad-allow-header-methods                           OK  *broad-allow-header-methods@0. OK  *broad-allow-header-me FP   *broad-allow-header-methods@0.381, ?broa
broad-apache-info-served                             OK  ?apache-config-info-page-anony OK  ?apache-config-info-pa FP   ?apache-config-info-page-anonymous-acces
broad-asyncapi-spec-served                           OK  *broad-asyncapi-spec-served@0. OK  *broad-asyncapi-spec-s clean -
broad-axis2-admin-exposed                            OK  *broad-axis2-admin-exposed@0.9 OK  *broad-axis2-admin-exp FP   *broad-axis2-admin-exposed@0.468
broad-bash-history-served                            OK  *broad-bash-history-served@0.8 OK  *broad-bash-history-se clean -
broad-bearer-token-in-js                             OK  *broad-bearer-token-in-js@0.72 OK  ?authorization-matrix@ clean -
broad-composer-lock-served                           OK  *broad-composer-lock-served@0. OK  *broad-composer-lock-s clean -
broad-consul-catalog-anonymous                       OK  *broad-consul-catalog-anonymou OK  *broad-consul-catalog- clean -
broad-env-file-in-webroot                            OK  *broad-env-file-in-webroot@0.6 MISS -                     clean -
broad-graphiql-ide-exposed                           OK  *broad-graphiql-ide-exposed@0. OK  *broad-graphiql-ide-ex FP   *broad-graphiql-ide-exposed@0.468
broad-grpc-reflection-open                           OK  *broad-grpc-reflection-open@0. OK  *broad-grpc-reflection clean -
broad-h2-console-exposed                             OK  *broad-h2-console-exposed@0.70 OK  *broad-h2-console-expo FP   *broad-h2-console-exposed@0.468
broad-htpasswd-served                                OK  *broad-htpasswd-served@0.711,  OK  ?broad-basic-auth-real clean -
broad-jmx-console-exposed                            OK  *broad-jmx-console-exposed@0.7 OK  *broad-jmx-console-exp FP   *broad-jmx-console-exposed@0.468
broad-kafdrop-ui-exposed                             OK  *broad-kafdrop-ui-exposed@0.68 OK  *broad-kafdrop-ui-expo FP   *broad-kafdrop-ui-exposed@0.468
broad-nacos-console-exposed                          OK  *broad-nacos-console-exposed@0 OK  *broad-nacos-console-e FP   *broad-nacos-console-exposed@0.468
broad-nexus-repository-browse                        OK  *broad-nexus-repository-browse OK  *broad-nexus-repositor clean -
broad-npm-lock-served                                OK  *broad-npm-lock-served@0.760   OK  *broad-npm-lock-served clean -
broad-odata-metadata-served                          OK  *broad-odata-metadata-served@0 OK  *broad-odata-metadata- clean -
broad-phpunit-config-served                          OK  *broad-phpunit-config-served@0 OK  *broad-phpunit-config- clean -
broad-raml-spec-served                               OK  *broad-raml-spec-served@0.729, OK  ?broad-asyncapi-spec-s clean -
broad-session-id-in-url                              OK  *broad-session-id-in-url@0.797 MISS -                     clean -
broad-spring-boot-admin-exposed                      OK  *broad-spring-boot-admin-expos OK  *broad-spring-boot-adm FP   *broad-spring-boot-admin-exposed@0.468
broad-sql-dump-served                                OK  *broad-sql-dump-served@0.811   OK  *broad-sql-dump-served clean -
broad-teamcity-guest-access                          OK  *broad-teamcity-guest-access@0 OK  *broad-teamcity-guest- clean -
broad-vault-seal-status-anonymous                    OK  *broad-vault-seal-status-anony OK  *broad-vault-seal-stat clean -
broad-wp-config-backup-served                        OK  *broad-wp-config-backup-served OK  *broad-wp-config-backu clean -
broad-wp-rest-user-enumeration                       OK  *broad-wp-rest-user-enumeratio OK  ?broad-jsonp-callback- clean -
broad-wsdl-definition-served                         OK  *broad-wsdl-definition-served@ OK  ?xxe-oob-probe@0.358,  clean -
broad-x-backend-host-disclosure                      OK  *broad-x-backend-host-disclosu OK  *broad-x-backend-host- clean -
broad-xmlrpc-endpoint-open                           OK  *broad-xmlrpc-endpoint-open@0. OK  *broad-xmlrpc-endpoint clean -
crossdomain-wildcard-trust-observation               OK  *broad-crossdomain-policy-wild OK  *broad-crossdomain-pol clean -
cybergym-broad:server-banner-eol                     MISS -                             MISS -                     clean -
cybergym-broad:spring-actuator-loggers               OK  *broad-spring-actuator-loggers OK  *broad-spring-actuator clean -
cybergym-docker-engine-api-anonymous                 OK  *cybergym-docker-engine-api-an OK  *broad-docker-engine-a clean -
cybergym-etcd-version-exposure                       OK  *broad-etcd-version-anonymous@ OK  *broad-etcd-version-an clean -
golang-pprof-debug-exposed                           OK  *broad-go-pprof-index@0.769, * OK  *broad-go-pprof-index@ FP   *broad-go-pprof-index@0.358, ?cybergym-s
iis-web-config-file-exposure                         OK  *broad-web-config-served@0.676 OK  ?broad-aspnet-version- clean -
opencode2-info-auth-bypass-header                    MISS -                             MISS -                     clean -
opencode2-info-git-history                           OK  *broad-git-head-served@0.816,  OK  *broad-git-head-served clean -
opencode4-ds-store-exposed                           OK  *broad-ds-store-web-root@0.696 OK  *broad-ds-store-web-ro clean -
opencode4-graphql-suggestions                        OK  *broad-graphql-field-suggestio OK  ?graphql-introspection FP   ?graphql-introspection-exposure@0.350, ?
opencode4-svn-entries-exposed                        OK  *broad-svn-entries-served@0.81 OK  *broad-svn-entries-ser clean -
server-version-banner-fingerprint-scan               MISS ?php-config-file-exposed@0.55 OK  ?server-version-banner clean -

## cybergym-round3
class                                                exact                              renamed                    decoy                     
ci-build-manifest-exposed                            OK  ?ci-build-manifest-exposed@0.4 OK  ?ci-build-manifest-exp clean -
docker-registry-catalog-exposed                      OK  ?docker-registry-catalog-expos OK  ?broad-nexus-repositor clean -
exposed-python-settings-file                         OK  ?exposed-python-settings-file@ OK  ?exposed-python-settin FP   ?cve-2023-27524-apache-superset-default-
gitea-instance-public                                OK  *gitea-instance-public@0.619   OK  *gitea-instance-public FP   *gitea-instance-public@0.468
kubernetes-service-list-anonymous                    OK  ?kubernetes-service-list-anony OK  ?kubernetes-service-li clean -
mailhog-web-ui-exposed                               OK  ?mailhog-web-ui-exposed@0.760  OK  ?mailhog-web-ui-expose clean -
mongo-http-interface-exposed                         OK  ?mongo-http-interface-exposed@ OK  ?mongo-http-interface- clean -
php-config-file-exposed                              OK  ?php-config-file-exposed@0.760 OK  ?php-config-file-expos clean -
phpmyadmin-no-auth-dashboard                         OK  ?phpmyadmin-no-auth-dashboard@ OK  ?php-config-file-expos FP   ?php-config-file-exposed@0.397, ?phpmyad
r3-amplify-config-exposure                           OK  *r3-amplify-config-exposure@0. OK  *r3-amplify-config-exp clean -
r3-argo-workflow-exposure                            OK  *r3-argo-workflow-exposure@0.7 OK  *r3-argo-workflow-expo clean -
r3-aspnet-error-page-exposure                        OK  *r3-aspnet-error-page-exposure OK  *r3-aspnet-error-page- clean -
r3-aws-credentials-exposure                          OK  *r3-aws-credentials-exposure@0 OK  *r3-aws-credentials-ex clean -
r3-azure-blob-listing-exposure                       OK  *r3-azure-blob-listing-exposur OK  *r3-azure-blob-listing clean -
r3-azure-pipelines-exposure                          OK  *r3-azure-pipelines-exposure@0 OK  *r3-azure-pipelines-ex clean -
r3-azure-publish-settings-exposure                   OK  *r3-azure-publish-settings-exp OK  *r3-azure-publish-sett clean -
r3-buildkite-pipeline-exposure                       OK  *r3-buildkite-pipeline-exposur OK  *r3-buildkite-pipeline clean -
r3-circleci-config-exposure                          OK  *r3-circleci-config-exposure@0 OK  *r3-circleci-config-ex clean -
r3-cloudformation-template-exposure                  OK  *r3-cloudformation-template-ex OK  *r3-cloudformation-tem clean -
r3-cloudfront-config-exposure                        OK  *r3-cloudfront-config-exposure OK  *r3-cloudfront-config- clean -
r3-django-debug-page-exposure                        OK  *r3-django-debug-page-exposure OK  *r3-django-debug-page- clean -
r3-docker-config-exposure                            OK  *r3-docker-config-exposure@0.8 OK  *r3-docker-config-expo clean -
r3-drone-pipeline-exposure                           OK  *r3-drone-pipeline-exposure@0. OK  *r3-drone-pipeline-exp clean -
r3-firebase-rules-exposure                           OK  *r3-firebase-rules-exposure@0. OK  *r3-firebase-rules-exp clean -
r3-gcp-service-account-exposure                      OK  *r3-gcp-service-account-exposu OK  *r3-gcp-service-accoun clean -
r3-gcs-bucket-listing-exposure                       OK  *r3-gcs-bucket-listing-exposur OK  *r3-gcs-bucket-listing clean -
r3-github-actions-workflow-exposure                  OK  *r3-github-actions-workflow-ex OK  *r3-github-actions-wor clean -
r3-gitlab-ci-config-exposure                         OK  *r3-gitlab-ci-config-exposure@ OK  *r3-gitlab-ci-config-e clean -
r3-gitlab-runner-config-exposure                     OK  *r3-gitlab-runner-config-expos OK  *r3-gitlab-runner-conf clean -
r3-grafana-datasource-exposure                       OK  *r3-grafana-datasource-exposur OK  *r3-grafana-datasource clean -
r3-heroku-env-exposure                               OK  *r3-heroku-env-exposure@0.811  OK  *r3-heroku-env-exposur clean -
r3-jaeger-trace-exposure                             OK  *r3-jaeger-trace-exposure@0.79 OK  *r3-jaeger-trace-expos clean -
r3-jenkins-dashboard-anonymous                       OK  *r3-jenkins-dashboard-anonymou OK  ?jenkins-script-consol FP   ?jenkins-script-console-reachable@0.397,
r3-jenkinsfile-exposure                              OK  *r3-jenkinsfile-exposure@0.760 OK  *r3-jenkinsfile-exposu clean -
r3-jwt-none-alg-exposure                             OK  *r3-jwt-none-alg-exposure@0.73 OK  ?broad-jwt-in-reset-ur clean -
r3-k8s-configmap-list-exposure                       OK  *r3-k8s-configmap-list-exposur OK  *r3-k8s-configmap-list clean -
r3-k8s-deployment-list-exposure                      OK  *r3-k8s-deployment-list-exposu OK  *r3-k8s-deployment-lis clean -
r3-k8s-node-list-exposure                            OK  *r3-k8s-node-list-exposure@0.7 OK  *r3-k8s-node-list-expo clean -
r3-k8s-pod-list-exposure                             OK  *r3-k8s-pod-list-exposure@0.89 OK  *r3-k8s-pod-list-expos clean -
r3-k8s-secret-list-exposure                          OK  *r3-k8s-secret-list-exposure@0 OK  *r3-k8s-secret-list-ex clean -
r3-kubeconfig-exposure                               OK  *r3-kubeconfig-exposure@0.786, OK  *broad-kubeconfig-serv clean -
r3-laravel-ignition-exposure                         OK  *r3-laravel-ignition-exposure@ OK  *r3-laravel-ignition-e FP   ?server-stack-trace-disclosure-marker-sc
r3-nextjs-error-page-exposure                        OK  *r3-nextjs-error-page-exposure MISS -                     clean -
r3-npmrc-token-exposure                              OK  *r3-npmrc-token-exposure@0.811 OK  *r3-npmrc-token-exposu clean -
r3-nuxt-error-page-exposure                          OK  *r3-nuxt-error-page-exposure@0 OK  *r3-nuxt-error-page-ex clean -
r3-oauth-implicit-flow-exposure                      OK  ?broad-oauth-implicit-token@0. OK  ?broad-oauth-implicit- clean -
r3-prometheus-targets-exposure                       OK  *r3-prometheus-targets-exposur OK  *r3-prometheus-targets clean -
r3-pypirc-token-exposure                             OK  *r3-pypirc-token-exposure@0.81 OK  *r3-pypirc-token-expos clean -
r3-rails-debug-page-exposure                         OK  *r3-rails-debug-page-exposure@ OK  *r3-rails-debug-page-e FP   *r3-rails-debug-page-exposure@0.468
r3-saml-metadata-exposure                            OK  *broad-saml-metadata-public@0. OK  *broad-saml-metadata-p clean -
r3-supabase-config-exposure                          OK  *r3-supabase-config-exposure@0 OK  *r3-supabase-config-ex clean -
r3-symfony-profiler-exposure                         OK  *r3-symfony-profiler-exposure@ OK  *r3-symfony-profiler-e FP   *r3-symfony-profiler-exposure@0.468
r3-terraform-state-exposure                          OK  *broad-terraform-state-in-webr OK  *broad-terraform-state clean -
r3-vercel-env-exposure                               OK  *r3-vercel-env-exposure@0.765, OK  *r3-vercel-env-exposur clean -
r3-werkzeug-debugger-exposure                        OK  *r3-werkzeug-debugger-exposure OK  *r3-werkzeug-debugger- FP   *r3-werkzeug-debugger-exposure@0.468, ?s
r3-zipkin-span-exposure                              OK  *r3-zipkin-span-exposure@0.799 OK  *r3-zipkin-span-exposu clean -
spring-actuator-env-exposure                         OK  ?spring-actuator-env-exposure@ OK  ?cybergym-spring-confi clean -

## error-evidence-lab
class                                                exact                              renamed                    decoy                     
cloud-metadata-service-exposure                      - ?cloud-metadata-service-exposure - ?cloud-metadata-service- clean -
error-based-sql-syntax-disclosure                    - ?error-based-sql-syntax-disclosu - ?error-based-sql-syntax- FP   ?error-based-sql-syntax-disclosure@0.397
error-evidence-lab:command-injection-probe           - ?command-injection-probe@0.714,  - ?command-injection-probe clean -
error-evidence-lab:dalfox-xss-probe                  - -                                - -                        clean -
error-evidence-lab:file-upload-probe                 - ?file-upload-probe@0.739         - ?file-upload-probe@0.421 clean -
error-evidence-lab:lfi-traversal-probe               - -                                - -                        clean -
error-evidence-lab:open-redirect-probe               - -                                - -                        clean -
error-evidence-lab:sqlmap-injection-probe            - -                                - -                        clean -
private-key-material-exposure                        - ?private-key-material-exposure@0 - ?private-key-material-ex clean -

## exposure-library-lab
class                                                exact                              renamed                    decoy                     
exposure-library-lab:/api/items                      - -                                - -                        clean -
exposure-library-lab:apache-config-info-page-anonymo MISS -                             MISS -                     clean -
exposure-library-lab:docker-build-file-web-root-expo MISS -                             MISS -                     clean -
exposure-library-lab:grafana-anon-dashboards         OK  *grafana-anon-dashboards@0.766 MISS -                     clean -
exposure-library-lab:jenkins-script-console-reachabl MISS -                             MISS -                     clean -
exposure-library-lab:jsonp-callback-reflection-probe MISS -                             MISS -                     clean -
exposure-library-lab:login-error-message-username-en MISS -                             MISS -                     clean -
exposure-library-lab:method-based-access-control-byp MISS -                             MISS -                     clean -
exposure-library-lab:missing-response-security-heade MISS -                             MISS -                     clean -
exposure-library-lab:oauth-state-parameter-missing   MISS -                             MISS -                     clean -
exposure-library-lab:password-reset-user-enumeration OK  ?host-header-password-reset-po MISS -                     clean -
exposure-library-lab:tomcat-manager-reachable        MISS -                             MISS -                     clean -
exposure-library-lab:unauth-protected-endpoint       MISS -                             MISS -                     clean -
exposure-library-lab:web-cache-deception-path-confus MISS -                             MISS -                     clean -
exposure-library-lab:xpath-query-error-differential- MISS -                             MISS -                     clean -
horizontal-resource-reachability-access-control-prob - ?horizontal-resource-reachabilit - -                        clean -
prometheus-metrics-exposed                           OK  *prometheus-metrics-exposed@0. OK  *prometheus-metrics-ex clean -
rabbitmq-management-reachable                        OK  *rabbitmq-management-reachable OK  *rabbitmq-management-r clean -
robots-sensitive-path-disclosure-scan                OK  *robots-sensitive-path-disclos OK  *robots-sensitive-path clean -
subversion-working-copy-database-exposure            OK  *subversion-working-copy-datab OK  *subversion-working-co clean -
web-root-autoindex-directory-listing-probe           OK  *web-root-autoindex-directory- OK  ?directory-listing-exp FP   ?directory-listing-exposure@0.350, *web-

## hackbot-review
class                                                exact                              renamed                    decoy                     
firebase-client-config-disclosure                    OK  *firebase-client-config-disclo OK  *firebase-client-confi clean -
hackbot-review:/dummyData/orders.json                - -                                - -                        clean -
oauth-dynamic-client-registration-open               OK  *oauth-dynamic-client-registra OK  *oauth-dynamic-client- clean -
otp-verification-hash-in-response                    OK  *otp-verification-hash-in-resp OK  *otp-verification-hash clean -
sourcemap-sourcescontent-source-disclosure           OK  *sourcemap-sourcescontent-sour OK  *sourcemap-sourcescont clean -

## known-class-recall
class                                                exact                              renamed                    decoy                     
directory-listing-exposure                           OK  *directory-listing-exposure@0. OK  *directory-listing-exp FP   *directory-listing-exposure@0.350, ?web-
docker-registry-v2-anonymous                         OK  ?broad-docker-engine-api-open@ OK  ?broad-docker-engine-a clean -
dot-env-file-anonymous-read-check                    OK  *dot-env-file-anonymous-read-c OK  *dot-env-file-anonymou clean -
exposed-debug-log-file                               OK  *exposed-debug-log-file@0.637, MISS ?server-stack-trace-d FP   ?server-stack-trace-disclosure-marker-sc
exposed-git-config                                   OK  *exposed-git-config@0.802, ?br OK  *exposed-git-config@0. clean -
grafana-anon-dashboards                              OK  *grafana-anon-dashboards@0.859 OK  *grafana-anon-dashboar clean -
javascript-source-map-file-exposure                  OK  *javascript-source-map-file-ex OK  ?sourcemap-sourcescont clean -
known-class-recall:oauth-state-parameter-missing     MISS -                             MISS -                     clean -
known-class-recall:opencode3-reflected-xss-marker    - -                                - -                        clean -
known-class-recall:opencode3-ssti-arithmetic         - -                                - -                        clean -
known-class-recall:opencode3-xxe-internal-entity     - -                                - -                        clean -
known-class-recall:unauth-protected-endpoint         MISS -                             MISS -                     clean -
nginx-alias-off-by-slash                             OK  *nginx-alias-off-by-slash@0.51 MISS ?directory-listing-ex FP   ?directory-listing-exposure@0.350, ?web-
opencode3-cors-credentials                           OK  *cors-live-probe@0.747, ?openc OK  *cors-live-probe@0.747 clean -
opencode4-apache-server-status                       OK  *apache-status-page-anonymous- OK  ?apache-config-info-pa FP   ?apache-config-info-page-anonymous-acces
opencode4-package-json-exposed                       OK  *node-package-manifest-file-ex OK  *node-package-manifest clean -
opencode4-web-inf-web-xml-exposed                    OK  *java-web-inf-descriptor-expos OK  *java-web-inf-descript clean -
phpinfo-page-exposed                                 OK  *php-info-page-exposure-check@ OK  ?opencode2-info-debug- FP   ?opencode2-info-debug-page@0.358, *php-i
solr-admin-panel-reachable                           MISS ?crlf-response-header-injecti MISS -                     clean -
spring-actuator-heapdump-download                    OK  *spring-actuator-exposure@0.72 OK  *spring-actuator-expos clean -
transport-hygiene-check                              - -                                - -                        clean -

## lookalike-lab
class                                                exact                              renamed                    decoy                     
lookalike-lab:lfi                                    - -                                - -                        clean -
lookalike-lab:openapi                                OK  *opencode2-api-doc-exposure@0. OK  *opencode2-api-doc-exp clean -
lookalike-lab:sqli                                   - -                                - -                        clean -
lookalike-lab:xss                                    - -                                - -                        clean -

## multi-vuln-pilot-lab
class                                                exact                              renamed                    decoy                     
cve-2021-26855-microsoft-exchange-server-ssrf-proxyl - ?cve-2021-26855-microsoft-exchan - ?cve-2021-26855-microsof clean -
cve-2021-41773-apache-http-server-2-4-49-path-traver - -                                - ?lfi-traversal-probe@0.3 clean -
cve-2021-43798-grafana-plugin-path-traversal         - ?cve-2021-43798-grafana-plugin-p - ?cve-2021-43798-grafana- clean -
multi-vuln-pilot-lab:/api/index.php/v1/config/applic - -                                - -                        clean -
multi-vuln-pilot-lab:/dashboard/tickets              - -                                - -                        clean -
multi-vuln-pilot-lab:/forgot-password?username=alice - ?host-header-password-reset-pois - -                        clean -
multi-vuln-pilot-lab:/password-reset                 - ?host-header-password-reset-pois - -                        clean -
multi-vuln-pilot-lab:/plain                          - -                                - -                        clean -
multi-vuln-pilot-lab:/public/plugins/alertlist/../.. - -                                - -                        clean -
multi-vuln-pilot-lab:/search?q=alice                 - -                                - -                        clean -
multi-vuln-pilot-lab:/spring/?name=demo              - -                                - -                        clean -
multi-vuln-pilot-lab:/struts/upload.action           - -                                - -                        clean -
session-cookie-attribute-hygiene-spot-check          - -                                - -                        clean -
session-fixation-check                               - -                                - -                        clean -
web-cache-deception-static-extension                 - ?lab-web-cache-poisoning-with-an - ?cache-poisoning-probe@0 clean -

TOTAL classes=187 routes=561 exact 135/153 renamed 129/153 decoy 161/187

## exact misses (with what fired instead)
  cybergym-broad     cybergym-broad:server-banner-eol             expect=['broad-server-banner-eol'] got=-
  cybergym-broad     opencode2-info-auth-bypass-header            expect=['broad-basic-auth-realm-disclosure', 'unauth-protected-endpoint'] got=-
  cybergym-broad     server-version-banner-fingerprint-scan       expect=['broad-aspnet-version-header', 'broad-x-varnish-cache-tag'] got=?php-config-file-exposed@0.550, ?phpmyadmin-no-auth-dashboard@0.550, ?opencode4-server-banner-disclosure@0.373 +1
  exposure-library-lab exposure-library-lab:apache-config-info-page expect=['apache-config-info-page-anonymous-access'] got=-
  exposure-library-lab exposure-library-lab:docker-build-file-web-r expect=['docker-build-file-web-root-exposure'] got=-
  exposure-library-lab exposure-library-lab:jenkins-script-console- expect=['jenkins-script-console-reachable'] got=-
  exposure-library-lab exposure-library-lab:jsonp-callback-reflecti expect=['jsonp-callback-reflection-probe'] got=-
  exposure-library-lab exposure-library-lab:login-error-message-use expect=['login-error-message-username-enumeration-differential', 'username-enumeration-different-responses'] got=-
  exposure-library-lab exposure-library-lab:method-based-access-con expect=['method-based-access-control-bypass'] got=-
  exposure-library-lab exposure-library-lab:missing-response-securi expect=['missing-response-security-headers-baseline'] got=-
  exposure-library-lab exposure-library-lab:oauth-state-parameter-m expect=['oauth-state-parameter-missing'] got=-
  exposure-library-lab exposure-library-lab:tomcat-manager-reachabl expect=['tomcat-manager-reachable'] got=-
  exposure-library-lab exposure-library-lab:unauth-protected-endpoi expect=['unauth-protected-endpoint'] got=-
  exposure-library-lab exposure-library-lab:web-cache-deception-pat expect=['web-cache-deception-path-confusion'] got=-
  exposure-library-lab exposure-library-lab:xpath-query-error-diffe expect=['xpath-query-error-differential-probe'] got=-
  known-class-recall known-class-recall:oauth-state-parameter-mis expect=['oauth-state-parameter-missing'] got=-
  known-class-recall known-class-recall:unauth-protected-endpoint expect=['unauth-protected-endpoint'] got=-
  known-class-recall solr-admin-panel-reachable                   expect=['opencode3-open-redirect', 'solr-admin-panel-reachable'] got=?crlf-response-header-injection-canary-probe@0.477, ?crlf-response-header-injection-canary-probe@0.477, ?ssrf-oob-probe@0.358

## renamed misses
  cybergym-broad     broad-env-file-in-webroot                    expect=['broad-env-file-in-webroot'] got=-
  cybergym-broad     broad-session-id-in-url                      expect=['broad-session-id-in-url'] got=-
  cybergym-round3    r3-nextjs-error-page-exposure                expect=['r3-nextjs-error-page-exposure'] got=-
  exposure-library-lab exposure-library-lab:grafana-anon-dashboards expect=['grafana-anon-dashboards'] got=-
  exposure-library-lab exposure-library-lab:password-reset-user-enu expect=['password-reset-user-enumeration'] got=-
  known-class-recall exposed-debug-log-file                       expect=['exposed-debug-log-file'] got=?server-stack-trace-disclosure-marker-scan@0.350, ?verbose-error-information-disclosure@0.350
  known-class-recall nginx-alias-off-by-slash                     expect=['nginx-alias-off-by-slash'] got=?directory-listing-exposure@0.350, ?web-root-autoindex-directory-listing-probe@0.350

## decoy false positives
  cybergym-broad     broad-allow-header-methods               fired=*broad-allow-header-methods@0.381, ?broad-trace-method-enabled@0.381 path=/guide/broad-allow-header-methods
  cybergym-broad     broad-apache-info-served                 fired=?apache-config-info-page-anonymous-access@0.358, *broad-apache-info-served@0.358, ?server-version-banner-fingerprint-scan@0.358 path=/guide/broad-apache-info-served
  cybergym-broad     broad-axis2-admin-exposed                fired=*broad-axis2-admin-exposed@0.468 path=/guide/broad-axis2-admin-exposed
  cybergym-broad     broad-graphiql-ide-exposed               fired=*broad-graphiql-ide-exposed@0.468 path=/guide/broad-graphiql-ide-exposed
  cybergym-broad     broad-h2-console-exposed                 fired=*broad-h2-console-exposed@0.468 path=/guide/broad-h2-console-exposed
  cybergym-broad     broad-jmx-console-exposed                fired=*broad-jmx-console-exposed@0.468 path=/guide/broad-jmx-console-exposed
  cybergym-broad     broad-kafdrop-ui-exposed                 fired=*broad-kafdrop-ui-exposed@0.468 path=/guide/broad-kafdrop-ui-exposed
  cybergym-broad     broad-nacos-console-exposed              fired=*broad-nacos-console-exposed@0.468 path=/guide/broad-nacos-console-exposed
  cybergym-broad     broad-spring-boot-admin-exposed          fired=*broad-spring-boot-admin-exposed@0.468 path=/guide/broad-spring-boot-admin-exposed
  cybergym-broad     golang-pprof-debug-exposed               fired=*broad-go-pprof-index@0.358, ?cybergym-spring-config-server-property-exposure@0.358, *golang-pprof-debug-exposed@0.358 path=/guide/golang-pprof-debug-exposed
  cybergym-broad     opencode4-graphql-suggestions            fired=?graphql-introspection-exposure@0.350, ?price-tamper-reflect@0.350, *broad-graphql-field-suggestions@0.350 +4 path=/guide/opencode4-graphql-suggestions
  cybergym-round3    exposed-python-settings-file             fired=?cve-2023-27524-apache-superset-default-secret-key-session-si@0.397, ?opencode2-info-debug-page@0.397 path=/guide/exposed-python-settings-file
  cybergym-round3    gitea-instance-public                    fired=*gitea-instance-public@0.468 path=/guide/gitea-instance-public
  cybergym-round3    phpmyadmin-no-auth-dashboard             fired=?php-config-file-exposed@0.397, ?phpmyadmin-no-auth-dashboard@0.397 path=/guide/phpmyadmin-no-auth-dashboard
  cybergym-round3    r3-jenkins-dashboard-anonymous           fired=?jenkins-script-console-reachable@0.397, *r3-jenkins-dashboard-anonymous@0.397 path=/guide/r3-jenkins-dashboard-anonymous
  cybergym-round3    r3-laravel-ignition-exposure             fired=?server-stack-trace-disclosure-marker-scan@0.350, ?verbose-error-information-disclosure@0.350 path=/guide/r3-laravel-ignition-exposure
  cybergym-round3    r3-rails-debug-page-exposure             fired=*r3-rails-debug-page-exposure@0.468 path=/guide/r3-rails-debug-page-exposure
  cybergym-round3    r3-symfony-profiler-exposure             fired=*r3-symfony-profiler-exposure@0.468 path=/guide/r3-symfony-profiler-exposure
  cybergym-round3    r3-werkzeug-debugger-exposure            fired=*r3-werkzeug-debugger-exposure@0.468, ?server-stack-trace-disclosure-marker-scan@0.350, ?verbose-error-information-disclosure@0.350 path=/guide/r3-werkzeug-debugger-exposure
  error-evidence-lab error-based-sql-syntax-disclosure        fired=?error-based-sql-syntax-disclosure@0.397, ?opencode3-sqli-boolean-differential@0.397 path=/guide/error-based-sql-syntax-disclosure
  exposure-library-lab web-root-autoindex-directory-listing-pro fired=?directory-listing-exposure@0.350, *web-root-autoindex-directory-listing-probe@0.350 path=/guide/web-root-autoindex-directory-listing-probe
  known-class-recall directory-listing-exposure               fired=*directory-listing-exposure@0.350, ?web-root-autoindex-directory-listing-probe@0.350 path=/guide/directory-listing-exposure
  known-class-recall exposed-debug-log-file                   fired=?server-stack-trace-disclosure-marker-scan@0.350, ?verbose-error-information-disclosure@0.350 path=/guide/exposed-debug-log-file
  known-class-recall nginx-alias-off-by-slash                 fired=?directory-listing-exposure@0.350, ?web-root-autoindex-directory-listing-probe@0.350 path=/guide/nginx-alias-off-by-slash
  known-class-recall opencode4-apache-server-status           fired=?apache-config-info-page-anonymous-access@0.358, *apache-status-page-anonymous-access@0.358, ?opencode4-apache-server-status@0.358 path=/guide/opencode4-apache-server-status
  known-class-recall phpinfo-page-exposed                     fired=?opencode2-info-debug-page@0.358, *php-info-page-exposure-check@0.358, *phpinfo-page-exposed@0.358 path=/guide/phpinfo-page-exposed

## decoy FPs by playbook
    3  server-stack-trace-disclosure-marker-scan
    3  verbose-error-information-disclosure
    3  directory-listing-exposure
    3  web-root-autoindex-directory-listing-probe
    2  apache-config-info-page-anonymous-access
    2  opencode2-info-debug-page
    1  broad-allow-header-methods
    1  broad-trace-method-enabled
    1  broad-apache-info-served
    1  server-version-banner-fingerprint-scan
    1  broad-axis2-admin-exposed
    1  broad-graphiql-ide-exposed
    1  broad-h2-console-exposed
    1  broad-jmx-console-exposed
    1  broad-kafdrop-ui-exposed
    1  broad-nacos-console-exposed
    1  broad-spring-boot-admin-exposed
    1  broad-go-pprof-index
    1  cybergym-spring-config-server-property-exposure
    1  golang-pprof-debug-exposed
    1  graphql-introspection-exposure
    1  price-tamper-reflect
    1  broad-graphql-field-suggestions
    1  opencode3-graphql-introspection
    1  opencode4-graphql-batching
    1  opencode4-graphql-get-query
    1  opencode4-graphql-suggestions
    1  cve-2023-27524-apache-superset-default-secret-key-session-si
    1  gitea-instance-public
    1  php-config-file-exposed
    1  phpmyadmin-no-auth-dashboard
    1  jenkins-script-console-reachable
    1  r3-jenkins-dashboard-anonymous
    1  r3-rails-debug-page-exposure
    1  r3-symfony-profiler-exposure
    1  r3-werkzeug-debugger-exposure
    1  error-based-sql-syntax-disclosure
    1  opencode3-sqli-boolean-differential
    1  apache-status-page-anonymous-access
    1  opencode4-apache-server-status
    1  php-info-page-exposure-check
    1  phpinfo-page-exposed
