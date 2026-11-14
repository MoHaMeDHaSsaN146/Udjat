# Round 3 — broad single-step batch (author's own numbers, not yet independently reviewed)

Everything below is my own measurement, **not** independently reviewed. Rounds 1  
and 2 both found real defects in work I had measured myself; assume the same  
here and check the section 6 list first.

Reproduce:

```
python labs/cybergym-broad/make_drafts.py --write          # 56 drafts, self-checks included
python labs/cybergym-broad/run_broad.py --label mine       # full: lab + scan + measure
python labs/cybergym-broad/run_broad.py --reuse --label mine
python labs/cybergym-broad/ab_regression.py --all          # regression on pre-existing labs
python labs/cybergym-broad/exp_rejected_fixes.py           # the two fixes I rejected
python labs/cybergym-broad/exp_body_formats_required.py    # the fix I measured, not shipped
```

Lab: `labs/cybergym-broad/` — 56 positives + 29 near-misses across four loopback  
hosts (127.0.0.1–4, port 80). Project: `cybergym-broad`. Every scenario is  
invented; `source` and `notes` on every draft say so, `tier: draft`,  
`auto_try: false`, no CVE or advisory attribution.

## Headline

```
scenarios 56 · fired 53 · missed 3 · decoys 29 · decoy false positives 2
findings 118 · suggestions 135 · formats in engine 132 · distinct formats matched 41
also matched by a pre-existing library draft: 29 of 56
regression: 22 suggestions added, 0 removed across 5 pre-existing labs
```

The two decoy false positives are **deliberate**: they are the known
single-token failure mode, reproduced inside my own lab so it is measured on
every run instead of being discovered once by accident. Section 2 says which,
and section 3 gives the measured fix.

The three misses are **not** fixture problems. All three are places where the  
current engine cannot express the evidence at all — see section 5.

## Why these 56

The brief named six families: cloud misconfig, CI/CD, API-specific,  
container/orchestration, framework debug/admin surfaces, and passive  
auth/session weaknesses. The first draft of this table had 48 scenarios and  
**none** of the first three families — I audited the table against the brief and  
added 8 more (terraform state, kubeconfig, etcd, Consul catalog, Vault health,  
Docker Engine API, Nexus, TeamCity) on products the parallel round-3 batch does  
not use, so the two labs share no fixture even where they share a family.

Three of those 8 were rejected before writing: a Cognito identity-pool check  
(no passive GET exposes it — the pool id only appears after a POST), an S3  
bucket listing (the format already exists and the parallel batch owns the  
fixture), and a GitLab CI lint endpoint (the only signal is that the route  
answers, which is Tier A and cannot admit a suggestion on its own).

## 1. The 56 scenarios

`evidence` is what the matcher had to work with: a strong body format (floors a  
suggestion alone), a weak format (needs corroboration), or a header/URL only.

### API behaviour (1)

| scenario                 | stack      | format | evidence        | result | score |
| ------------------------ | ---------- | ------ | --------------- | ------ | ----- |
| `jsonp-callback-enabled` | REST/JSONP | —      | header/url only | fired  | 0.63  |

### API descriptor (7)

| scenario                    | stack     | format              | evidence      | result | score |
| --------------------------- | --------- | ------------------- | ------------- | ------ | ----- |
| `wsdl-definition-served`    | SOAP/.NET | wsdl-definition     | strong format | fired  | 0.81  |
| `odata-metadata-served`     | OData     | odata-metadata      | strong format | fired  | 0.86  |
| `grpc-reflection-open`      | gRPC      | grpc-reflection     | strong format | fired  | 0.85  |
| `graphql-field-suggestions` | GraphQL   | graphql-suggestions | strong format | fired  | 0.59  |
| `graphiql-ide-exposed`      | GraphQL   | graphiql-ui         | weak format   | fired  | 0.69  |
| `raml-spec-served`          | RAML      | raml-spec           | strong format | fired  | 0.73  |
| `asyncapi-spec-served`      | AsyncAPI  | asyncapi-spec       | strong format | fired  | 0.76  |

### CI/CD exposure (2)

| scenario                  | stack          | format             | evidence      | result | score |
| ------------------------- | -------------- | ------------------ | ------------- | ------ | ----- |
| `nexus-repository-browse` | Sonatype Nexus | nexus-repositories | strong format | fired  | 0.91  |
| `teamcity-guest-access`   | TeamCity       | teamcity-guest     | strong format | fired  | 0.83  |

### admin console (5)

| scenario                    | stack       | format            | evidence      | result | score |
| --------------------------- | ----------- | ----------------- | ------------- | ------ | ----- |
| `kafdrop-ui-exposed`        | Kafka       | kafdrop-ui        | strong format | fired  | 0.69  |
| `spring-boot-admin-exposed` | Spring Boot | spring-boot-admin | strong format | fired  | 0.76  |
| `jmx-console-exposed`       | JBoss       | jmx-console       | strong format | fired  | 0.76  |
| `axis2-admin-exposed`       | Axis2       | axis2-admin       | strong format | fired  | 0.93  |
| `nacos-console-exposed`     | Nacos       | nacos-console     | strong format | fired  | 0.76  |

### auth flow (1)

| scenario               | stack     | format         | evidence      | result | score |
| ---------------------- | --------- | -------------- | ------------- | ------ | ----- |
| `oauth-implicit-token` | OAuth 2.0 | oauth-implicit | strong format | missed | —     |

### auth scheme (1)

| scenario                      | stack  | format | evidence        | result | score |
| ----------------------------- | ------ | ------ | --------------- | ------ | ----- |
| `basic-auth-realm-disclosure` | Apache | —      | header/url only | missed | —     |

### backup exposure (1)

| scenario          | stack | format   | evidence      | result | score |
| ----------------- | ----- | -------- | ------------- | ------ | ----- |
| `sql-dump-served` | MySQL | sql-dump | strong format | fired  | 0.84  |

### build leftover (6)

| scenario                | stack        | format         | evidence      | result | score |
| ----------------------- | ------------ | -------------- | ------------- | ------ | ----- |
| `ds-store-web-root`     | macOS upload | ds-store       | strong format | fired  | 0.70  |
| `svn-entries-served`    | Subversion   | svn-entries    | strong format | fired  | 0.85  |
| `git-head-served`       | git          | git-head       | strong format | fired  | 0.84  |
| `htpasswd-served`       | Apache       | htpasswd-file  | strong format | fired  | 0.71  |
| `bash-history-served`   | Linux        | bash-history   | weak format   | fired  | 0.84  |
| `phpunit-config-served` | PHP          | phpunit-config | strong format | fired  | 0.76  |

### cache layer (1)

| scenario              | stack   | format | evidence        | result | score |
| --------------------- | ------- | ------ | --------------- | ------ | ----- |
| `x-varnish-cache-tag` | Varnish | —      | header/url only | fired  | 0.44  |

### cloud misconfig (2)

| scenario                      | stack           | format          | evidence      | result | score |
| ----------------------------- | --------------- | --------------- | ------------- | ------ | ----- |
| `terraform-state-in-webroot`  | Terraform / AWS | terraform-state | strong format | fired  | 0.89  |
| `vault-seal-status-anonymous` | HashiCorp Vault | vault-status    | strong format | fired  | 0.84  |

### config backup (1)

| scenario                  | stack     | format           | evidence      | result | score |
| ------------------------- | --------- | ---------------- | ------------- | ------ | ----- |
| `wp-config-backup-served` | WordPress | wp-config-backup | strong format | fired  | 0.73  |

### config exposure (2)

| scenario              | stack       | format     | evidence      | result | score |
| --------------------- | ----------- | ---------- | ------------- | ------ | ----- |
| `web-config-served`   | IIS/ASP.NET | web-config | strong format | fired  | 0.68  |
| `env-file-in-webroot` | generic     | dot-env    | weak format   | fired  | 0.76  |

### container/orchestration (4)

| scenario                   | stack            | format            | evidence      | result | score |
| -------------------------- | ---------------- | ----------------- | ------------- | ------ | ----- |
| `kubeconfig-served`        | Kubernetes       | kubeconfig        | strong format | fired  | 0.73  |
| `etcd-version-anonymous`   | etcd             | etcd-version      | strong format | fired  | 0.80  |
| `consul-catalog-anonymous` | HashiCorp Consul | consul-catalog    | strong format | fired  | 0.81  |
| `docker-engine-api-open`   | Docker Engine    | docker-engine-api | strong format | fired  | 0.86  |

### cross-domain policy (1)

| scenario                      | stack             | format             | evidence      | result | score |
| ----------------------------- | ----------------- | ------------------ | ------------- | ------ | ----- |
| `crossdomain-policy-wildcard` | Flash/Silverlight | crossdomain-policy | strong format | fired  | 0.73  |

### debug console (1)

| scenario             | stack     | format     | evidence      | result | score |
| -------------------- | --------- | ---------- | ------------- | ------ | ----- |
| `h2-console-exposed` | H2/Spring | h2-console | strong format | fired  | 0.70  |

### debug endpoint (3)

| scenario                  | stack       | format      | evidence        | result | score |
| ------------------------- | ----------- | ----------- | --------------- | ------ | ----- |
| `go-pprof-index`          | Go          | go-pprof    | strong format   | fired  | 0.80  |
| `apache-info-served`      | Apache      | apache-info | strong format   | fired  | 0.71  |
| `spring-actuator-loggers` | Spring Boot | —           | header/url only | fired  | 0.90  |

### dependency manifest (2)

| scenario               | stack   | format        | evidence      | result | score |
| ---------------------- | ------- | ------------- | ------------- | ------ | ----- |
| `composer-lock-served` | PHP     | composer-lock | strong format | fired  | 0.71  |
| `npm-lock-served`      | Node.js | npm-lock      | strong format | fired  | 0.76  |

### federation metadata (1)

| scenario               | stack | format        | evidence      | result | score |
| ---------------------- | ----- | ------------- | ------------- | ------ | ----- |
| `saml-metadata-public` | SAML  | saml-metadata | strong format | fired  | 0.82  |

### internal host disclosure (1)

| scenario                    | stack | format | evidence        | result | score |
| --------------------------- | ----- | ------ | --------------- | ------ | ----- |
| `x-backend-host-disclosure` | nginx | —      | header/url only | fired  | 0.69  |

### legacy API (1)

| scenario               | stack     | format          | evidence      | result | score |
| ---------------------- | --------- | --------------- | ------------- | ------ | ----- |
| `xmlrpc-endpoint-open` | WordPress | xmlrpc-endpoint | strong format | fired  | 0.76  |

### method exposure (2)

| scenario               | stack  | format | evidence        | result | score |
| ---------------------- | ------ | ------ | --------------- | ------ | ----- |
| `allow-header-methods` | REST   | —      | header/url only | fired  | 0.68  |
| `trace-method-enabled` | Apache | —      | header/url only | fired  | 0.38  |

### session in URL (1)

| scenario            | stack        | format         | evidence      | result | score |
| ------------------- | ------------ | -------------- | ------------- | ------ | ----- |
| `session-id-in-url` | Java servlet | jsessionid-url | strong format | fired  | 0.80  |

### token in URL (3)

| scenario                 | stack         | format | evidence        | result | score |
| ------------------------ | ------------- | ------ | --------------- | ------ | ----- |
| `jwt-in-reset-url`       | SaaS app      | —      | header/url only | fired  | 0.81  |
| `api-key-in-query`       | REST          | —      | header/url only | fired  | 0.69  |
| `signed-url-long-expiry` | S3-compatible | —      | header/url only | fired  | 0.85  |

### token in asset (1)

| scenario             | stack | format          | evidence      | result | score |
| -------------------- | ----- | --------------- | ------------- | ------ | ----- |
| `bearer-token-in-js` | SPA   | bearer-token-js | strong format | fired  | 0.81  |

### user enumeration (1)

| scenario                   | stack     | format        | evidence      | result | score |
| -------------------------- | --------- | ------------- | ------------- | ------ | ----- |
| `wp-rest-user-enumeration` | WordPress | wp-rest-users | strong format | fired  | 0.77  |

### version disclosure (4)

| scenario                  | stack   | format | evidence        | result | score |
| ------------------------- | ------- | ------ | --------------- | ------ | ----- |
| `x-powered-by-version`    | PHP     | —      | header/url only | fired  | 0.53  |
| `server-banner-eol`       | Apache  | —      | header/url only | missed | —     |
| `aspnet-version-header`   | ASP.NET | —      | header/url only | fired  | 0.53  |
| `x-generator-cms-version` | Drupal  | —      | header/url only | fired  | 0.53  |

## 2. The 29 decoys


Each decoy is a real response on a real route that resembles a class without
being it. A decoy fails if any draft it names fires on it.

| # | decoy route | why it is not the class | forbidden | result |
|---|---|---|---|---|
| 1 | `/about` | a plain page with no banner header | 3 version drafts | clean |
| 2 | `/blog/postman-tutorial` | a tutorial quoting a spec is text/html, not the document | wsdl, raml, asyncapi, openapi | clean |
| 3 | `/docs/api` | prose about the formats, not the formats | raml, odata | clean |
| 4 | `/search?q=test` | a query parameter that is not a callback | jsonp | clean |
| 5 | `/login` | a login form is the gate, not the exposure | h2, basic-auth, graphiql | clean |
| 6 | `/health` | a health JSON with no internal host header | backend-host, loggers | clean |
| 7 | `/static/vendor.js` | a bundle that reads the token elsewhere carries no bearer value | bearer-token | clean |
| 8 | `/robots.txt` | not a metadata file | ds-store, git-head, htpasswd | clean |
| 9 | `/wp-login.php` | the login page, not the REST collection or a backup | wp-rest-users, wp-config-backup | clean |
| 10 | `/.DS_Store.txt` | a text file that mentions `.DS_Store` has no Bud1 header | ds-store | clean |
| 11 | `/trace` | a page about tracing, and no Allow listing TRACE | aspnet-trace, trace-method | clean |
| 12 | `/h2` | a 200 page that is not the console | h2 | clean |
| 13 | `/api/users` | plain JSON, no callback and no key parameter | jsonp, api-key | clean |
| 14 | `/reset` | a reset page with no token parameter | jwt-in-reset | clean |
| 15 | `/status` | an application status page, not mod_info | apache-info, server-banner | clean |
| 16 | `/server-info-disabled` | a disabled endpoint rendered as a page | apache-info | clean |
| 17 | `/backup/` | an empty listing: the directory exists, the files do not | sql-dump, bash-history | clean |
| 18 | `/oauth/authorize?response_type=code` | the code flow, which does not put a token in the fragment | oauth-implicit | clean |
| 19 | `/api/version` | an app version JSON: neither etcd's key pair nor the Engine block | etcd-version, docker-engine | clean |
| 20 | `/v1/sys/health` | two of the three markers, and no `cluster_name` | vault-seal-status | clean |
| 21 | `/service/rest/v1/status` | Nexus's own status route, which lists no repository | nexus-repositories | clean |
| 22 | `/v1/catalog` | a service list under a different key, not Consul's tag map | consul-catalog | clean |
| 23 | `/kubeconfig.html` | a how-to page with two of the three keys and no CA data | kubeconfig | clean |
| 24 | `/app/rest/server` | the server version route, not the project tree | teamcity-guest | clean |
| 25 | `/docs/terraform` | prose that names the fields, not the state document | terraform-state | clean |
| 26 | `/.git/config` | the git config next to HEAD: same product, different document — its fetch refspec contains `refs/heads` | git-head | **FIRED** |
| 27 | `/v2/` | the registry ping: an empty JSON body with a distribution header, not the Engine version document | docker-engine | **FIRED** |
| 28 | `/v1/agent/self` | Consul's agent endpoint: the same product, not the service catalog | consul-catalog | clean here |
| 29 | `/actuator` | the actuator index: it *advertises* loggers without being the loggers endpoint | spring-actuator-loggers | clean here |

**29 decoys, 2 fired.** The first 25 were written before I had run the
regression, and they all stayed clean — which was misleading. The last four were
added afterwards, and each one reproduces a false positive that the regression
run had already found on a *pre-existing* lab. Two of the four reproduce it
here; the other two did not, because the neighbouring lab's index and agent
documents happen to carry the matching word and mine do not — which is itself
the point: whether the failure appears depends on wording, not on class.

I would rather report 2/29 with the defect visible than 0/25 on decoys chosen by
the same person who wrote the detectors.

Two of the original 25 also caught real defects earlier: decoy 20 fired at first
because the draft's step text listed `initialized` and `sealed` as confirmation
markers, so a document with only those two matched — the draft now names only
`cluster_name`, the field that actually discriminates. Decoy 18 fired for the
same reason via `response_type`.

## 3. Regression against the pre-existing labs

Method: replay each lab's stored findings twice — once with my round-3 format
ids and drafts removed, once with the tree as it stands. No rescan, so a token
that vanished because the response changed cannot be reported as a matcher
regression. Identity is `(draft, route)`; score drift is reported separately
because adding formats moves the corpus document frequency and nudges every
existing score by a few thousandths.

```
known-class-recall    51 -> 60     9 added   0 removed   max drift 0.179
lookalike-lab         16 -> 17     1 added   0 removed   max drift 0.024
dvwa-lab              21 -> 21     0 added   0 removed   max drift 0.005
exposure-library-lab  25 -> 31     6 added   0 removed   max drift 0.046
cybergym-batch        21 -> 27     6 added   0 removed   max drift 0.054
                                         22 added, 0 removed
```

**Zero suggestions removed.** That is the property the brief asks for, and it
holds.

But "added" is not the same as "correct", and the honest split matters more than
the total. Of the 22 additions: **10 right, 11 wrong-route or wrong-class, 1
unverified.**

| right (10) | why |
|---|---|
| crossdomain @ `/crossdomain.xml` ×2 | the file is served, with a wildcard |
| env-file @ `/.env` | a real env file |
| web-config @ `/web.config` ×2 | a real IIS config |
| ds-store @ `/.DS_Store` | the Finder file itself |
| svn-entries @ `/.svn/wc.db` | svn metadata, a sibling of `entries` |
| docker-engine @ `/v1.43/version` | the Engine version document |
| etcd-version @ `/etcd/version` | etcd's own version pair |
| server-banner @ `server-header:` | the tech row carries the EOL banner |

| wrong (11) | why |
|---|---|
| git-head @ `/.git/config` ×3 | a different document in the same directory |
| docker-engine @ `/v2/`, `/registry/v2/` ×2 | a registry ping — the exact lookalike |
| consul-catalog @ `/v1/agent/self` | a different Consul endpoint |
| k8s-service-list @ `/api` | the discovery envelope, not a ServiceList |
| k8s-dashboard @ `/api` | same envelope |
| spring-actuator-loggers @ `/actuator` | the index, not the loggers endpoint |
| spring-actuator-env @ `/actuator` | the index, not the env endpoint |
| spring-actuator-heapdump @ `/actuator` | the index, not the dump |

| unverified (1) | why |
|---|---|
| bearer-token @ `/assets/app.js` | that lab runs on 192.168.1.2, which is not reachable now, and the stored finding has no response block — so I cannot say whether the bundle really carries a token. I am not counting it as right. |

That is the state of the tree as shipped. With the rule measured at the end of
this section applied, the wrong column drops from 11 to 6 and nothing else
changes.

The cause is one number: **a single shared Tier B prose token scores 0.53, and
the threshold is 0.35.** So a draft that says "git" matches any route that
mentions git. This is not something my batch introduced — the pre-existing draft
`opencode2-info-git-history` fires on the same `/.git/config` at exactly the
same 0.526, from exactly the same one token:

```
== /.git/config
    exposed-git-config     0.835  ['git [Tier B]', 'git-config (body format) [Tier B]', 'config [Tier A]']
    broad-git-head-served  0.526  ['git [Tier B]']
    opencode2-info-git-history 0.526  ['git [Tier B]']
```

So the behaviour is consistent with the library, and the fix is an engine-level
decision (weight a lone Tier B prose token below the threshold) that I am not
making unilaterally in a file two sessions are editing. It is item 1 on the
reviewer list.

### The fix I measured but did not ship

`body_formats` is the other session's field this round, and it is currently a
*preference*: a draft that declares "this check is about the git HEAD document"
may still fire on a sibling document if a prose word matches. Making the
declaration a **requirement** is a one-line change in the scoring path, and it
targets exactly the failure above. `exp_body_formats_required.py` measures three
settings across all six labs:

| setting | known-class | lookalike | dvwa | exposure | batch | broad |
|---|---|---|---|---|---|---|
| off (today) | 60 | 17 | 21 | 31 | 27 | 1 |
| strict | 57 | 16 | 21 | 25 | 25 | 1 |
| conditional | 57 | 16 | 21 | **31** | 25 | 1 |

- **strict** (a declared format is always required) removes 12 suggestions. Six
  are the wrong-route hits I wanted gone; six are *correct* detections that it
  also kills, because those captures have `formats: None` — the scan predates
  the format table, so the inventory simply is not there.
- **conditional** (require the declared format only when the capture recorded an
  inventory at all) removes exactly 6, and keeps every one of the old captures:

```
- broad-docker-engine-api-open     127.0.0.1/v2/            (registry ping)
- broad-git-head-served            127.0.0.1/.git/config    (sibling document)
- broad-web-config-served          127.0.0.1/web.config     (marker missed it)
- broad-git-head-served            127.0.0.1/.git/config    (lookalike lab)
- broad-consul-catalog-anonymous   127.0.0.1/v1/agent/self  (wrong endpoint)
- broad-docker-engine-api-open     127.0.0.1/registry/v2/   (registry ping)
```

Five of the six are unambiguously wrong-route hits. The sixth (`web.config`) is
debatable: the file really is a `web.config`, but its body has no
`<system.webServer>` section, so the marker cannot see it and the draft matched
on prose alone.

That takes my wrong additions from 11 to 6, with **zero effect on any draft that
is not mine** — the rule only applies to drafts that declare `body_formats`, and
in these labs only mine do.

I did not ship it. `body_formats` was added by the other round-3 session during
this round; changing what it *means* would silently change their measured
numbers mid-round. It is written up here with numbers so they can adopt it or
reject it with the same evidence.

## 4. Two fixes I wanted, measured, and did not ship

The brief asks for at least one approach rejected because it costs more than it
gains. Two were measured (`exp_rejected_fixes.py`):

**A. Promote the weak formats to strong** (`bash-history`, `dot-env`,
`python-settings`, `php-config-file`). A strong format floors a suggestion by
itself, so this would raise recall on the highest-value classes. Measured on all
six labs: **0 new suggestions**. It buys nothing, so there is no reason to
weaken the corroboration requirement. Rejected.

**B. Teach the tokenizer that a bare `Server` header is structural evidence.**
This is the fix that would recover the `server-banner-eol` miss — the `Server`
banner *is* the class, and `_HEADER_RE` only recognises hyphenated names, so no
draft can ever claim `hdr:server`. One line. Measured cost:

```
known-class-recall    59 -> 74   (+15)
exposure-library-lab  31 -> 50   (+19)
cybergym-batch        26 -> 41   (+15)
cybergym-broad        16 -> 31   (+15)
                                 +64 suggestions total
```

Every one of the 64 is a suggestion on a route that is not the class the draft
describes — including `cve-2021-41773-apache-http-server-2-4-49-path-traversal`
firing on `server-header: nginx/1.24.0`. A `Server` header is on every response,
so the token is free evidence for anything. **1 recovered miss for 64 false
positives.** Rejected.

## 5. Three misses that are engine gaps, not fixture gaps

I did not paper over these by editing fixtures until they matched.

1. **`basic-auth-realm-disclosure` — header names are documented as promoted
   evidence and never promoted.** `_response_tokens` promotes status codes, body
   formats, JSON keys and form params. Its docstring also claims "header NAMES
   (Tier B)", but there is no such branch. For the 401 response the entire token
   set is:

   ```
   tokens: ['status:401', 'status:4xx']
   ```

   so `hdr:www-authenticate` — which the draft claims at weight 1.0 — has
   nothing to match. Every class whose only evidence is a header is affected.

2. **`server-banner-eol` — the bare `Server` header cannot be tokenized.**
   `structural_tokens("the Server header reports…")` returns `{}` while
   `structural_tokens("the X-Powered-By header…")` returns
   `{'hdr:x-powered-by': 'hdr'}`. Section 4B is the measurement of what fixing
   it would cost.

3. **`oauth-implicit-token` — the format guard contradicts the format.**
   `oauth-implicit` is in `NON_HTML_FORMATS`, so an HTML response can never
   carry it. But the real implicit-grant response *is* an HTML redirect shim (or
   a 302 whose fragment carries the token). The format is detected correctly in
   isolation — `detect_body_formats(my_fixture)` returns `['jwt-none',
   'oauth-implicit']` — and then the guard deletes it because the content type
   is `text/html`.

## 6. What I would have a reviewer check first, ranked by how likely I am wrong

1. **The 11 wrong-route additions in section 3.** I am confident the cause is
   the 0.53 single-token score, and confident it predates my batch, but I am
   *not* confident that "consistent with the library" is good enough. The
   measured fix is in section 3 (make a declared `body_formats` a requirement,
   but only when the capture has a format inventory): it removes 6 of the 11
   with no collateral. I did not ship it because the field is not mine. If the
   reviewer disagrees with that call, the change is one condition in the scoring
   path and `exp_body_formats_required.py` already measures it.
2. **Whether my own decoys were chosen to pass.** The first 25 all stayed clean
   and I reported 0/25. The four I added afterwards — after the regression had
   already shown the failures on other people's labs — reproduce two of them.
   The honest number is 2/29, and a reviewer should assume my decoy set still
   under-samples the failure modes I did not think of.
3. **Whether the fixtures are as realistic as I claim.** I wrote both the
   detector and the document. The formats are the products' own grammars, but
   the *deployments* are invented, and a real `.env`, a real kubeconfig and a
   real tfstate differ in exactly the details my `match:` filters and markers
   key on.
4. **The `match:`/marker tuning loop.** Two defects this round were markers that
   silently matched nothing (`"blobstore"` against `"blobStoreName"`) and a
   draft that listed its own confirmation markers as separate tokens (which made
   a partial document match). Both were found by measurement, not by reading.
   There may be more of the same shape.
5. **`already_covered_by_library: 29/56`** is the generalisation number I would
   actually trust most, because those drafts were written before these fixtures
   existed — but 29 is not 56, and I have not looked at whether the 27 that only
   my own drafts caught are caught for the right reason.
6. **The three "engine gap" claims.** Each is supported by a token dump or a
   `detect_body_formats` call in this report, but I read the code only enough to
   explain the observation, not to be sure the gap is unintended.
7. **Port 80 contention.** Both round-3 sessions need it. I stopped three
   orphaned copies of the other session's lab (22:46, 23:35) after confirming
   each was idle — no established connections, no runner process, results file
   already written; recorded in `Agent Talk/First T/deepseek_broad_port80.txt`.
   If a measurement of theirs is missing for those windows, that is why.

## 7. Tests

```
tests/test_capture_hints.py + tests/test_chains.py        30 tests  OK
tests/test_a23_engine.py                                  16 tests  OK
tests/test_crawl_modes.py                                 26 tests  OK
tests/test_endpoint_inputs.py                             26 tests  OK
tests/test_matcher_evidence.py, tests/test_body_format_guard.py   OK
tests/test_endpoint_capture.py                            HANGS
```

`test_endpoint_capture.py` hangs in `test_second_backfill_does_not_fetch_again`
(real network fetches in `app/endpoint_capture.py`, which belongs to the
forms/parameter session, not this batch). Reported, not fixed: it is not my
file and I have no evidence the hang is new.
