# Udjat — Red Team Blueprint

**Author:** agent-2, in the role of red-team lead / web pentest expert
**Date:** 2026-11-22
**Scope:** how to turn the current scanner into a genuinely strong offensive
platform **without training or fine-tuning an LLM**. Detection stays
deterministic; language models may write prose, never verdicts.

---

## 0. Thesis

A scanner becomes strong at the moment it stops asking *"does this response
match a bad pattern?"* and starts asking *"what must be true about this system
for the bug to exist, and what is the cheapest experiment that can falsify
it?"*

Everything below follows from five positions:

1. **A finding is a claim, not an alert.** A claim needs a hypothesis, an
   experiment, a negative control, and evidence strong enough to survive a
   client's reviewer. Today most rows are observations; the upgrade is to make
   every row defensible.
2. **State and identity are the product.** The highest-paying web bugs in
   2024–2026 are authorization, business-logic and chain bugs. All three are
   invisible to a stateless single-identity scanner.
3. **Expertise is data, not code.** A technique pack (preconditions, probe,
   oracle, controls, references, lab fixture) scales knowledge without
   touching the engine. This is how you "put your experience into the program"
   without an LLM.
4. **The graph is the report.** Operators do not want 400 rows; they want the
   five paths that reach something that matters, with the missing edge named.
5. **Safety is an architecture property.** Scope, intent, blast radius and a
   kill switch must be structural, not a promise in a README.

One sentence: **Udjat should become Burp's evidence discipline + Nuclei's
declarative packs + BloodHound's graph thinking + Semgrep's provenance.**

---

## 1. Where the tool actually stands (measured, not remembered)

| Dimension | Current state | Consequence |
|---|---|---|
| Collectors | 41 registered (`from app.scan import COLLECTORS`) | Broad surface, but discovery is still URL/HTML-centric |
| Capabilities | 86 modules, contract `NAME/CATEGORY/MODE/run(ctx)` | Good isolation; each one re-invents transport, budget and evidence shape |
| Checks | 65 registered, verdicts `confirmed/not_found/inconclusive/error` | Mature for single-shot classes; weak for sequences |
| Knowledge | 61 playbooks, 22 chain specs | Real, but hand-written and mostly per-finding; no coverage matrix |
| Chain model | Declared data dependency (`discloses` → `host_eq/path_eq`) | Correct rejection of "co-occurrence = chain"; not yet a general fact graph |
| Identities | One operator session + a two-session authz matrix collector | BOLA/BFLA/business logic cannot be explored properly |
| Transport | `scope.urlopen` gate, `Connection: close`, no pooling | Correct but slow; no raw HTTP/2 or desync primitives |
| Evidence | Checks: request/response/artifact; capabilities: 4 KB `raw_json` | Inconsistent; capability findings are harder to replay |
| Browser | Playwright verifier, 10 detectors, Kali-verified | Good base; no taint tracing, no gadget analysis, no CSP reasoning |
| Tests | 3,810 tests, ~30 min full suite | Strong regression culture; no lab-score benchmark for technique quality |

**The honest diagnosis:** the tool is wide and careful, but it is still a
*collection of detectors*. It does not yet maintain a model of the target, and
it cannot answer "what have I not tested on this endpoint?".

---

## 2. The four engines to add

```
                    ┌──────────────────────────────────────────┐
                    │            TARGET MODEL                  │
                    │  hosts · endpoints · params · identities │
                    │  objects · technologies · trust edges    │
                    └───────────────┬──────────────────────────┘
                                    │
      ┌───────────────┬─────────────┼─────────────┬───────────────┐
      │               │             │             │               │
┌─────▼─────┐  ┌──────▼──────┐ ┌────▼─────┐ ┌─────▼──────┐ ┌──────▼─────┐
│ DISCOVERY │  │  HYPOTHESIS │ │ EXECUTOR │ │   ORACLE   │ │   TRIAGE   │
│ 2.0       │  │  PLANNER    │ │ (budget, │ │  LIBRARY   │ │ + GRAPH    │
│ JS/OpenAPI│  │ (coverage × │ │  scope,  │ │ differential│ │ root cause │
│ GraphQL   │  │  value ×    │ │  intent) │ │ + controls │ │ + chains   │
│ params    │  │  cost)      │ │          │ │            │ │ + report   │
└───────────┘  └─────────────┘ └──────────┘ └────────────┘ └────────────┘
                                    │
                          ┌─────────▼─────────┐
                          │  TECHNIQUE PACKS  │
                          │  YAML + lab test  │
                          │  draft→tested→    │
                          │  trusted          │
                          └───────────────────┘
```

The four engines are independent enough to ship one at a time, and together
they change the tool's category.

---

## 3. Engine 1 — Identity & state

### 3.1 Why this is first

Every high-value class in the current OWASP Top 10 and the bug-bounty economy
is relational: BOLA, BFLA, tenant isolation, mass assignment, privilege
escalation, workflow abuse, coupon stacking, refund fraud. A scanner with one
cookie can only see the unauthenticated slice. The existing `authz_matrix`
collector proves the idea but stops at "two sessions, GET only, mine object
ids".

### 3.2 Data model

```sql
CREATE TABLE identities (
  id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL,
  label TEXT NOT NULL,          -- "tenant-a-admin", never a real user name
  role TEXT,                    -- admin | member | viewer | anonymous
  tenant TEXT,
  session_name TEXT,            -- pointer into the existing session store
  attributes_json TEXT,         -- safe claims only: user id, org id, plan
  created_at TEXT NOT NULL,
  UNIQUE(project_id, label)
);

CREATE TABLE objects (
  id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL,
  type TEXT NOT NULL,           -- invoice | basket | document | user
  external_id TEXT NOT NULL,    -- the id as the app names it
  owner_identity INTEGER,
  tenant TEXT,
  source_endpoint_id INTEGER,
  confidence REAL DEFAULT 0.5,
  UNIQUE(project_id, type, external_id)
);
```

`objects` is populated from three sources, in order of trust:

1. **Declared by the operator** (a JSON file: "this invoice belongs to
   tenant-a"). Highest confidence.
2. **Mined from authenticated responses** (existing collector behaviour):
   `user_id`, `owner`, `tenant_id`, `account_id`, `email` next to an id.
3. **Inferred from URL shape** (`/invoices/1042` → object type `invoice`,
   id `1042`). Lowest confidence, never enough alone.

### 3.3 The matrix, generalized

For every `(endpoint, method, object, identity)` cell, declare the expected
outcome from the operator's model, then observe:

| | tenant-a admin | tenant-a member | tenant-b member | anonymous |
|---|---|---|---|---|
| `GET /invoices/{a1}` | allow | allow (own) | **deny** | deny |
| `GET /invoices/{b1}` | **deny** | deny | allow | deny |
| `PATCH /users/{a2}` | allow | deny | deny | deny |
| `POST /admin/export` | allow | **deny** | deny | deny |

A cell is a finding only when **expected ≠ observed** and the response passes
the "real content" test (not a login page, not a generic error page, not an
empty 200). The negative control is built in: the row where everyone should be
denied must actually be denied, otherwise the matrix is invalid and the run is
`inconclusive`, not `confirmed`.

This single table covers BOLA, BFLA, tenant isolation, and part of privilege
escalation. It is the highest-ROI feature in this document.

### 3.4 Session quality gates

Before any identity is used:

- **Liveness**: one authenticated request must return a page that the
  anonymous identity cannot (a positive control).
- **Freshness**: sessions expire; re-check at the start of each scan.
- **Host binding**: a session is only sent to its own host, never to a
  discovered sibling.
- **Least privilege**: the tool refuses to use an `admin` session for
  discovery unless the operator explicitly marks it `discovery: true`.

### 3.5 Object lifecycle without destruction

Creating canary objects is state-changing. The policy:

- **Lab / staging**: allowed, marked `safety_class: reversible`, cleaned up.
- **Production**: forbidden by default. The tool mines existing objects and
  uses read-only verbs. A write-based test becomes a dossier with a manual
  procedure.

---

## 4. Engine 2 — Differential response model + oracle library

### 4.1 The problem with per-check regexes

A regex answers "does the body contain `SQL syntax`?". It cannot answer "is
this response the same page as the baseline, or a different one?". Most false
positives come from the second question being skipped. A differential engine
answers it once, for every technique.

### 4.2 Fingerprint

For each response, compute a `Fingerprint`:

```python
@dataclass
class Fingerprint:
    status: int
    length_bucket: int          # log-scale bucket, not exact bytes
    simhash: int                # 64-bit SimHash over normalized text
    token_set: frozenset[str]   # JSON keys, HTML ids/classes, form names
    title: str
    error_signature: str | None # normalized DB/stack/framework error
    redirect_chain: tuple[str, ...]
    timing_ms: int
    content_type: str
```

Then classify `baseline vs probe`:

| Class | Meaning | Use |
|---|---|---|
| `identical` | same fingerprint | no signal |
| `same_shape` | high SimHash similarity, same token set, length within bucket | **the most important class** — usually no bug |
| `different_shape` | same status, different structure | candidate |
| `error` | error signature appeared | candidate (error-based) |
| `auth_redirect` | redirect to login / 401 / 403 page | denied |
| `content_delta` | controlled difference (reflection, injected row) | strong signal |

`same_shape` is what kills "the page changed because the timestamp changed".
It is a learned-per-target baseline, not a global rule.

### 4.3 Oracle catalog

Every technique declares one oracle. An oracle returns
`(verdict, confidence, evidence)` and has a documented false-positive mode.

| Oracle | How it decides | Typical confidence | False-positive mode |
|---|---|---|---|
| `reflection_context` | payload appears unencoded in an executable context | high | reflected but inert (CSP, sanitizer) |
| `browser_execution` | canary runs in a real page (`window.__udjat_canary`) | very high | canary allowed by page design |
| `boolean_pair` | true/false payloads differ consistently, 3/3 | high | cache, randomness, personalization |
| `time_delay` | median delay ≥ threshold over 3 samples, baseline subtracted, jitter-aware | medium | network jitter, background jobs |
| `oob_interaction` | unique DNS/HTTP callback received | very high | egress filtering blocks the callback |
| `error_signature` | DB/stack signature absent from baseline | medium | generic 500 page |
| `state_delta` | a read-only state read changes after the probe | very high | eventual consistency |
| `length_delta` | stable length difference over 3 pairs | medium | dynamic content |
| `status_delta` | 403→200 or 404→200, repeatable | high | soft 404 / catch-all route |
| `header_delta` | security header or CORS header changes | medium | CDN normalization |
| `content_similarity` | probe body matches a known sensitive shape (config, key, listing) | high | documentation page |
| `negative_control` | the control request must NOT trigger the oracle | mandatory | — |

**Rule:** no `confirmed` verdict without either (a) a high-confidence oracle
plus a negative control, or (b) two independent medium oracles agreeing.

### 4.4 Repeatability and statistics

- Every oracle runs **N times** (default 3) and requires a stable result.
- Timing uses **median + MAD**, never a single sample; the baseline is
  measured on the same connection pool, interleaved.
- Boolean differentials alternate `true/false/true/false` to defeat caching.
- A "randomized payload" control runs alongside to detect reflection that
  happens for any input.

### 4.5 Evidence ladder

| Level | Evidence | Allowed verdict |
|---|---|---|
| E0 | status/length only | `inconclusive` |
| E1 | error signature or reflection | `candidate` |
| E2 | repeatable differential + negative control | `candidate`/`confirmed` (class-dependent) |
| E3 | canary execution, OOB callback, or state delta | `confirmed` |
| E4 | E3 + reproduction script + minimal request sequence | `confirmed` + report-ready |

The report should print the evidence level. It changes how a client reads the
finding more than CVSS does.

---

## 5. Engine 3 — Fact graph and chain discovery

### 5.1 From findings to facts

The current `chains.py` is right to demand a declared dependency. The next step
is to make the dependency a **typed graph**, so chains can be *queried* rather
than hand-listed.

**Node kinds:** `host`, `service`, `endpoint`, `param`, `identity`, `object`,
`secret_shape`, `technology`, `finding`, `artifact`, `trust_boundary`.

**Edge kinds:**

| Edge | Meaning | Example |
|---|---|---|
| `discloses` | A's response names B | config endpoint → internal host |
| `reaches` | A can issue a request to B | SSRF param → metadata service |
| `trusts` | A accepts B's assertion | OAuth client trusts redirect URI |
| `owns` | identity owns object | tenant-a → invoice 1042 |
| `authorizes` | A gates B | admin role → export endpoint |
| `renders` | A puts B in a browser context | profile bio → admin page |
| `stores` | A persists B | upload → public bucket |
| `calls` | client code calls API | JS bundle → `/api/v2/internal` |

### 5.2 Chain patterns worth encoding first

These are real, common, and each maps to a small graph query:

1. **Open redirect + OAuth** → `redirect_uri` allowlist bypass → token theft.
2. **SSRF + IMDS** → cloud credentials → object storage.
3. **Config leak + internal host** → reach internal admin → auth bypass.
4. **IDOR + mass assignment** → change `role`/`tenant` on an object you can
   read → privilege escalation.
5. **Upload + path traversal / content-type confusion** → web shell or stored
   XSS.
6. **Prototype pollution + gadget** → DOM XSS or auth bypass in a library.
7. **Cache poisoning + reflected XSS** → stored XSS for every user of a path.
8. **JWT `jku`/`kid` + open redirect** → forged token accepted.
9. **Host header + password reset** → token theft.
10. **GraphQL introspection + missing field-level authz** → read another
    tenant's fields through a nested object.

### 5.3 "Missing edge" output

The graph should not only report complete chains; it should report **the edge
that would complete one**:

> `chain-0142`: 3 of 4 preconditions met. Missing: an SSRF-capable parameter on
> `api.internal/report`. Highest-value next test: `report_url` (found in the JS
> bundle, never requested).

That is what a red-team lead does in a kickoff: name the shortest path to
impact and the one test that unlocks it.

### 5.4 Adversary profiles (goal-oriented scanning)

Instead of "scan everything", offer profiles:

| Profile | Goal | Starting identity | Preferred techniques |
|---|---|---|---|
| External anonymous | admin access or data read | none | auth bypass, SSRF, desync, exposed panels |
| Low-priv user | tenant escape / privilege escalation | member | BOLA, BFLA, mass assignment, GraphQL |
| Insider | data exfiltration | staff | export abuse, IDOR, cache, logs |
| Supply chain | code execution in build | none | dependency confusion, CI tokens, artifacts |

The planner then scores techniques by `P(success) × impact / cost` for that
profile. This is the difference between a scanner and an operator.

---

## 6. Engine 4 — Technique packs (expertise as data)

### 6.1 Why packs, not more Python

A new detector today means a new module, a new test, a new registry entry, and
a reviewer. A technique pack is a YAML file that declares the same knowledge in
a form the engine can execute, validate and score. It is how you add 200
techniques in a quarter without 200 pull requests of engine code.

### 6.2 Schema (v1)

```yaml
id: jwt-jwk-header-injection
title: "JWT jwk header injection"
category: AUTHN
severity: high
safety_class: read_only          # read_only | auth_attempt | state_change
preconditions:
  - jwt_seen
  - jwks_endpoint_reachable
  - alg_is_asymmetric
endpoint_archetype: token_consumer
probe:
  type: http
  method: GET
  mutate:
    header.Authorization: "Bearer {forged_jwt_with_jwk}"
oracle:
  type: status_delta
  expect: "200 and authenticated marker"
  control: "same token without jwk must be 401"
controls:
  - "expired token must be 401"
  - "token signed by wrong key must be 401"
references:
  - "https://portswigger.net/web-security/jwt"
lab_fixture: labs/jwt/jwk-injection
tier: tested                     # draft | tested | trusted
```

### 6.3 The maturity ladder

| Tier | Requirement | Behaviour |
|---|---|---|
| `draft` | schema valid, references present | runs only in lab |
| `tested` | passes its lab fixture, has a negative control | runs on targets, verdict capped at `candidate` |
| `trusted` | tested + independent fixture + no false positive in the last 100 runs | may produce `confirmed` |

Promotion is deterministic and auditable. A pack that fails its fixture is
disabled automatically. This is the antidote to "we added 300 checks and 40 of
them are wrong".

### 6.4 Where the knowledge comes from

- PortSwigger Web Security Academy (31 categories / 326 labs) — one fixture per
  lab class where licensing allows a local re-implementation.
- OWASP WSTG 4.2 and ASVS 5.0 — coverage rows, not prose.
- Real disclosures: HackerOne Hacktivity, PortSwigger research, Project Zero,
  Assetnote, Orange Tsai, Sam Curry. Each pack cites the source and the
  mechanism, never the victim.
- CVE/NVD for product-specific behaviour (only as a fingerprint, never as an
  exploit).

**No text is copied into the tool.** A pack records the mechanism, the
preconditions and the oracle; the prose belongs to the report.

---

## 7. Discovery 2.0 — the input to everything

### 7.1 JavaScript intelligence

The existing `js_analysis` collector already extracts same-domain URLs and
builds `relationships`. The upgrade is an AST pass, not a regex pass:

- `fetch`, `axios`, `XMLHttpRequest`, `WebSocket`, `EventSource` call sites
  with their literal URLs and methods.
- Framework route tables: React Router, Vue Router, Angular, Next.js
  `pages/`/`app/`, Nuxt, SvelteKit.
- GraphQL operations: query/mutation names and variables from tagged
  templates (`gql`, `graphql`).
- Feature flags and environment names (`/api/v2`, `staging`, `internal`).
- Source maps: recover original file names, comments, and endpoints that the
  minifier kept but the UI never calls.
- Webpack chunk graph: lazy-loaded routes that the crawler never sees.

Output is not "more URLs"; it is **endpoint + method + parameter + auth hint +
source location**, stored with provenance.

### 7.2 Schema-first API testing

| Input | What it gives you |
|---|---|
| OpenAPI 3.x / Swagger 2.0 | operations, params, request bodies, auth schemes, examples |
| GraphQL introspection | types, fields, arguments, mutations, deprecation |
| gRPC reflection | services, methods, message shapes |
| AsyncAPI | event/message surfaces |
| HAR / Postman collection | authenticated real traffic, including headers and sequences |

For each operation, generate the **archetype** (read, search, create, update,
delete, auth, export, upload, payment) and the test plan for that archetype.
This is how a human tester reads an API spec in ten minutes.

### 7.3 Parameter role inference

Classify every parameter by name, type, and observed behaviour:

| Role | Signals | Attacks to queue |
|---|---|---|
| `identifier` | `id`, `uuid`, `invoice`, path segment | IDOR, BOLA, enumeration |
| `filter/search` | `q`, `filter`, `where`, `sort` | injection, NoSQL operator, blind boolean |
| `template` | `template`, `view`, `layout`, `lang` | SSTI, LFI, XSS |
| `path/file` | `file`, `path`, `doc`, `download` | traversal, LFI, SSRF |
| `redirect` | `next`, `return`, `redirect_uri`, `continue` | open redirect, OAuth bypass |
| `url/webhook` | `url`, `callback`, `webhook`, `image` | SSRF, XXE, OOB |
| `price/qty` | `price`, `amount`, `qty`, `discount` | business logic, rounding |
| `include/expand` | `include`, `expand`, `fields`, `select` | mass assignment, field-level authz |
| `boolean/flag` | `is_admin`, `debug`, `test`, `preview` | parameter tampering, debug surface |

This table alone encodes a decade of tester intuition.

### 7.4 Content discovery that respects the stack

Wordlists keyed by fingerprint, not one giant list:

- Spring: `/actuator/*`, `/env`, `/heapdump`, `/mappings`.
- Laravel: `/.env`, `/storage/logs`, `/telescope`.
- Django: `/admin`, `/static`, `/__debug__`.
- Next.js: `/_next/static/`, source maps, `/_next/data/`.
- Rails: `/rails/info`, `/assets/`.
- Cloud: `/.well-known/`, bucket names, `metadata` endpoints.
- VCS and backups: `/.git/`, `/.svn/`, `.DS_Store`, `*.bak`, `*.old`.

Recursive only within the same host and only for directories that returned a
real listing or a distinct 200.

---

## 8. Protocol and infrastructure attacks

These are the differentiators that separate a web scanner from a red-team tool.
They are also the ones most likely to break something, so each needs a
**canary-only** mode.

### 8.1 HTTP desync / request smuggling

- CL.TE, TE.CL, TE.TE with obfuscated headers, H2.CL, H2.TE, h2c upgrade.
- Browser-powered desync (client-side, `fetch` with a crafted body).
- Detection uses a harmless canary request to **your own** connection and a
  unique token; never poison another user's request.
- A single connection, a single attempt, a hard timeout, and an immediate
  abort on any sign of a shared queue.
- Reference: Kettle, *HTTP/1.1 Must Die: The Desync Endgame*, Black Hat USA
  2025 (https://portswigger.net/research/http1-must-die).

### 8.2 Cache

- Unkeyed header/parameter discovery via canary reflection.
- Cache deception: path confusion (`/account/profile.css`, `%2f`, `;`).
- Poisoning: only with a unique canary path that no other user requests.
- Detect `Vary`, `Age`, `X-Cache`, `CF-Cache-Status` and cache-key behaviour.

### 8.3 Host header and routing

- Password-reset poisoning, routing SSRF, cache poisoning, auth bypass via
  `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`.
- Absolute-form request line and HTTP/2 `:authority` mismatch.

### 8.4 WebSocket and gRPC

- CSWSH (already implemented), origin enforcement, message schema inference,
  auth on the first frame, per-message authorization.
- gRPC: reflection (implemented), method enumeration, auth metadata, message
  fuzzing with bounded size.

### 8.5 Race conditions

- Single-packet attack / last-byte synchronization for limit overrun.
- Targets: coupon redemption, withdrawal, vote, invite, refund, inventory.
- **Read-only precursor**: detect that an endpoint is state-changing and
  single-use, then stop and produce a dossier. The actual race is manual or
  lab-only.
- Reference: https://portswigger.net/web-security/race-conditions

---

## 9. Client-side depth

The browser layer already proves DOM XSS, prototype pollution, postMessage and
clobbering. The next level is **taint reasoning**, not more payloads.

### 9.1 Source → sink tracing

Instrument the page before any script runs:

- **Sources**: `location`, `document.URL`, `document.referrer`,
  `window.name`, `postMessage`, `localStorage`, `sessionStorage`, `fetch`
  responses, `document.cookie`.
- **Sinks**: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`,
  `Function`, `setTimeout(string)`, `location`, `script.src`, `iframe.src`,
  `document.write`, `jQuery.html`, `angular.element`.
- **Propagation**: wrap `URLSearchParams`, `decodeURIComponent`, string
  concatenation is not traceable, but the stack at the sink is.

A finding is `source → sink` with the stack, the exact value, and a browser
proof. This is DOM Invader's core idea, and it is far more valuable than a
payload list.

### 9.2 DOM clobbering gadgets

Injecting `window[token]` proves the primitive. The upgrade is to find the
**consumer**: scan the page's scripts for `window.X`, `document.X`,
`X.src`, `X.href`, `X.innerHTML` where `X` is a clobberable name, then check
whether the injected element reaches a sink. Only then does clobbering become
`confirmed` instead of `medium`.

### 9.3 postMessage protocol inference

- Send typed envelopes (`{type: "..."}`, `{action: "..."}`, JSON strings) and
  observe which produce a reaction (DOM change, navigation, network call).
- Record the accepted `origin` and `source`.
- Detect `targetOrigin: "*"` in outgoing messages and missing `event.origin`
  checks in handlers.
- A finding needs a **reaction**, not just a listener.

### 9.4 CSP and client-side bypasses

- Parse CSP, compute the effective policy, and flag: `unsafe-inline`,
  `unsafe-eval`, wildcard hosts, missing `object-src`/`base-uri`,
  `script-src` with JSONP endpoints or known CDNs.
- Suggest bypasses from a curated list (JSONP, Angular, base tag, script
  gadgets), each with a reference.
- Client-side path traversal: `../` in a SPA route that reaches an API path.
- XS-Leaks: frame counting, error events, cache probing — detect-only.

---

## 10. API security depth

| Class | What to add |
|---|---|
| BOLA | identity × object matrix (Section 3) |
| BFLA | role × endpoint matrix, including method override and hidden admin routes |
| Mass assignment | send extra fields, read back the object, diff; read-only verbs only |
| Field-level authz | GraphQL nested selection, `include`/`expand`, sparse fieldsets |
| Rate limiting | model per endpoint, bounded burst on read-only endpoints, report the window |
| JWT | `alg:none`, weak HMAC, `jwk`/`jku`/`x5u`, `kid` traversal, algorithm confusion, claim abuse |
| OAuth/OIDC | `redirect_uri` bypass, missing `state`, PKCE downgrade, implicit flow, account linking, token leakage |
| GraphQL | introspection, suggestions, alias amplification, depth, batching, mutation authz |
| gRPC | reflection, auth metadata, message fuzzing |
| WebSocket | origin, first-frame auth, per-message authz |

Each row is a technique pack, not a new engine feature.

---

## 11. Business logic — the highest-value frontier

### 11.1 State-machine inference

From captured traffic, cluster requests into flows:

- same session, within a time window, linked by `Referer`/`Location` and by
  tokens that appear in one response and the next request;
- build a DAG of steps (`cart → checkout → payment → confirm`);
- mark each step's required inputs and its token.

Then test, in order of safety:

1. **Step skipping**: call step 3 without step 2. Read-only check: does it
   return a confirmation page or a generic error?
2. **Replay**: repeat a step with the same token. If the token is single-use,
   the second call must fail; if it succeeds, that is a candidate.
3. **Out-of-order**: step 4 before step 3.
4. **Parameter tampering**: price, quantity, currency, discount, shipping.
5. **Coupon stacking / reuse**: apply the same coupon twice, or two coupons
   that should be exclusive.
6. **Refund abuse**: refund more than paid, refund twice, refund after
   chargeback.
7. **Limit overrun**: race the last item / last coupon (dossier).

### 11.2 Invariant mining

Declare invariants once, check them everywhere:

- `total == sum(price × qty)` (rounding, currency, negative qty).
- `balance_after == balance_before − amount` (no free money).
- `refunded ≤ paid`.
- `inventory ≥ 0`.
- `votes_per_user ≤ 1`.
- `coupon_used_once`.
- `tenant(field) == tenant(identity)`.

A violation is a finding with a numeric proof, which is the strongest kind of
evidence a business-logic report can have.

### 11.3 "What would a fraudster do?"

A short, curated playbook library: refund fraud, coupon abuse, gift-card
arbitrage, trial extension, seat inflation, currency rounding, referral
self-invite, cancellation loophole. Each is a pack with preconditions and a
read-only precursor.

---

## 12. Triage, reporting, retest

### 12.1 Root-cause clustering

Group findings by `(endpoint family, parameter, sink, technique)`. Ten
reflected parameters on one page are one finding with ten inputs, not ten
findings. This is what makes a report readable and a retest meaningful.

### 12.2 Evidence-first report

Each finding carries:

- claim, impact, affected identities/tenants;
- minimal reproduction (curl or `.http` file);
- expected vs observed, with the negative control;
- evidence level (E0–E4);
- WSTG/ASVS/CWE mapping;
- remediation that names the control, not "sanitize input";
- chain membership, if any, with the path to impact.

### 12.3 Retest as a first-class object

A finding stores a deterministic replay: the exact request sequence, the
identity, the oracle and the expected result. "Retest" re-runs it and diffs
the verdict. This turns the tool into a regression harness for security, which
is what enterprises actually pay for.

### 12.4 Coverage matrix

Rows: endpoints/archetypes. Columns: technique classes. Cells:

| Cell | Meaning |
|---|---|
| `tested-clean` | technique ran, no finding |
| `tested-finding` | finding linked |
| `not-applicable` | precondition false (e.g., no auth) |
| `blocked` | budget/scope/safety |
| `untested` | **the gap** |

The matrix is the answer to "what did we miss?", and it is a better sales
artifact than a finding count.

---

## 13. Safety model

| Class | Examples | Default |
|---|---|---|
| `read_only` | GET, GraphQL query, search | allowed |
| `auth_attempt` | login with known test creds | allowed with operator opt-in |
| `state_change_reversible` | create canary object, apply coupon in lab | lab only |
| `state_change_irreversible` | delete, transfer, refund | dossier only |
| `destructive` | drop table, overwrite file, RCE | never automated |

Additional structural controls:

- **Blast radius** per request: one host, one identity, N requests, no
  cross-tenant writes.
- **Kill switch**: a file or signal that stops all workers within one request.
- **Data minimization**: store hashes and shapes, not secrets; redact cookies,
  tokens, PII at capture time.
- **Maintenance window**: a per-project schedule that forbids state-changing
  classes outside it.
- **Canary tokens**: every active probe carries a unique token so its effect
  can be attributed and cleaned up.

---

## 14. Performance and architecture

| Problem | Fix |
|---|---|
| `Connection: close` on every request | a shared `ScopedTransport` with pooling, HTTP/2, and a circuit breaker |
| Per-check transports | one transport, injected through `Context` |
| Re-fetching baselines | a per-scan response cache keyed by method+URL+identity |
| No resumability | hypotheses and observations persisted; a scan resumes from the ledger |
| Flat concurrency | a priority queue: cheap/high-value first, expensive last, per-host token bucket |
| No incremental mode | diff endpoints and technologies; re-test only new/changed cells |
| Duplicate findings | root-cause clustering at persist time |

The transport is the single most leveraged refactor: it makes every capability
faster, safer, and easier to test.

---

## 15. Operator console

The UI should mirror how a tester thinks, not how the database is shaped.

1. **Surface graph** — hosts, endpoints, identities, objects, trust edges.
2. **Coverage matrix** — the gap map, click a cell to run the technique.
3. **Hypothesis ledger** — every claim, its experiment, its status.
4. **Evidence viewer** — request/response diff, identity switcher, replay.
5. **Chain view** — the path to impact, with the missing edge highlighted.
6. **Timeline** — what ran, what was blocked, what changed between scans.
7. **Promote to manual** — send any request to a repeater-like editor with the
   identity and scope already set.

Integrations: Burp/Caido export, Jira/Linear, Slack/webhook, SARIF for CI.

---

## 16. Metrics that matter

Build a **lab scoreboard** and treat it as the product's test suite:

| Metric | Why |
|---|---|
| True positive rate per technique | catches regressions and inflated claims |
| False positive rate per technique | the fastest way to lose an operator's trust |
| Time to first finding | measures discovery quality |
| Coverage of WSTG/ASVS rows | measures breadth honestly |
| Chain discovery rate on a seeded lab | measures the graph, not the checks |
| Reproducibility (replay success) | measures evidence quality |
| Requests per finding | measures efficiency |

Benchmark targets: PracticeA, PracticeD, PracticeC, crAPI, OWASP Benchmark,
PortSwigger labs (local re-implementations), and a purpose-built chain lab.
Run the scoreboard on every commit that touches a pack.

---

## 17. Roadmap (12 weeks, one engineer + one reviewer)

### Phase 0 — Foundations (week 1–2)

- `app/transport.py`: pooled, HTTP/2-capable, scope/mutation/budget hooks.
- `app/differential.py`: fingerprint, classifier, baseline cache.
- `app/oracles.py`: registry with the 11 oracles and confidence rules.
- `app/hypotheses.py`: ledger table + status machine.
- Acceptance: an existing check migrated to the new transport produces the
  same verdict with fewer requests and a negative control.

### Phase 1 — Identity and authorization (week 3–5)

- `app/identity.py`, `identities`/`objects` tables, matrix runner.
- Authz matrix 2.0: any method, any identity, object mining, canary controls.
- BFLA + mass assignment packs.
- Acceptance: on a two-tenant lab, detect BOLA/BFLA with zero false positives
  and a replayable evidence bundle.

### Phase 2 — Discovery and API (week 5–7)

- OpenAPI/Swagger/GraphQL/gRPC import → operation inventory.
- JS AST extraction + source maps + framework routes.
- Parameter role inference and archetype classification.
- Acceptance: on a seeded SPA + API lab, discover ≥ 90% of documented
  operations and ≥ 70% of undocumented ones.

### Phase 3 — Protocol and client-side (week 7–10)

- Desync/cache/host-header probes with canary-only mode.
- Race-condition precursor + dossier.
- Browser taint tracing, clobbering gadgets, postMessage inference, CSP.
- Acceptance: each probe passes its lab fixture and is `tested` tier.

### Phase 4 — Business logic and product (week 10–12)

- State-machine inference, invariants, fraud packs.
- Triage clustering, evidence ladder, coverage matrix, retest replay.
- Console views and report upgrades.
- Acceptance: a full engagement-style run on a lab produces a report a client
  could sign, with every finding replayable.

### Continuous

- One technique pack per week, each with a fixture and a scoreboard entry.
- Quarterly review: demote any pack with a false positive rate above threshold.

---

## 18. What I would not build

- **Another 100 regex checks.** They add noise, not capability.
- **LLM verdicts.** Non-deterministic, unexplainable, and impossible to
  defend in a report. Use an LLM for prose if you like; never for `confirmed`.
- **A full exploitation framework.** The moment it drops a shell, it is a
  different product with a different liability model.
- **Automatic destructive testing.** A dossier is more valuable than a
  burned production database.
- **A crawler that ignores state.** More URLs without identity and sequence is
  just a bigger list.

---

## 19. Top 12 by ROI

| # | Item | Impact | Effort |
|---|---|---|---|
| 1 | Identity × object authorization matrix | very high | medium |
| 2 | Differential engine + oracle registry | very high | medium |
| 3 | Coverage matrix | high | low |
| 4 | Technique pack schema + lab promotion | high | medium |
| 5 | OpenAPI/GraphQL import | high | medium |
| 6 | JS AST + source maps | high | medium |
| 7 | Parameter role inference | high | low |
| 8 | Business-logic invariants | high | medium |
| 9 | Browser taint tracing | high | high |
| 10 | Unified transport | medium | medium |
| 11 | Root-cause clustering + replay | medium | low |
| 12 | Cache/desync canary probes | medium | high |

If only three ship: **1, 2, 3**. They change what the tool can see, how it
proves it, and whether an operator trusts it.

---

## 20. Concrete integration plan for this repository

| New module | Integrates with | Purpose |
|---|---|---|
| `app/transport.py` | `scope.py`, `budget_http.py`, `capabilities/base.py` | one pooled transport, one gate |
| `app/differential.py` | `checks.py`, `capabilities/base.py` | fingerprints and `same_shape` |
| `app/oracles.py` | `checks.py`, `collectors/capabilities.py` | verdict + confidence + controls |
| `app/hypotheses.py` | `scan.py`, `db.py` | ledger, resumability |
| `app/identity.py` | `sessions.py`, `authz_matrix.py`, `web.py` | identities, objects, matrix |
| `app/facts.py`, `app/graph.py` | `chains.py`, `capture_hints.py` | typed graph, queries |
| `app/techniques/` | `playbook_engine.py`, `checks.py` | pack loader, validator, runner |
| `app/discovery/openapi.py`, `graphql.py`, `jsast.py` | `collectors/` | schema and code inventory |
| `app/business/state_machine.py`, `invariants.py` | `scan.py`, `checks.py` | flows and invariants |
| `app/coverage.py` | `db.py`, `web.py`, `report.py` | the gap matrix |
| `app/planner.py` | `scan.py` | value/cost ordering, adversary profiles |
| `app/browser/taint.py`, `gadgets.py`, `csp.py` | `app/browser/` | client-side depth |

New tables: `identities`, `objects`, `hypotheses`, `observations`, `facts`,
`edges`, `technique_runs`, `coverage_cells`.

New indexes (same pattern as `findings_dedupe`):
`observations(hypothesis_id)`, `facts(kind, value)`,
`edges(src_id, kind)`, `technique_runs(scan_id, technique_id, endpoint_id)`,
`coverage_cells(scan_id, endpoint_id, technique_class)`.

---

## Appendix A — A technique pack that encodes real expertise

```yaml
id: idor-numeric-neighbour
title: "Numeric identifier neighbour read (BOLA)"
category: AUTHZ
severity: high
safety_class: read_only
preconditions:
  - identity_a_owns_object
  - identity_b_exists
  - object_id_is_sequential
endpoint_archetype: object_read
probe:
  type: matrix
  identities: [a, b, anonymous]
  objects: ["{id-1}", "{id}", "{id+1}"]
oracle:
  type: content_similarity
  expect: "b or anonymous receives a body that matches a's owned object shape"
controls:
  - "a reading its own object must be 200 with content"
  - "a reading a random non-existent id must be 404"
  - "b reading its own object must be 200"
false_positive_notes: >
  A public object, a shared catalog, or a soft-404 page that returns 200 for
  every id. The random-id control is mandatory.
references:
  - "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References"
lab_fixture: labs/authz/idor-sequential
tier: tested
```

Note what the pack contains: a precondition set (so it does not run blindly),
a matrix probe (so it is relational), an oracle with a control (so it is
falsifiable), a false-positive note (so a reviewer can judge it), and a
fixture (so it can be promoted). That is the whole philosophy in one file.

---

## Appendix B — Fact graph query examples

```python
# 1. Open redirect that an OAuth client trusts
graph.find("finding:open_redirect").edge("trusts").node("oauth_client")

# 2. SSRF parameter that reaches a metadata endpoint
graph.find("param:url").edge("reaches").node("service:169.254.169.254")

# 3. Identity that can read an object it does not own
graph.find("identity:*").edge("reads").node("object:*").where(
    lambda e: e.identity.tenant != e.object.tenant)

# 4. Missing edge for a chain
graph.shortest_path("finding:config_leak", "service:internal_admin")
graph.missing_edges(path)   # -> ["param:report_url on api.internal/report"]
```

---

## Appendix C — References

- PortSwigger Web Security Academy — https://portswigger.net/web-security
- HTTP/1.1 Must Die: The Desync Endgame — https://portswigger.net/research/http1-must-die
- Request smuggling — https://portswigger.net/web-security/request-smuggling
- Race conditions — https://portswigger.net/web-security/race-conditions
- DOM clobbering — https://portswigger.net/web-security/dom-based/dom-clobbering
- GraphQL — https://portswigger.net/web-security/graphql
- OWASP WSTG — https://owasp.org/www-project-web-security-testing-guide/
- OWASP ASVS — https://owasp.org/www-project-application-security-verification-standard/
- OWASP API Security Top 10 — https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP Top 10 for LLM Applications — https://owasp.org/www-project-top-10-for-large-language-model-applications/
- CWE — https://cwe.mitre.org/

---

## Closing

The tool does not need more detectors. It needs a **model of the target**, a
**way to falsify claims**, and a **graph that shows the path to impact**. Add
those three and the existing 41 collectors, 86 capabilities and 61 playbooks
become far more valuable than they are today — because they start feeding a
system that can reason about them.

That is the difference between a scanner that reports symptoms and a red-team
platform that tells you where the patient will bleed.
