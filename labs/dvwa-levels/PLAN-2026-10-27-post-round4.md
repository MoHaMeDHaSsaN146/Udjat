# Post-round-4: prioritisation + exploration

Date: 2026-10-27
State: **nothing applied, nothing committed, nothing pushed.**
Baseline for every DVWA figure below: `dvwa13`, `40/64 (62.5%)`, `10/16` per level,
`10/17` when the unscored module is counted as a miss.

Two tasks: rank the open items for *real bug-bounty use* (TASK 1), and look for
opportunities nobody has returned to (TASK 2). TASK 2 is documentation only —
every proposal in it is an open item, not a change.

---

# TASK 1 — priority for real targets, not for DVWA

Ranking key: **value per unit of time, discounted by false-positive risk.**
All three columns are given separately so the ordering can be argued with.

`Time` = implementation + the tests it needs. `Value` = how often the capability
pays off on a target that is not DVWA. `Risk` = chance of a false positive on a
real target. `DVWA` = whether it moves the number, and by how much.

| # | Item | Time | Value | Risk | DVWA impact |
|---|------|------|-------|------|-------------|
| 1 | CORS: `category` enum + 2 missing headers | S (30–45 min) | 5 | 2 | **0** — no CORS module, nothing in `EXPECT` |
| 2 | Duplicate-header collapse in capture | S (30–60 min) | 4 | 1 | **0** (unmeasured, expected 0) |
| 3 | General CSRF rule + promote captured cookie facts | M (2–4 h) | 5 | 3 | **+4 modules — measured** (`csrf` `--` → hit) |
| 4 | authbypass second role | M–L (4–8 h) | 5 | 3 | **+4 modules possible — unmeasured** (`authbypass` = `none`) |
| 5 | weak_id session entropy | M (3–5 h) | 3 | 1 | **+4 possible, currently unearned** (see §1.3) |
| 6 | Hyphen tokenizer (`_TOKEN_RE`) | M (2–3 h) | 4 | 5 | **0** |
| 7 | `finding_df` / library-size coupling | M (3–6 h) | 4 | 4 | **0** directly; it is why numbers are unstable |
| 8 | Real captcha state machine | XL (2–3 days) | 2 | 4 | **0 by definition** — module is UNSCORED |
| 9 | Secret values from JS | M (2–4 h) | 5 | 5 | **0** — liability decision, not mine |

Current per-module state at all four levels (`analyze.py`, `dvwa13`):

```
brute OK · exec OK · csrf -- · fi OK · upload OK · captcha n/a
sqli OK · sqli_blind OK · weak_id none · xss_d OK · xss_r OK · xss_s OK
csp -- · javascript -- · authbypass none · open_redirect OK · cryptography none
```

Six misses: three wrong-playbook (`csrf`, `csp`, `javascript`), three no-suggestion
(`weak_id`, `authbypass`, `cryptography`).

---

## 1.1 Items 1–2: small, safe, and worth nothing on DVWA

**CORS (item 1).** Five files fail to load with `bad category 'CORS'`; the enum is
`INFO|CONFIG|IDENT|AUTHN|AUTHZ|SESS|INPVAL|ERR|CRYPST|BUSLOGIC|CLIENT`. The fix is
one word per file.

The previous backlog said this "revives 4, not 5", and that is right, but the reason
is worth stating because it is the same defect as TASK 2(b):

| file | header it needs | captured today? |
|---|---|---|
| `cors-http-origin` | `access-control-allow-origin` | yes |
| `cors-methods-wildcard` | `access-control-allow-methods` | yes |
| `cors-null-origin` | `access-control-allow-origin` | yes |
| `cors-wildcard-credentials` | `access-control-allow-origin/-credentials` | yes |
| `cors-expose-headers-wildcard` | `access-control-expose-headers` | **no** |

So the enum fix loads five files and revives four detections. The fifth needs
`access-control-expose-headers` in `SAFE_HEADERS` as well — which is item 2's
neighbour and should be done in the same edit.

**Duplicate-header collapse (item 2).** `app/crawl_modes.py:237` does
`dict(response.headers.items())`, which keeps only the last copy of a repeated
header. `checks.fetch_form_state` already knows this and uses
`headers.get_all("Set-Cookie")`; the capture path does not. Multi-`Set-Cookie`
is the common case on real targets (session + CSRF + tracking cookies), so today
the capture silently keeps one cookie and the rest vanish. Value is high and risk
is essentially zero — it only ever adds data that was already sent. It does not
move DVWA because DVWA sends one session cookie.

---

## 1.2 Item 3: the only DVWA gain I can actually measure

This is measured, not estimated. `endpoint_evidence()` copies 15 keys of the
capture into a finding; the capture has 17. The two dropped keys are `cookies`
and `signals`. `_response_tokens` already promotes first-hand header facts, so
promoting "a cookie was actually set" is a natural extension, not a new subsystem.

`labs/dvwa-levels/measure_cookie_projection.py` re-attaches the stored cookie facts
from `endpoint_captures` to the findings of a finished scan and re-runs `match_all`
with `hdr:set-cookie` promoted. Same findings, same library, same scoring; the
delta is the projection and nothing else.

```
low        : 5 -> 7 suggestions   +2 / -0
medium     : 5 -> 7 suggestions   +2 / -0
high       : 5 -> 7 suggestions   +2 / -0
impossible : 5 -> 7 suggestions   +2 / -0
```

The two new suggestions are the same pair at every level:

```
csrf-detection-methodology-state-changing-endpoint-with-no-a
  /vulnerabilities/csrf/                        0.3761  (low, medium)
  /vulnerabilities/csrf/test_credentials.php    0.3761
  high 0.3748 · impossible 0.3769
```

That flips the `csrf` module from `--` to a hit at all four levels:
**40/64 → 44/64 (62.5% → 68.75%)**, zero regressions.

**Why this is a real detection and not a metric trick.** DVWA's CSRF module is
literally a state-changing endpoint with no token, on a host whose cookie declares
no `SameSite`. The tool would cite an observed `Set-Cookie` plus the `/csrf/` route.
The verdict is correct. But two things must be said with it:

1. **The margin is thin.** 0.3748–0.3769 against a threshold of 0.35 is 0.025 of
   headroom. `build_corpus_model` derives `df`/`n` from the whole library, so the
   next playbook anyone adds can move these below the line. A gain that survives
   by 0.025 is not a capability yet.
2. **The false-positive control is missing.** `hdr:set-cookie` is true of almost
   every login response on earth. Five playbooks name `hdr:set-cookie`
   (`session-fixation-check`, `csrf-detection-…`, `opencode4-samesite-missing`,
   `session-cookie-attribute-hygiene-spot-check`, `cve-2023-27524-…`), and each
   would get a free Tier-B admission on essentially any site. I tried to measure
   this on `real-ginandjuice`, `real-firingrange`, `eval-ginandjuice` and
   `matrix-all`: **0 of 916 stored capture sides carry the `cookies` key**, because
   those scans predate it. The control cannot be produced from stored data.

So item 3 as written is *two* changes, and only one of them is safe:

* (a) promote a **specific** cookie defect (`cookie:no-samesite`,
  `cookie:no-httponly`, `cookie:samesite-none-insecure`) rather than the bare
  fact "a cookie exists". This is what `app/signals.py` already computes and it
  is the honest version.
* (b) the broad `hdr:set-cookie` promotion measured above — bigger gain, but it
  needs a live non-DVWA control run before it can be trusted.

Also worth separating: the item was phrased as "CSRF rule with **SameSite/Origin
capture**". Origin/Referer is a **request**-side header. The capture records
responses only — it never records what the request sent. So "Origin capture" is a
different and larger change than the cookie work, and the +4 above is *not*
evidence for it. Unmeasured.

---

## 1.3 Item 5: weak_id — the number is available and I am not taking it

`weak_id` shows `none` at all four levels. It is not a detection failure. The
cookie bridge already writes a `weak-session-id-probe` match, but it lands on path
`/` with kind `discovered_cookie`, while `MODULE_PATH["weak_id"]` is
`/vulnerabilities/weak_id`. Relaxing the attribution rule to let a session-scoped
finding count for a route-scoped module would flip `weak_id` to a hit at all four
levels — **+4 more modules, 44/64 → 48/64.**

I am not proposing it, and the reason matters:

`_bridge_session_and_csrf` fires when a cookie's **name** matches
`SESSION_COOKIE_RE` (`sess|^sid$|_sid|sid$|jsession|aspsession|asp\.net`). It reads
no entropy and requires no bad attribute. DVWA's `weak_id` module is about
*predictable* identifiers; what the bridge observes is "this host set a cookie
called `PHPSESSID`". Counting that as a `weak_id` detection would be claiming a
detection the tool did not make — which is exactly the move the brief says must
lower the evaluation. So:

* The +4 is **not** earned and must not be reported.
* Item 5 is real work, not a measurement tweak: generate several IDs and test for
  a sequence, which is what the playbook's own docstring describes as the
  precondition this bridge is only supposed to *unlock*.
* Separately, this is a **false positive on every real target**: any app with a
  session cookie gets a `weak-session-id-probe` suggestion. That is my own change
  from a previous round, and it is the single worst FP in the current pipeline.
  It is open item O3.

---

## 1.4 Items 4 and 8

**authbypass (item 4).** `authbypass` is `none` at all four levels — neither
`authorization-matrix` nor `role-page-access-probe` fires. The earlier estimate of
"L" was wrong and I corrected it in the previous round: the roles already exist in
`app/sessions.py`, the matrix already exists in `app/authz.py`
(`AUTHZ_MAX_COMBINATIONS = 20`, `AUTHZ_MAX_REQUESTS = 60`), and dual-side capture
already runs. What is missing is a third side and a shape comparison. So M–L, not
L. DVWA impact is plausibly +4, but **I have not measured it** and will not quote
a number for it.

**captcha (item 8).** Zero DVWA impact by construction: `EXPECT["captcha"] = []`
and the module is in `UNSCORED`. Any captcha work is invisible to the percentage.
It stays last on value-per-time, and the honest statement is that its value is in
real engagements only.

---

# TASK 2 — exploration

## 2(a) Other playbooks with a load/fire problem: enumerated, not sampled

`_load_one` + `load_playbooks_with_errors` have exactly **five** rejection paths.
This is the complete list, not a grep of log strings:

| # | reason | raised at | count today |
|---|--------|-----------|-------------|
| 1 | `unreadable` (`OSError`/`UnicodeDecodeError`) | `playbook_engine.py:2680` | 0 |
| 2 | `bad YAML` (`yaml.YAMLError`) | `:2684` | 0 |
| 3 | `not a YAML mapping` (top level not a dict) | `:2686` | 0 |
| 4 | `schema failure` (pydantic `ValidationError`) | `:2690` | **5** |
| 5 | `duplicate id` (first file wins) | `:2733` | 0 |

`316` yaml files on disk, `311` load, `5` fail. All five are reason 4 and all five
are the same field: `category: CORS`. **No other load-rejection class occurs.**
(`schema failure` also covers unknown fields under `extra="forbid"`, bad enums,
missing required fields and wrong types — all zero.)

Loading is only half the question, so `dead_by_design.py` also checks four
"loads but cannot fire" shapes. Three are zero and one is not determinable:

* `empty_inventory` 0 · `tiny_inventory` 0 · `bad_body_format` 0 (against the real
  137-entry `BODY_FORMATS` registry)
* `unknown_tech` — **not determinable.** Tech names come from httpx `-td`
  (Wappalyzer), so the accepted set is open-ended. Reported as unknown rather than
  claimed as a pass.

`header_never_captured` flagged 18. That number over-reports, so I applied the tier
gate per file (`header_blockers.py`):

* **11 benign** — the header is context; a Tier-B class from another evidence type
  carries the match (`authorization-matrix`, `jwt-alg-none-bypass`,
  `shellshock-cgi-probe`, `broad-bearer-token-in-js`, `oauth-dynamic-client-…`, …).
* **7 with no Tier-B path** — `http-smuggling-probe`, `session-fixation-check`,
  `cross-origin-asset-integrity-gap-check`, `csrf-detection-…`,
  `opencode2-websocket-cswsh`, `opencode4-samesite-missing`,
  `session-cookie-attribute-hygiene-spot-check`.

Of those 7, only **2 are genuinely dead**, because they have a single Tier-A token
and the gate needs two: `cross-origin-asset-integrity-gap-check` (`app`) and
`session-cookie-attribute-hygiene-spot-check` (`account`). The other 5 can still
pass the gate through generic prose (`cookie`, `session`, `login`, `proxy`,
`balancer`, `samesite`). That is worse, not better: they can only fire as false
positives. `http-smuggling-probe` is the clearest case — smuggling cannot be
detected passively, so its 21 prose tokens are pure FP surface.

So the honest count is **5 dead files (load) + 2 dead playbooks (fire) + 5
FP-only playbooks**, not "18 broken".

## 2(b) The bridge question: the defect is not a missing bridge, it is a projection

This is the answer to the question, and it is the most useful thing in this
document.

`app/crawl_modes.py:455` `endpoint_evidence()` copies the capture into an endpoint
finding's `raw_json['response']` through an explicit 15-key whitelist at line 462:

```python
return {key: entry.get(key) for key in
        ("status", "final_url", "location", "title", "content_type",
         "length", "body_stats", "headers", "formats", "json_keys",
         "quoted_formats", "forms", "params", "hints", "error")}
```

The capture dict has **17** keys. Measured on `dvwa13-medium`: `endpoint_captures`
sides carry `cookies` and `signals`; `0 of 37` endpoint findings do. They are
dropped at this line, every scan.

That is precisely the shape of the CORS/form/param/CSP improvement — *the
information is in the capture but never reaches the matcher* — except here there is
no bridge to write; there is a two-key omission in an existing projection. The
matcher already reads this block (`_response_tokens`), and the docstring above the
function says it exists "so the matcher can promote header/status facts to
first-hand evidence". `cookies` is the same kind of fact and was left out.

Consequences, measured:

* promoting `cookies` → `hdr:set-cookie`: **+2 suggestions, −0, +4 modules** (§1.2).
* `signals` is **inert today**: `structural_tokens` has no `cookie:`/`signal:`
  class, so adding the key to the whitelist alone would change nothing. It needs
  the class taught on both sides first. `app/signals.py` already computes
  `cookie:no-httponly`, `cookie:no-secure`, `cookie:no-samesite`,
  `cookie:samesite-none-insecure`, `jwt:alg-none`, `oauth:implicit`.

And the orphan is wider than the projection: **`capture["signals"]` has no consumer
anywhere in `app/`.** `_finding_evidence` never reads it; only `app/chains.py`
does, and chains run from `cli.py --chains`, never from `scan.py`. So the whole
signal layer is computed, stored, and then ignored by the scan path.

The other bridges were checked the same way, and the result explains why this gap
survived: each bridge either reads the projection (`raw_json`) or reads the capture
table directly, and `_bridge_session_and_csrf` is the one that bypasses the
projection on purpose (`_capture_cookies` queries `endpoint_captures` itself).

| bridge | reads | field it needs | in projection? |
|---|---|---|---|
| `_bridge_redirect_params` | `raw_json` | `location` | yes |
| `_bridge_cors_and_hygiene` | `raw_json` | `headers` | yes |
| `_bridge_upload_paths` | `raw_json` / capture | `forms` | yes |
| `_bridge_form_inputs` | `raw_json` | `cookies` (form state) | via `checks` |
| `_bridge_security_headers` | `raw_json` | `headers` | yes |
| `_bridge_session_and_csrf` | `endpoint_captures` **directly** | `cookies` | **bypassed** |

So no bridge has the defect — but only because one of them works around the
projection. The **matcher** has no such workaround: `_response_tokens` reads
`raw_json` and nothing else. That is why the cookie evidence is reachable by the
bridge (which is how the `weak-session-id-probe` suggestion exists at all) and
unreachable by any playbook.

## 2(c) Things noticed in earlier rounds that nobody returned to

1. **Library size is a global variable.** `build_corpus_model` derives `df`/`n` from
   the entire library, so adding one playbook (`33 → 34`) changes *every*
   specificity score slightly. Recorded in `REPORT-…-round4.md §3.3` as a limitation
   of the measurement, with the sentence "a playbook is never a local change, and
   the report should say so before the next round adds more." Nothing was done. It
   is the mechanism behind item 7 and behind the 0.025 margin in §1.2.
2. **Crawl nondeterminism.** `dvwa12` and `dvwa13` ran identical crawler code
   against the same target and produced 79 and 104 findings at `impossible`. This
   was used to withdraw the Docker false-positive claim and then dropped. Nobody
   asked *why* the crawl is not reproducible. For a tool pointed at a real target,
   an unreproducible crawl is a correctness problem, not a benchmarking nuisance.
3. **`checks.fetch_form_state` returns `({}, {})` on any network error**
   (`app/checks.py:1045`). Documented as deliberate ("so the caller falls back to
   its legacy path") and never revisited. The effect is that CSRF token discovery
   degrades silently: no log, no counter, no way to tell "no token" from "could not
   fetch". Scope refusals correctly propagate.
4. **Header collapsing** (`crawl_modes.py:237`) — known in `checks.py`, never fixed
   in capture. Now item 2 of TASK 1.

One incidental defect *was* picked up: the CORS category rejection, recorded in
`REPORT-2026-10-27-tasks-0-4.md:251` as "not a cosmetic problem", became TASK 1
item 1. That one did get returned to.

## 2(d) Anything invented?

No. Everything above is either measured or explicitly labelled unmeasured, and the
one number that was available and tempting (`weak_id` +4) is refused with the
reason given in §1.3.

---

# Open items — decisions I am not making alone

**O1 — weak_id attribution (measurement criteria).**
Should a session-scoped finding (`kind=discovered_cookie`, path `/`) count for a
route-scoped module (`/vulnerabilities/weak_id`)? Counting it is worth +4 modules.
I recommend **no**, and recommend fixing the bridge instead. This is a change to
what is being measured, so it is the operator's call and must never be reported as
a detection gain.

**O2 — promote captured cookie facts to matcher evidence.**
Measured +4 modules (§1.2). Two sub-decisions: broad (`hdr:set-cookie`, thin margin,
no FP control) or specific (`cookie:no-samesite` etc., needs a tokenizer class).
Requires a live non-DVWA control run first — 0 of 916 stored sides carry the key.

**O3 — `weak-session-id-probe` fires on cookie *name* alone.**
Any host with `PHPSESSID`/`JSESSIONID`/`connect.sid` gets a suggestion. Highest FP
in the pipeline, and it is mine. Either stop writing the match and keep it as the
internal precondition its docstring describes, or implement real entropy testing.

**O4 — `hdr:set-cookie` as a Tier-B admission token.**
If promoted broadly, 5 playbooks gain a free gate pass on nearly any login
response. Needs a decision on whether a "cookie was set" observation is specific
enough to admit a suggestion on its own. I think it is not, without an attribute
condition.

**O5 — `capture["signals"]` has no consumer in the scan path.**
Computed, stored, ignored. `structural_tokens` needs a class for it before the
projection can carry it. Worth deciding whether signals are a matcher input at all,
or whether they stay CLI/`chains`-only.

**O6 — secret values from JS (`secret-sha256:`).**
`app/signals.py` already hashes secrets it finds. Surfacing them is a liability
decision (what the tool stores, and for how long), not an engineering one.

---

# What was and was not done

* Nothing in `app/` was modified this round. The only files written are three lab
  scripts under `labs/dvwa-levels/` (`header_blockers.py`,
  `measure_cookie_projection.py`, and this document).
* No commit, no push.
* `PROGRESS.md` was **not** updated — this round produced no applied change to
  record.
