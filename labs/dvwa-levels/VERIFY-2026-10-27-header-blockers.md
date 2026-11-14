# Verification of the header-blocker audit

Date: 2026-10-27
Project: `dvwa13` (all four levels), library `311` playbooks.
**Nothing in `app/` or `playbooks*/` was modified. No commit, no push.**

Three checks requested: (1) does the BLOCKED list match the seven candidates from
the previous round, (2) is any other BLOCKED playbook part of the DVWA `EXPECT`
set, (3) for every playbook filed as *benign*, is the alternative Tier-B class
actually populated on DVWA — not just declared in the schema.

Check 3 contradicts what the previous report said. That conflict is stated in §5
and left uncorrected in place, per instruction.

---

## 1. Full output

`labs/dvwa-levels/header_blockers.py`, captured verbatim to
`labs/dvwa-levels/header_blockers.out` (64 lines). The five loader warnings at the
top are the CORS files and are unrelated to this audit.

```
audited (all hdr: tokens uncaptured): 18

7  BLOCKED — no path through the tier gate
       http-smuggling-probe
         dropped headers : ['origin']
         classes present : ['hdr', 'prose']
       session-fixation-check
         dropped headers : ['set-cookie']
         classes present : ['hdr', 'prose', 'status']
       cross-origin-asset-integrity-gap-check
         dropped headers : ['origin']
         classes present : ['hdr', 'seg', 'status']
       csrf-detection-methodology-state-changing-endpoint-with-no-a
         dropped headers : ['origin', 'referer', 'set-cookie']
         classes present : ['hdr', 'prose', 'status']
       opencode2-websocket-cswsh
         dropped headers : ['origin']
         classes present : ['hdr', 'prose', 'seg', 'status']
       opencode4-samesite-missing
         dropped headers : ['set-cookie']
         classes present : ['hdr', 'prose']
       session-cookie-attribute-hygiene-spot-check
         dropped headers : ['set-cookie']
         classes present : ['hdr', 'seg', 'status']

11  benign — the header is context, a Tier-B class carries the match
       authorization-matrix
         dropped headers : ['authorization']
         alternative     : ['body']
       jwt-alg-none-bypass
         dropped headers : ['authorization']
         alternative     : ['body', 'form', 'param']
       role-page-access-probe
         dropped headers : ['authorization']
         alternative     : ['body']
       shellshock-cgi-probe
         dropped headers : ['user-agent']
         alternative     : ['cve']
       broad-bearer-token-in-js
         dropped headers : ['authorization']
         alternative     : ['body', 'file']
       cve-2023-27524-apache-superset-default-secret-key-session-si
         dropped headers : ['set-cookie']
         alternative     : ['body', 'cve']
       dot-env-file-anonymous-read-check
         dropped headers : ['origin']
         alternative     : ['file']
       horizontal-resource-reachability-access-control-probe
         dropped headers : ['authorization']
         alternative     : ['body', 'tmpl']
       oauth-dynamic-client-registration-open
         dropped headers : ['authorization']
         alternative     : ['body', 'file', 'form', 'param']
       opencode3-jwt-none-alg
         dropped headers : ['authorization']
         alternative     : ['body', 'form', 'param']
       web-root-autoindex-directory-listing-probe
         dropped headers : ['origin']
         alternative     : ['body']
```

---

## 2. Check 1 — the seven candidates from the previous round

**Identical: same count (7), same names, same dropped headers.**

That agreement is weaker evidence than it looks, and it should not be counted as
corroboration. The previous round's "seven" was not produced independently — it
came from this same script, which I wrote and ran before reasoning about the
result by hand. Re-running it can only reproduce itself.

What the re-run does establish:

* the library did not change between the two passes — `316` yaml on disk, `311`
  loading, `5` failing, both times (`dead_playbooks.py` re-run today);
* no transcription error between the script output and the report.

What it does **not** establish: that the criterion is right. That is what checks 2
and 3 test, and check 3 says the criterion is too generous.

One wording defect in the script itself, found while checking:

> `7  BLOCKED — no path through the tier gate`

That label is false for five of the seven. `_tier_gate` admits Tier A alone when
two distinct tokens appear in two distinct field groups, and five of these
playbooks carry enough prose for that (`cookie`, `session`, `login`, `proxy`,
`balancer`, `samesite`). Only `cross-origin-asset-integrity-gap-check` (`app`) and
`session-cookie-attribute-hygiene-spot-check` (`account`) have a single Tier-A
token and are genuinely unable to pass.

The practical conclusion is unaffected, because **none of the seven produces a
match on DVWA at any level** (verified across all four `dvwa13` projects: zero of
the nine audited playbooks appear in `playbook_matches`). But the label should
read "no *Tier-B* path", and the script is wrong as written. Left uncorrected.

---

## 3. Check 2 — EXPECT membership

`EXPECT` covers 22 distinct playbook ids across 17 modules. Cross-referencing the
blocked list:

| blocked playbook | in EXPECT? |
|---|---|
| `csrf-detection-methodology-state-changing-endpoint-with-no-a` | **yes — `csrf`** |
| `http-smuggling-probe` | no |
| `session-fixation-check` | no |
| `cross-origin-asset-integrity-gap-check` | no |
| `opencode2-websocket-cswsh` | no |
| `opencode4-samesite-missing` | no |
| `session-cookie-attribute-hygiene-spot-check` | no |

So the direct answer is **no: `csrf-detection-…` is still the only expected
playbook inside BLOCKED.** The hypothesis that another expected playbook was
hiding there does not hold.

**But it holds somewhere else, and that matters.** Two `EXPECT` playbooks sit in
the *benign* list:

| benign playbook | in EXPECT? |
|---|---|
| `authorization-matrix` | **yes — `authbypass`** |
| `role-page-access-probe` | **yes — `authbypass`** |

Both are expected answers for `authbypass`, and `authbypass` scores `none` at all
four levels. Check 3 explains why.

### Effect on O2 (cookie promotion)

Unchanged at **+4 modules, `csrf` only**. Reason: O2 would give a Tier-B path to
four playbooks — `csrf-detection-…`, `session-fixation-check`,
`opencode4-samesite-missing`, `session-cookie-attribute-hygiene-spot-check` — and
only the first is in `EXPECT`. The other three are unscored, so they would add
suggestions and false-positive surface without adding a module.

---

## 4. Check 3 — is the "alternative" class actually populated?

Method: for every benign playbook, take the tokens it declares in a non-header
Tier-B class, then intersect them with the evidence that real findings actually
offer (`_finding_evidence` over every finding of `dvwa13-medium`, 333 distinct
tokens). A token that is declared but never observed is the same dead end as an
uncaptured header — harder to see, because the schema looks satisfied.

**Result: 0 of 11 populated.**

| benign playbook | alternative tokens declared | observed on DVWA |
|---|---|---|
| `authorization-matrix` | `body:bearer-token-js` | none |
| `jwt-alg-none-bypass` | `body:bearer-token-js`, `body:jwt-none`, `form-param:alg`, `form-param:none`, `param:alg`, `param:none` | none |
| `role-page-access-probe` | `body:bearer-token-js`, `body:wp-rest-users` | none |
| `shellshock-cgi-probe` | `cve:cve-2014-6271` | none |
| `broad-bearer-token-in-js` | `app.js`, `body:bearer-token-js` | none |
| `cve-2023-27524-…` | `body:python-settings`, `cve:cve-2023-27524` | none |
| `dot-env-file-anonymous-read-check` | `env` | none |
| `horizontal-resource-reachability-…` | `body:bearer-token-js`, `tmpl:api/*/#` | none |
| `oauth-dynamic-client-registration-open` | `body:bearer-token-js`, `body:oauth-as-metadata`, 6 × `form-param:`/`param:` | none |
| `opencode3-jwt-none-alg` | `body:bearer-token-js`, `body:jwt-none`, `form-param:alg`, `form-param:none`, `param:alg`, `param:none` | none |
| `web-root-autoindex-directory-listing-probe` | `body:autoindex`, `body:svn-entries` | none |

One concrete case, as requested — the `authbypass` route itself:

```
findings on /authbypass: 2
  kind=endpoint  value='192.168.1.13/vulnerabilities/authbypass/'
    tierB non-header tokens: NONE
    hdr tokens             : ['hdr:x-powered-by']
    total evidence tokens  : 12
  kind=endpoint  value='192.168.1.13/vulnerabilities/authbypass/authbypass.js'
    tierB non-header tokens: NONE
    hdr tokens             : NONE
    total evidence tokens  : 12
```

`authorization-matrix` wants `hdr:authorization` (a **request** header — the
capture records responses only) or `body:bearer-token-js` (a JWT app marker).
DVWA's authbypass page offers neither; the only Tier-B token present is
`hdr:x-powered-by`, which the playbook does not name.

This is not "DVWA is unlucky". These alternatives are stack markers —
`bearer-token-js`, `wp-rest-users`, `jwt-none`, `oauth-as-metadata`,
`cve-2014-6271`. They are legitimate on real targets and will populate there. They
are structurally absent from a PHP/MySQL session-auth app.

---

## 5. Conflicts with the previous report — stated, not fixed

**C1 — `PLAN-2026-10-27-post-round4.md` §2(a):**
> "11 benign — the header is context; a Tier-B class from another evidence type
> carries the match"

False as written. The clause "carries the match" is a claim about behaviour, and
it was derived from the schema. On DVWA, **0 of 11** alternatives are populated, so
none of them carries anything. The correct statement is: *benign in the schema,
unpopulated on this target*. The label should have been "alternative declared" and
the behaviour left unasserted until measured.

**C2 — same section:**
> "Of those 7, only 2 are genuinely dead"

Right about the gate, too generous about the outcome. All seven are dead **in
practice on DVWA** — no match at any level — because the five that can pass Tier A
still score below threshold. "Only 2 are genuinely dead" invites the reading that
the other five are alive; they are not, they are merely *reachable*, which is worse
because a reachable-but-generic playbook can only fire as a false positive.

**C3 — §1.4:**
> "authbypass … DVWA impact is plausibly +4, but I have not measured it"

Incomplete, and the incompleteness changes the plan. The +4 is not merely
unmeasured: on DVWA it is **unreachable through the matcher**, because both
`EXPECT` playbooks for `authbypass` require either a request-side header the
capture never records or body markers for stacks DVWA does not run. Adding a
second role (`sessions.py` + `authz.py`) will not make them fire. What would:
`app/authz.py` already executes a bounded authorization matrix, so the realistic
path is a **bridge** that writes `playbook_matches` when the matrix actually
demonstrates a privilege difference — the same shape as
`_bridge_session_and_csrf`, not a playbook-evidence change.

**C4 — `header_blockers.py` output label.** "no path through the tier gate" is
wrong for 5 of 7 (§2). Practical conclusion unaffected.

**Numbers that do not change:** `40/64 (62.5%)`, `10/16` per level, `10/17`
all-modules, and O2's `+4` for `csrf`. Nothing in this verification moves the DVWA
figure, because nothing was applied.

---

## 6. What this implies for the ranked plan

| item | before this check | after |
|---|---|---|
| O2 cookie promotion | +4, thin margin, no FP control | **unchanged** (+4, csrf only). Still needs a live non-DVWA control. |
| authbypass second role | M–L, +4 possible | **reclassified**: not a playbook-evidence fix. Needs an `authz` bridge that writes matches when the matrix proves a difference. Larger, but it is the only path that can work. |
| the 11 "benign" | harmless | **not harmless**: 11 playbooks that look covered and can never fire on a session-auth target. Library-quality issue, not a scoring one. |
| `header_never_captured` headline | 18 | 18 audited → 7 no Tier-B path → **all 18 unpopulated on DVWA**. The number was never the useful one; "declared but unobserved" is. |

The general lesson, and the reason check 3 was worth running: **the audit was
reading the schema on both sides.** It asked whether the playbook declares a class
the capture can fill, and never whether the target fills it. Two of the four
findings above (C1, C3) come from that single blind spot.
