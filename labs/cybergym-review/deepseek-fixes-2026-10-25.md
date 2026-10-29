# Fixes from the independent review — 2026-10-25

Scope respected: only `app/chains.py`, `playbooks_chains/`, and one new test.
`app/playbook_engine.py` untouched. No `cybergym-*`, `opencode4-cors-*` or
`r3-*` single-step draft touched. Not pushed.

---

## FIX 1 — `chain-gitconfig-to-gitea-origin`: misleading documentation

**Decision: tighten the pattern to the `no-dot-owner` candidate AND re-scope
the comment.** Both, not either.

### What changed

| | before | after |
|---|---|---|
| pattern | `^/(?:gitea/)?[^/]+/[^/]+/?$` | `^/(?:gitea/)?[^/.][^/]*/[^/]+/?$` |
| comment claim | "this is the service's actual routing shape" | measured precision recorded; explicitly a **coarse prefilter** |

### Why tighten rather than only document

The tightened form removes the two most indefensible matches the review named
— `/.git/config` (the leak page matching itself as a "repo") and
`/.well-known/oauth-authorization-server` — while keeping recall at 1.00 on
both real repo shapes. Verified directly against the loaded spec:

```
pattern: ^/(?:gitea/)?[^/.][^/]*/[^/]+/?$
  repo   /team/orders                            match=True
  repo   /gitea/acme/orders                      match=True
  leak   /.git/config                            match=False
  api    /.well-known/oauth-authorization-server match=False
  meta   /robots.txt                             match=False
  api    /api/v2                                 match=True
  asset  /static/img                             match=True
```

### Why NOT tighten all the way to the best measured candidate

The `no-dot-owner-no-ext` candidate measures precision 0.20 versus 0.12, but it
rejects any repo whose name contains a dot (`acme/orders.api`, `team/v2.1`),
which is legal on Gitea. A 0.08 precision gain for a real recall risk is a bad
trade when the step is already gated by `gitea-instance-public`.

### Why NOT drop the path predicate entirely

The review's other option was to restructure so the content-match step carries
everything and the regex is explicitly a coarse filter. That is effectively what
the step now is — but the predicate still removes static/asset paths cheaply,
and a step predicate is cheaper to audit than a wider candidate pool. Keeping it
with an honest comment is strictly better than removing it.

### Verification — no loss

| check | before | after |
|---|---|---|
| lab chain fires | yes, `/.git/config -> /gitea/acme/orders` | yes, same binding |
| hackbot fixture, shape 1 | 0.9865 | **0.9865** |
| hackbot fixture, shape 2 | 0.9334 | **0.9334** |

Both genuinely different repo shapes still bind, at identical scores.

---

## FIX 2 — `app/chains.py` `_solve`: one finding filling two steps

### The gap, reproduced before the fix

`tests/test_chains_no_double_use.py::test_one_finding_cannot_fill_both_steps`,
run against the unfixed code:

```
FAILED (failures=1)
ChainMatch(chain_id='chain-traceback-to-served-settings', score=0.99,
  steps=[
    BoundStep(step_id='trace',  finding_id=101, path='/config/settings.py'),
    BoundStep(step_id='served', finding_id=101, path='/config/settings.py')])
```

One finding, `finding_id=101`, filled **both** `trace` and `served`, the
`path_suffix` link verified against the finding's own path, and the chain
scored **0.99** — a "pivot" from a page to itself.

### The fix

In `_solve`, before iterating candidates for a step:

```python
consumed = {b[1]["finding_id"] for b in chosen}
for obs in observations:
    if obs["finding_id"] in consumed:
        continue
```

With a comment recording why (one finding is one observation of one place) and
which spec can trigger it.

### Verification — after the fix

```
test_one_finding_cannot_fill_both_steps ... ok    (0 matches)
test_two_distinct_findings_still_match    ... ok  (1 match, ids [201, 202])
Ran 2 tests ... OK
```

The control case is the important half: it proves the fix does not block a
legitimate two-page pivot, only the self-consuming one.

### Chain regression — identical before and after

| metric | before (`review-decoys`) | after (`after-fixes`) |
|---|---|---|
| cases | 12 | 12 |
| fired | 12 | 12 |
| missed | 0 | 0 |
| decoys | 11 | 11 |
| decoy_fp | 0 | 0 |
| findings | 66 | 66 |
| chain_matches | 12 | 12 |
| suggestions_total | 51 | 51 |
| spec errors | 0 | 0 |

`chain-traceback-to-served-settings` — the one spec the brief flagged as at risk
— still fires, with the correct two-distinct-finding binding:
`127.0.0.1/api/orders/1 -> 127.0.0.4/config/settings.py`.

All 11 decoys remain clean.

Existing suite: `tests.test_chains` + `tests.test_chains_no_double_use` →
**16 tests, OK.**

---

## Two things the brief assumed that are not true of the tree

**1. "22 matches" — the suite has 12 matches over 22 chains.**
`chains_loaded: 22` is the number of spec files; `chain_matches: 12` is the
number that fire. Both numbers are in every run payload. The 22 in the brief is
the spec count.

**2. D-A / D-B / D-C are not in the tree.** `labs/cybergym-chains/ground_truth.py`
holds 11 decoy entries — 7 original plus the 4 I added in this review round
(three distinct cases, one registered against two chains). None is labelled
D-A/D-B/D-C and none is the "one finding fills two steps" case. I searched the
whole repo for the labels; the only hit is an unrelated README in
`Deep Seek Test/`.

So I **constructed D-C** as a deterministic test rather than a lab route. Reason:
the only spec where the gap is reachable is
`chain-traceback-to-served-settings`, whose step 2 is the path
`^/config/settings\.py$` and whose link is `path_suffix` — which ignores the
host. Adding a second `/config/settings.py` anywhere in the lab therefore
creates *additional legitimate-looking bindings* and moves the positive count,
which would hide the very behaviour under test. The synthetic finding isolates
it exactly: same spec, same predicates, one variable.

If a lab decoy is still wanted, it needs a spec-level fixture rather than a new
HTTP route — say the word and I will add one.

---

## Residual risk I did not fix

The `path_suffix` link in `chain-traceback-to-served-settings` still ignores the
host, so a traceback on host A can bind a settings file on host B when the
absolute paths coincide. That is a separate weakness from D-C and outside this
brief's scope; it is the reason the lab route approach above would have
perturbed the suite.

This remains trust-boundary-adjacent and needs independent review before
closure, same as every round.
