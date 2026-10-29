# Phase 1 — Agent B: the five CORS drafts load (311 → 316)

**Date:** 2026-10-27 · **Agent:** B · **Levels owned:** medium + high · **Tag:** `dvwa14-p1b` (bundled into `dvwa14-p2`)

Owner note: `STATE.md` still lists Phase 1 as A's, but A's Phase 1 was the
`crawl_modes.py` half (headers/vary/dedup). The five drafts live in
`playbooks_drafts/`, which is mine under §4.2, and the lead confirmed the split
in the round-5 prompt. Both halves are in the tree now; no file overlaps.

---

## 1. What the defect actually was

`load_playbooks_with_errors` reads `playbooks/*.yaml` + `playbooks_drafts/*.yaml`
and **skips a file whose schema fails**, logging one warning. Five drafts
declared `category: CORS`, which is not in `WSTG_CATEGORIES`
(`app/config.py:26`). They were on disk, counted by nothing, and every
"library size" number silently read **311** while the directory held **316**.

Measured before the edit:

```
yaml files on disk : 316
playbooks that load: 311
dead files         : 5      all "bad category 'CORS'"
```

So this was never a matcher problem. It was a **silent partial load**: the
loader's design deliberately tolerates a bad file, and nothing asserted that
the tolerated set was empty.

## 2. The category decision — CONFIG, and what I rejected

The prompt proposed `CONFIG` and asked me to say so if I disagreed. I checked
the alternative and I am keeping `CONFIG`, but the counter-argument is real and
worth recording:

**Counter-argument examined:** WSTG files CORS testing under *Client-side
Testing* (WSTG-CLNT-11), so `CLIENT` is the literal WSTG chapter for it.

**Why CONFIG still wins:**

1. The corpus already carries this exact class as `CONFIG` —
   `opencode3-cors-credentials` (the sibling pilot's own file, `category:
   CONFIG`). Splitting one vulnerability class across two labels to follow a
   chapter number would make the taxonomy inconsistent for no detection gain.
2. These five describe **server response-header configuration** observed
   passively from a response, not browser-side logic flaws.
3. `category` is a label only, and I proved it rather than assuming:
   `_playbook_evidence()` (what the matcher inventories) reads
   trigger/context/keywords/technique/tool_hint/steps — never `category`. The
   test `test_category_does_not_change_playbook_evidence` pins that by
   validating the same playbook twice with CONFIG and CLIENT and asserting
   identical evidence.
4. `CONFIG` is not in `SECOND_CONFIRM_CATEGORIES = {"AUTHN","SESS"}`, so the
   mapping does not silently change the approval requirement either.

**Rejected:** adding `CORS` to `WSTG_CATEGORIES`. That would have made the five
files load in one line, and it would also have documented a category no other
tool or report understands — while hiding the fact that the loader accepted an
unknown class. `test_cors_is_still_not_a_wstg_category` fails if someone tries.

## 3. Are the five real checks, or near-copies of the old band?

Read all six side by side (`opencode3-cors-credentials` + the five). They are
**not** copies: each names a different response fact. But two of them carry a
weakness I will not paper over.

| draft | what it confirms | vs `opencode3` | verdict |
|---|---|---|---|
| `cors-null-origin` | `ACAO: null` + `ACAC: true` | distinct — `null` is not "any origin" | **real**, and genuinely exploitable via a sandboxed iframe |
| `cors-expose-headers-wildcard` | `Access-Control-Expose-Headers: *` | distinct header; `opencode3` reads only ACAO/ACAC | **real** |
| `cors-wildcard-credentials` | `ACAO: *` **AND** `ACAC: true` | distinct (wildcard vs reflection) | **spec-dead**: a browser rejects credentialed CORS when ACAO is `*`, so this configuration is not exploitable as claimed. It is a config error, not a data-read. `severity: medium` overstates it. Left unchanged (not mine to re-grade in this phase), flagged here. |
| `cors-http-origin` | ACAO reflects an `http://` origin + ACAC true | **strict subset** of `opencode3` (reflects *any* origin ⇒ reflects an http one) | real probe, duplicate **conclusion**: on a reflecting target both fire on the same response. Double-count risk, same shape as the CORS band exception. |
| `cors-methods-wildcard` | preflight `ACAM` includes `DELETE` | distinct | weak: `DELETE` in ACAM is ordinary on any REST API, so precision depends entirely on the Tier-A route gate. |

None of the five can auto-run (`auto_try: false`, `tier: draft`), and the
`test_cors_drafts_load_as_config` test pins both facts so a future edit cannot
promote them by accident.

## 4. Measurement

### 4.1 Load

```
before: 316 files / 311 valid / 5 skipped
after : 316 files / 316 valid / 0 skipped
```

### 4.2 Effect on the score, on a frozen population

§5 of the prompt expects "zero change". **That expectation is not true at the
score level, and it cannot be**: `build_corpus_model` computes specificity as
`(1+ln(N/df))/(1+ln N)` with `N = len(playbooks)`, so promoting five files moves
`N` 311 → 316 for *every* token in the library. I measured it instead of
assuming it away.

Harness: `labs/duo-round5/agent-b/measure_corpus_add.py`. It builds both
libraries itself (on-disk, and on-disk + the five forced to CONFIG), so the
same command is valid before and after the edit. Findings are frozen from one
finished scan, so the library is the only variable.

| level | findings | suggestions before → after | material added/removed | pairs that drifted | worst drift | threshold crossings |
|---|---|---|---|---|---|---|
| medium (`dvwa14-medium`) | 108 | 5 → 5 | 0 / 0 | 4 | −0.0064 | 0 |
| high (`dvwa14-high`) | 108 | 5 → 5 | 0 / 0 | 4 | −0.0064 | 0 |

Re-run **after** the edit: both libraries are 316, suggestions 5 → 5, drift 0
pairs, material 0. That confirms the entire before/after delta was the `N`
change and nothing else.

**Margin check** (the 4 drifting pairs are the 5 kept suggestions minus one):

```
0.7393  +0.3893  /vulnerabilities/upload/    file-upload-probe
0.6960  +0.3460  /phpinfo.php                php-info-page-exposure-check
0.6960  +0.3460  /phpinfo.php                phpinfo-page-exposed
0.6453  +0.2953  /phpinfo.php                opencode2-info-debug-page
0.5719  +0.2219  (host root)                 cache-poisoning-probe
```

The worst drift (0.0064) is 35× smaller than the smallest margin (0.2219), and
no pair came within 0.2 of the 0.35 threshold. So the honest statement is:

> **Zero material change; non-zero score drift, bounded at 0.0064, with no
> threshold crossing and a margin 35× the drift.**

Anyone who repeats this should re-measure the drift. The number is small but it
is not zero, and calling it zero would be a claim the code does not support.

### 4.3 What I deliberately did NOT do

- **No standalone live re-scan for Phase 1.** A re-crawl cannot detect a
  corpus-only change more sensitively than the frozen population above — it
  adds crawl non-reproducibility (79 vs 104 findings, measured in an earlier
  round) on top of a 0.0064 effect. The live scan for these two levels runs
  under `dvwa14-p2` and covers Phase 1 + Phase 2 at once; its module table is
  the Phase 2 report.
- **No claim that Phase 1 "raises detection".** It raises the **library size**
  from 311 to 316. That is a hygiene fix, not a detection gain, and it must not
  appear as an improvement in any trend line.

## 5. Tests

New file `tests/test_playbook_category_enum.py` (5 tests):

1. `test_no_yaml_file_is_skipped` — the real guard: loader errors must be empty
   *and* valid must equal the file count. This is the test that would have
   caught the original defect on day one.
2. `test_cors_drafts_load_as_config` — the five load, on CONFIG, still `draft`,
   still `auto_try: false`.
3. `test_cors_is_still_not_a_wstg_category` — blocks the shortcut fix.
4. `test_unknown_category_still_rejected` — the enum still rejects `CORS`.
5. `test_category_does_not_change_playbook_evidence` — the claim from §2.3.

Run: `145 tests OK` (this file + `test_matcher_evidence`,
`test_doc_copy_guard`, `test_phase16`, `test_cache_poisoning_probe`,
`test_lfi_probe`), 139s. The full 1653-test suite is Phase 8.

## 6. Files touched

- `playbooks_drafts/opencode4-cors-{expose-headers-wildcard,http-origin,methods-wildcard,null-origin,wildcard-credentials}.yaml`
  — one line each, `category: CORS` → `category: CONFIG`. Nothing else.
- `tests/test_playbook_category_enum.py` — new.
- `labs/duo-round5/agent-b/measure_corpus_add.py` — new harness.

`app/` untouched in this phase.

## 7. Exit criteria

| criterion | status |
|---|---|
| 5 files load (311 → 316) | **met** — 316 / 0 invalid |
| tests for the enum decision | **met** — 5 new tests, 145 in the affected set OK |
| zero change in DVWA numbers | **met at the material level** (0 added / 0 removed / 0 crossings); score drift 0.0064 recorded, not hidden |
| zero regression | **met** — same 5 suggestion pairs on the same module paths |

## 8. Still open from this phase

- Drafts still anchor on `hdr:set-cookie`, which the capture **redacts**, so
  that token is unreachable from real data (`opencode4-samesite-missing`,
  `session-cookie-attribute-hygiene-spot-check`, `cors-*`, and the csrf draft
  before Phase 2 gave it a reachable anchor). Not silently fixed here: it is a
  library decision across files, and one of them is load-bearing for Phase 2.
- `cors-wildcard-credentials` severity and the `cors-http-origin` overlap with
  `opencode3` are recorded above and left for the lead. Changing either is
  re-grading a benchmark playbook, not a hygiene fix.
