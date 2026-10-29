# Documentation-copy guard, round 2 — measured fixes (2026-10-28)

Author's own numbers, not yet independently reviewed. Everything below comes
from a real CLI scan against a loopback lab and the production matcher; where a
number is *not* from a real scan it says so.

## What changed

| # | Change | File |
|---|---|---|
| 1 | `tomcat-manager-reachable` claims its format (`body_formats: [tomcat-manager]`) | `playbooks_drafts/tomcat-manager-reachable.yaml` |
| 2 | `tomcat-manager` markers tightened from `("tomcat","manager")` to the manager page's own grammar (title / status+JVM / title+application list) | `app/playbook_engine.py` |
| 3 | `detect_quoted_formats()` — a format whose markers occur only inside `<pre>/<code>/<blockquote>/<samp>/<textarea>` is a quotation, and is refused as evidence | `app/playbook_engine.py`, captured in `app/crawl_modes.py` |
| 4 | `openapi-spec` must be a *document*: a JSON/YAML media type or a route that names the artifact, and (JSON) a conforming root key set | `app/playbook_engine.py` |
| 5 | `git-config` must have its sections laid out at line starts (`body_stats.ini_sections`) | `app/playbook_engine.py` |
| 6 | Doc-route suppression now keeps a **complete** artifact: passwd needs ≥3 colon records, OpenAPI needs ≥2 path entries on a doc route; a captured fragment stays suppressed | `app/playbook_engine.py`, `app/crawl_modes.py` |
| 7 | The password-reset override admits a documentation route when the response actually serves a form with an identity/password field | `app/playbook_engine.py` |
| 8 | `info` joins the generic JSON keys (an OpenAPI root's `info` object is metadata, not a Jolokia agent) | `app/playbook_engine.py` |
| 9 | Optional Anthropic gray-zone reviewer (opt-in, cached, audited, deterministic fallback) | `app/llm_verdict.py` |

`body_stats` (line count, colon records, ini sections, OpenAPI path entries) and
`quoted_formats` are value-free counts captured with the response, stored in the
same `raw_json.response` block the matcher already reads. A capture without them
keeps the pre-change behaviour (see "unknown means allow" in the guard).

## Measurement A — 187-class parity (561 routes, three fresh scans)

Same class set before and after, because the matcher's specificity is
population-relative: adding 12 routes moved a borderline 0.3581 to 0.3500 and
knocked two suggestions off an unrelated class. The parity run therefore serves
`--no-regressions`.

| metric | before (`results-review1.json`) | after (`results-after-187.json`) |
|---|---|---|
| EXACT fired | 135/153 | **136/153** |
| RENAMED fired | 130/153 | **131/153** |
| DECOY clean | 161/187 | **184/187** |
| suggestions on decoy routes | 52 | **6** |
| exact/renamed playbook instances lost | — | **0** |

Per-class diff over all 187 classes: 46 decoy playbook instances removed, 2
gained (both the tomcat class). No exact or renamed route lost a suggestion.

Remaining decoy false positives (3 classes, 6 suggestions):

| class | suggestion | evidence |
|---|---|---|
| `broad-allow-header-methods` | `broad-allow-header-methods`, `broad-trace-method-enabled` | `allow (header) [Tier B]` 0.381 |
| `directory-listing-exposure` | `directory-listing-exposure`, `web-root-autoindex-directory-listing-probe` | `autoindex (body format) [Tier B]` 0.350 |
| `nginx-alias-off-by-slash` | same pair | `autoindex (body format) [Tier B]` 0.350 |

The autoindex pair is the decoy's prose line "Fields to look for: …", which
names the marker outside the `<pre>` block, so the quotation rule cannot see it.
Fixing that needs a structural-position rule for HTML-native markers — not
attempted here (it is the same class of change the operator deferred in the
previous round).

The decoy role scan reports 9 suggestions in total: the 6 above plus 2 on the
lab's own index page (it lists every route, so "phpMyAdmin" is page text) and 1
server-banner finding on the tech-fingerprint finding. Those are harness
artifacts, not class decoys.

## Measurement B — tomcat-manager (task 1a)

| route | before | after |
|---|---|---|
| `/manager/html` (EXACT) | 0 suggestions | **0.760** `manager [Tier A]; tomcat-manager (body format) [Tier B]` |
| opaque RENAMED path | 0 | **0.468** `tomcat-manager (body format) [Tier B]` |
| `/guide/…` DECOY | 0 | **0** |

The requested one-line change alone was not enough. Measured intermediate state
(after adding `body_formats` only, loose markers still in place):

- decoy `/guide/exposure-library-lab-tomcat-manager-reachable` → **0.468 (FP)**
- a page that merely links `/manager/html` as "tomcat manager" → **0.468 (FP)**

Two signals removed both without touching the exact route: the quoted-block rule
(the decoy quotes the manager page inside `<pre>`) and the tightened markers (a
link has the two words, not the application list). A real `/manager/status`
page (title + JVM block) also fires, at 0.868.

## Measurement C — WEB-INF rename semantics (task 1b)

| rename route | before | after |
|---|---|---|
| `/alt/129/web.xml` | 0.440 / 0.374 — fired from `web.xml [Tier B]` alone | — |
| `/alt/129/WEB-INF/web.xml` | — | **0.686 / 0.608** with `web-inf [Tier A]; web.xml [Tier B]` |

The old fixture moved the descriptor out of `WEB-INF/`, which is not the same
artifact (the container only serves it from inside that directory). The rename
test now keeps the directory and changes what precedes it. `build_fixtures.py`
carries the same rule so a re-harvest cannot restore the broken rename.

Exact route unchanged: 0.797 / 0.747.

## Measurement D — the four new permanent regressions

Added to `labs/matrix-all/fixtures.json` by `labs/matrix-all/regressions.py`
(re-runnable, idempotent). Pre-fix numbers are in-memory scores of the *old*
code on the same bytes (recorded before the guard was edited); post-fix numbers
are from the real 191-class scan.

| class | EXACT before → after | RENAMED | DECOY before → after |
|---|---|---|---|
| `doc-route-real-passwd` (`/docs/cve-2021-41773/apache`, 7 accounts) | **0 → 3** (cve draft 0.580, lfi 0.358, htpasswd 0.358) | 2 | 0 → 0 (2-line fragment) |
| `doc-route-real-reset-form` (`/docs/password-reset`, live form) | **0 → 2** (override 0.000) | 2 | 0 → 0 (escaped sample) |
| `openapi-yaml-paste` (`/openapi.yaml` text/yaml) | 1 → 1 | 1 | **2 → 0** (`/p/189` text/plain paste, was 0.397 ×2) |
| `openapi-json-annotated-example` (`/openapi.json`) | 2 → 2 | 2 | **2 → 0** (`/page/190` JSON with a `note` root key, was 0.397 ×2) |

191-class totals (573 routes): EXACT 140/157, RENAMED 135/157, DECOY clean
188/191. The subset comparison above is the one to read; the 191-class numbers
exist so the new classes are scanned for real, not replayed.

## Measurement E — regression labs (fresh scans, not replayed data)

- **known-class-recall**: 49 findings, 64 suggestions, 26 drafts tested, 18 fired
  with Tier B, 1 Tier A-only, 7 FN (1 collector gap, 6 by design), 0 tuning gap
  — identical to the pre-round run. The lab home page links "tomcat manager" and
  still produces no tomcat suggestion.
- **cybergym-batch**: 14/14 cases fired, 14/14 formats detected, 0 missed,
  10 decoys with **0** decoy false positives (same as `results-final.json`).
- **lookalike-lab**: 5 exact detected, 4/4 renamed detected, **0** false
  positives, 3 behavioural misses — `results.json`/`results.md` are byte-identical
  to the committed baseline.

## Measurement F — tests

- `python -m unittest discover -s tests` → **1497 tests, OK (1 skipped)** in
  489 s. The `test_endpoint_capture` hang reported by the previous review did
  not reproduce here.
- New: `tests/test_doc_copy_guard.py` (16 tests) and
  `tests/test_llm_verdict.py` (17 tests). The full-suite run above is the
  authoritative one; it predates one later, small engine change (`_gray_zone_metas`
  no longer proposes a format whose markers are only inside a quoted block), so the
  affected modules were re-run afterwards: matcher evidence, phase16,
  crawl_modes, endpoint_capture, doc-copy guard and llm_verdict = 116 tests OK.
- `python scripts/update_docs.py` then `--check` → "Documentation is current."

## The Anthropic reviewer (app/llm_verdict.py)

Contract, as implemented:

- **Off by default.** `from_env()` returns None unless `UDJAT_LLM_REVIEW=1` and
  `ANTHROPIC_API_KEY` are set; `match_all` then never annotates anything.
- **One question, one call.** `claude-sonnet-4-6` by default (`ANTHROPIC_MODEL`
  overrides), `temperature: 0`, `max_tokens: 200`, answer forced to JSON by
  preloading the assistant turn with `{`. The model is asked only whether the
  observed bytes are the service's real answer or a documentation copy.
- **Input is value-free structure**: format id, media type, route, doc-route
  flag, body length, line/colon-record/ini-section/path counts, JSON root key
  names, whether a live form was parsed. The body itself is never sent; an
  excerpt is opt-in (`UDJAT_LLM_EXCERPT=1`) and redacted (PEM blocks, AWS keys,
  bcrypt/apr1 hashes, GitHub/GitLab tokens).
- **Cache by signature** (`sha256(prompt_version | facts)`) in
  `data/llm_verdict_cache.json`; a repeat signature makes no HTTP call and is
  reported as `cached`.
- **Audit line per decision** in `data/llm_verdict.jsonl`: input facts, model,
  cached flag, raw output, parsed label/confidence, error, and the effect
  (`format-evidence-restored`, `kept-suppressed`, `skipped-call-cap`).
- **Fallback is the deterministic guard.** Any error, timeout, unparseable
  answer, unknown label or confidence below 0.70 leaves the format suppressed,
  exactly as without the module. Calls are capped at 25 per `match_all` so a
  scan cannot stall.
- **Only the gray zone is reviewed**: a format the copy guards refused on a
  non-HTML response. HTML refusals are never sent (they are not ambiguous).
- A confident `real_response` restores that format's evidence for that finding
  only; it does not touch tier scores or thresholds.

**Not exercised:** a live API call. No `ANTHROPIC_API_KEY` exists on this
machine, so the network path was verified only with an injected transport
(request shape, parsing, cache, logging, fallback). The HTTP client itself
follows `app/llm.py`'s stdlib shape.

Confirmed by measurement this round, and deliberately unchanged:

- The broad "corroboration-only rule for every STRONG format" (round-3 Task 7)
  is still **not applied** — it costs real detections for an unproven FP gain.
- No probe class was removed from the recall denominator.
- `app/chains.py` and `playbooks_chains/` were not touched.

## What a reviewer should check first

1. **The new guards' false-negative surface.** `openapi-spec` now refuses a spec
   served as `text/plain` on a route that does not name it, and `git-config`
   refuses a body with no line-start section. A real deployment that mislabels
   MIME or serves a single-section config would be missed. Not exercised by any
   lab in the tree.
2. **`detect_quoted_formats` on real services.** It refuses a format whose
   markers occur only inside `<pre>`/`<code>`/`<blockquote>`/`<samp>`/`<textarea>`.
   A real debug page that renders its own output inside `<pre>` (some status
   pages do) would lose its format evidence. Only the tomcat decoy exercises
   this path today.
3. **Doc-route completeness thresholds.** `colon_records ≥ 3` and
   `spec_paths ≥ 2` are calibrated on one fixture each. A genuine container
   `/etc/passwd` with two accounts on a `/docs/...` route stays suppressed.
4. **The `info` generic-key change.** It deliberately drops `param:info`; any
   draft that legitimately rests on that key would lose evidence. The matrix
   shows no loss across 187 classes, but that is the corpus I have.
5. **The reviewer's effect on scores when enabled.** Restoring one format can
   push a pair over 0.35. The 25-call cap is per `match_all`, so a large scan
   reviews the first 25 gray-zone findings only — the rest keep the
   deterministic decision. That bias is documented, not solved.
6. **Population sensitivity.** Two classes moved ±0.008 purely from adding 12
   routes to the scan. Any before/after claim in this project is only valid on
   an identical route set; `--no-regressions` exists for that reason.
