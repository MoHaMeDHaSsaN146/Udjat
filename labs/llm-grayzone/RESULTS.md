# First live measurement of the gray-zone reviewer (2026-10-29)

Author's own numbers, not independently reviewed. Everything below comes from a
real loopback scan of `labs/llm-grayzone` through the production capture path and
real HTTP calls to an OpenAI-compatible provider — no simulated verdicts.

## Why a new lab

The 187-class matrix has **0 gray-zone candidates across 582 findings** (exact,
renamed and decoy roles): `_gray_zone_metas()` skips HTML media by design, and
the only non-HTML doc-route artifact in the matrix (7 accounts) is allowed by its
grammar. So a matrix scan can never exercise the reviewer. `labs/llm-grayzone`
serves the two shapes the guard is genuinely unsure about, plus deterministic
controls:

| route | shape | guard | gray zone? |
|---|---|---|---|
| `/docs/advisory/passwd-snippet` | `text/plain`, 2 colon records | refused (<3 records) | **yes** |
| `/p/9` | `text/plain` YAML spec, 2 paths | refused (paste, no artifact route) | **yes** |
| `/docs/advisory/apache-2-4-49` | `text/plain`, 7 accounts | allowed | no |
| `/openapi.yaml` | `application/yaml`, 2 paths | allowed | no |
| `/internal/config` | `text/plain` git config, 1 section | allowed | no |
| `/guide/passwd-format` | HTML quoting the format in `<pre>` | quoted | no (HTML) |

Predicted before the run: 2 gray-zone formats. Actual: **2**. Baseline: 10
findings, **7 suggestions**.

## The provider

`https://text.pollinations.ai/openai`, model `openai-fast`, **keyless** (no
credential exists in the environment or `.env`; the operator offered one later,
this run deliberately used what was reachable). It allows 1 reply / 30 s per IP.

## Bug the live run found first: the system prompt was never forwarded

`Reviewer.review()` builds an Anthropic-shaped request with the classification
instruction in a top-level `system` field. `_openai_transport()` forwarded only
`messages` — so the model got the facts and the `{` prefill with **no
instruction**, and answered by *writing an example document*:

```
passwd-file -> "{alice:x:1000:1000:Alice Smith:/home/alice:/bin/bash"
openapi-spec -> "{Below is a minimal **OpenAPI 3.0** specification ..."
```

Both were correctly refused by the parser (unparseable), the deterministic guard
kept deciding, and nothing changed in the suggestion set — the fallback held.
Fixed: the transport now prepends the system turn when present (2 tests in
`labs/llm-grayzone/tests_system_prompt.py`).

## After the fix: real verdicts, and what they cost

| format | route | live verdict | confidence | effect |
|---|---|---|---|---|
| `passwd-file` | `/docs/advisory/passwd-snippet` | `documentation_copy` | 0.95 | kept suppressed |
| `openapi-spec` | `/p/9` | `real_response` | **0.70** (exactly the floor) | format restored |

Suggestion counts: baseline **7**, with reviewer **7** — but not the same seven:

```
only in baseline : finding 9  swagger-ui-exposed            0.3973  openapi-spec
only with review : finding 10 opencode2-api-doc-exposure    0.3500  openapi-spec
score change     : finding 9  opencode2-api-doc-exposure    0.3973 -> 0.3500
```

Two findings worth stating plainly:

1. **The restore re-opened the exact false positive the deterministic guard had
   just closed.** `/p/9` is the YAML paste from the independent review
   (0.397 -> 0 two rounds ago). A cheap model reading the same metadata the
   guard already used (`doc_route: false`) restores it at exactly the 0.70
   confidence floor.
2. **The annotation is not additive.** Restoring one format token changes the
   corpus document frequency, which re-weights every score: `swagger-ui-exposed`
   (0.3973, unrelated finding 9) disappeared while the newly admitted pair
   appeared at 0.35. Net count unchanged; composition worse. This was not
   visible in any prior injected-transport test because those never re-score the
   whole library with a restored token.

## Cache and fallback

- Pass 1 (empty cache): 2 calls, `cached: 0`, 1.8 s (the provider itself
  replayed an identical prior request; earlier identical calls took 8–25 s).
- Pass 2 and 3: 2 entries each, **all cached**, 0.7 s, byte-identical effects.
- Unreachable provider (`127.0.0.1:9`): suggestions exactly equal to baseline
  (`fallback_identical: true`).
- `audit-live.jsonl`: one JSON line per decision with input facts, model,
  cached flag, raw output, parsed verdict, and the effect on the final decision.

## What this means

- The layer is **safe by default** and its failure modes are the designed ones
  (error -> no decision -> deterministic result). No suggestion was ever lost by
  an API failure.
- With a cheap, unguided model it is **net negative today**: it admits a known
  false positive at exactly the confidence floor and perturbs global scoring.
- Enabling it is a *precision* decision, not a recall feature. Do not enable it
  in a scan that has no other guard; do not use a keyless shared endpoint for
  anything but this measurement.
- Candidate fixes (NOT applied — each needs its own measured round):
  a) raise `LLM_GRAY_ZONE_MIN_CONFIDENCE` above 0.70 or require a second,
     independent signal before restoring;
  b) restore formats without feeding them into the corpus df (per-finding
     evidence must not re-weight unrelated scores);
  c) never review a route whose only doubt is `doc_route` — the model reasons
     from the same flag, so it cannot add information there.

## Reproduce

```
python labs/llm-grayzone/run_grayzone.py            # live, 3 passes, ~3 min
python labs/llm-grayzone/run_grayzone.py --offline  # scan + fallback only
python -m unittest labs.llm-grayzone.tests_system_prompt
```

Raw: `labs/llm-grayzone/results-live.json`, `audit-live.jsonl`, `cache-live.json`.

## Isolation applied (2026-10-30) — candidate fix (b), measured

The corpus df is now built from **deterministic evidence only**
(`playbook_engine._population_evidence`): a format the reviewer cleared stays
evidence for its own finding, but is removed from the population table so it can
no longer re-weight unrelated scores.

Re-run with the same keyless provider and the same 6-route lab, recorded next to
the pre-isolation artifacts:

| artifact | baseline | with reviewer | only in baseline | only in reviewer |
|---|---|---|---|---|
| `results-live-before-isolation.json` | 7 | 7 | `[9, opencode2-api-doc-exposure, 0.3973]`, `[9, swagger-ui-exposed, 0.3973]` | `[9, opencode2, 0.350]`, `[10, opencode2, 0.350]` |
| `results-live.json` (isolated) | 7 | **9** | **none** | `[10, opencode2, 0.3973]`, `[10, swagger-ui-exposed, 0.3973]` |

- Finding 9 = `/openapi.yaml`, finding 10 = `/p/9` (the reviewed YAML paste).
- Before isolation the reviewer **removed** two suggestions from `/openapi.yaml`
  and moved one onto an unrelated finding. After isolation nothing is removed,
  and both new suggestions land on the finding that was actually reviewed.
- `fallback_identical` stays `true` in both runs: an unreachable provider still
  reproduces the deterministic set exactly (7 suggestions, no losses).
- Two real calls, then every later pass served from cache (unchanged behaviour).

Remaining known effect, unchanged by isolation and still the reviewer's call:
the restored format puts `/p/9` at exactly the 0.70 confidence floor, which is
the same band where the known YAML-paste false positive lives. Fix (a) — raising
the floor — is still not applied.

Raw: `results-live-before-isolation.json`, `audit-live-before-isolation.jsonl`,
`results-live.json`, `audit-live.jsonl`.
