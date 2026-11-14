# Structural position for prose markers — measured, and what it cost (2026-10-28)

Author's own numbers, not independently reviewed. Every number below comes from
a fresh CLI scan of `labs/matrix-all` against the production matcher
(`--no-regressions`: 187 classes, 561 routes, three scans per state). Nothing is
re-scored from an older run: each state was scanned end-to-end after the code
change it describes.

## The question

The previous round closed 46 of 52 decoy false positives with
`detect_quoted_formats()` (a format whose markers occur only inside
`<pre>/<code>/<blockquote>/<samp>/<textarea>` is a quotation). Three classes
survived, all because their markers also appeared in a paragraph *outside* the
`<pre>`:

| class | evidence that fired |
|---|---|
| `broad-allow-header-methods` | `allow (header) [Tier B]` — the header name came from the **route** |
| `directory-listing-exposure` | `autoindex (body format) [Tier B]` — markers listed in a `<p>` |
| `nginx-alias-off-by-slash` | same autoindex pair |

So the rule to design is about *position*: where a marker sits decides whether it
is the artifact or commentary about it.

## Three rules, three fresh scans

| state | rule | EXACT | RENAMED | DECOY clean | decoy-role suggestions |
|---|---|---|---|---|---|
| **B** | prose (`<p>`) counts as commentary for **every** format | 132/153 | 127/153 | 185/187 (2 FP) | 6 |
| **C** | prose counts only for HTML-native formats (`autoindex`) | 135/153 | 130/153 | 168/187 (19 FP) | 39 |
| **D** | C, plus prose counts on **documentation-shaped routes** (`/docs/…`, `/guide/…`) | **135/153** | **130/153** | **185/187 (2 FP)** | 6 |

Chosen: **D**. Against C — the same code with the prose rule effectively off —
D costs **zero** detections and closes **17 decoy classes** (19 → 2). Against B,
D keeps **3 more EXACT** and **3 more RENAMED** classes at the same decoy count,
because B masks a paragraph on a real endpoint too.

The route-scoped half is what makes that possible: a debug page served at
`/tickets/5` prints its marker in a `<p>`, while a reference article lives under
`/guide/…`. A debug page is not a documentation route.

## Verbatim deltas (D vs C, per class)

Closed (all decoy suggestions removed, no EXACT/RENAMED change):

```
broad-apache-info-served        broad-axis2-admin-exposed
broad-graphiql-ide-exposed      broad-h2-console-exposed
broad-jmx-console-exposed       broad-nacos-console-exposed
broad-spring-boot-admin-exposed gitea-instance-public
golang-pprof-debug-exposed      opencode4-graphql-suggestions
exposed-python-settings-file    phpmyadmin-no-auth-dashboard
r3-jenkins-dashboard-anonymous  r3-laravel-ignition-exposure
r3-rails-debug-page-exposure    r3-symfony-profiler-exposure
directory-listing-exposure      nginx-alias-off-by-slash
broad-allow-header-methods      (this one via the route-header rule below)
```

## The header rule

`structural_tokens()` returns `hdr:` tokens for header-looking words. A route
segment (`/guide/broad-allow-header-methods`) therefore produced `hdr:allow` as
Tier B evidence, and two method-exposure drafts fired on a page that never sent
an `Allow` header. `_finding_evidence()` now skips `hdr:` tokens that come from
the finding's value tail or its route; captured response headers (`"allow": "GET,
OPTIONS"`) and header text in the body still produce them.

Measured cost on the same 187 classes: **0**. The two suggestions lost are
exactly the decoy's.

## What still fires (2 classes, 6 suggestions)

| class | suggestion | score | evidence | why the rules miss it |
|---|---|---|---|---|
| `broad-kafdrop-ui-exposed` | `broad-kafdrop-ui-exposed` | 0.468 | `kafdrop-ui (body format) [Tier B]` | the format's marker group is the product's own words, and the decoy's `<title>`/`<h1>` say "kafdrop ui … reference" — outside `<p>` and `<pre>` |
| `r3-werkzeug-debugger-exposure` | `server-stack-trace-disclosure-marker-scan`, `verbose-error-information-disclosure` | 0.350 | `stack-trace (body format) [Tier B]` | `stack-trace` counts `("werkzeug debugger",)` as a marker group, so a **reference article about** the werkzeug debugger satisfies it in its heading |

Both are the same shape: a heading that names the product satisfies a format
whose marker is a product name. Closing them needs "the marker must be the
document's own grammar, not its title", which is a larger change than this round
should make unmeasured.

## The honest cost of the (already shipped) quote rule

`r3-django-debug-page-exposure` is **not detected** on its EXACT route
(`/checkout/1`): both its formats (`stack-trace`, `django-debug`) are recorded as
`quoted` because the page prints its traceback inside `<pre>`. This is exactly
the false-negative surface the last review named ("a real debug page that renders
its own output inside `<pre>`"). It is measured here for the first time as a real
class loss, and it is **not** fixed this round: the same rule is what closes ~46
decoy classes, so any change to it needs its own before/after round.

`r3-rails`, `r3-werkzeug` and `r3-aspnet` debug pages still fire (3 suggestions
each on their exact route), because their markers also appear outside `<pre>`.

## What a reviewer should check first

1. **The route signal is a path string.** Prose masking now depends on
   `_doc_copy_route(path)` at capture time. A real artifact served under a
   `/docs/` path (`doc-route-real-passwd`, seven accounts) is still detected —
   its marker is not in a `<p>` — but this is the coupling to check.
2. **Decoy shape vs real shape.** 17 of the 19 decoy classes were closed by
   `<p>` masking, and the lab's decoy generator puts the format's first marker
   group in a `<p>` on purpose. A reviewer should build a decoy that lists the
   markers in a `<div>`/`<li>` (neither masked) and confirm the FP returns: the
   rule is position-specific, not meaning-specific.
3. **The two remaining FPs** are both "the title names the product". Confirm no
   real page is suppressed by any fix proposed for them.
4. **`r3-django`** — verify in the DB that its markers really are `<pre>`-only,
   and decide whether a real debug page deserves an exception.
5. **Population sensitivity.** The 187-class set is fixed across B/C/D, so the
   comparisons above are valid; any number compared against an older report
   (whose `fixtures.json` predates the 16:44 regeneration) is not.

## Test coverage added this round

`tests/test_doc_copy_guard.py` — 26 tests (`python -m unittest
tests.test_doc_copy_guard` → OK, 16 s). New: route-scoped prose masking (both
directions), a paragraph-rendered debug marker on a non-doc route, and the
single-section git-config and three-record passwd threshold variants on
differently shaped fixtures (round-2 task 2).
