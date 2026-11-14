# Headings on documentation routes — the last two decoy classes (2026-10-29)

Author's own numbers, measured on a full fresh scan of `labs/matrix-all`
(187 classes, 561 routes, `--no-regressions`, one scan per role). Not
independently reviewed.

## The rule

The structural round closed 185/187 decoy classes. The two that survived were
the same shape: a **heading that names the product** satisfied a format whose
marker is that product's name.

```
broad-kafdrop-ui-exposed        <title>/<h1> say "kafdrop ui …"   -> kafdrop-ui (marker: "kafdrop")
r3-werkzeug-debugger-exposure   heading says "werkzeug debugger"  -> stack-trace (marker group: ("werkzeug debugger",))
```

`detect_quoted_formats()` now masks `<title>/<h1..h6>` **only when the route is
documentation-shaped** (`/docs/…`, `/guide/…`) — the same scoping that paragraph
masking already uses. A product's own page keeps its heading; a debug page under
`/checkout/1` is not a documentation route.

## Measured before/after (fresh scans, same population)

| state | EXACT | RENAMED | DECOY clean | decoy suggestions |
|---|---|---|---|---|
| before (structural round, rule D) | 135/153 | 130/153 | 185/187 | 6 |
| **after (heading rule)** | **135/153** | **130/153** | **187/187** | **0** |

Zero detections lost; the last two classes closed. Per-class:

```
broad-kafdrop-ui-exposed        exact ok  renamed ok  decoy clean
r3-werkzeug-debugger-exposure   exact ok  renamed ok  decoy clean
broad-allow-header-methods      exact ok  renamed ok  decoy clean
```

`r3-django-debug-page-exposure` stays exact/renamed **False**: both its formats
are recorded as quoted because the page renders its traceback inside `<pre>`.
That is the known cost of the quote rule, unchanged by this one and still
documented as an open decision (see `results-structural.md`).

## Tests

`tests/test_doc_copy_guard.py::HeadingOnADocRoute` — 3 tests:

- a heading-only reference page on `/guide/…` is a quotation;
- the same heading on a real console route is evidence;
- a marker outside the heading still serves the format on a doc route.

`python -m unittest tests.test_doc_copy_guard tests.test_llm_verdict` = 46 OK.

## Reviewer checklist

1. The rule is route-scoped, not meaning-scoped. A real Kafdrop/Werkzeug page
   served under `/docs/…` would be suppressed if its only marker is the heading;
   decide whether that shape exists in practice.
2. `_HEADING_BLOCK_RE` is deliberately non-backreferenced (`</h[1-6]>` closes
   both `<h2>` and `<h4>`); malformed nesting only masks more text, never less.
3. Re-run `python labs/matrix-all/run_matrix.py --label hdr2 --no-regressions`
   (~13 min, three roles, one invocation per role is stable) to reproduce.

## Scope decided (2026-10-30): route + structure, not route alone

Reviewer item 1 above is closed. The heading is masked on a documentation-shaped
route **only when the page also reads as prose**. The extra condition is
structural and independent of the path:

- **no `<p>` at all**, plus a live-page structure (`<form>`, an app root, or a
  real `<table>` with more than a stub row) -> the page is a console and its
  heading is evidence, even under `/docs/…`;
- explanatory `<p>` text (with or without a search `<form>`) -> reference page,
  heading masked.

A heading-only stub with no structure stays suppressed on a docs route: the
conservative side is chosen where the page cannot tell us what it is.

Tests: `tests/test_heading_scope.py` — 5 cases (`/docs/` console keeps heading;
`/docs/` docs page suppressed; docs page with a search box still suppressed;
console at a normal route unchanged; heading-only stub stays ambiguous).

The full 195-class scan run after the change reports **DECOY clean 195/195,
EXACT 143/161, RENAMED 138/161** (`results-final.json`) — the same totals as
`results-reg195b.json` from before the merge/guard round. The condition only
withholds heading masking where the page has no prose and does have live
structure, and no decoy in either population has that shape, so decoys stay
closed. On the real target the same condition is what
keeps a genuine console on a docs-looking prefix visible; no such page exists in
either population, so this is a correctness guard, not a score movement.
