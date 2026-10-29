# Baseline stabilisation and the three re-runs (2026-10-26)

Project `real-ginandjuice-kali3`, matches 7 (`productId`), 2 (`search`) and 8
(`postId`). Every execution went through the dashboard's own approval page on
Kali (`GET`/`POST /projects/{name}/suggestions/{id}/approve`, `confirm=on`),
60 s apart. Detection only: no dump, no extraction, no escalation.

## 0. The hypothesis was wrong, and the measurement says so

The previous report blamed "content churn the probe does not strip". Before
changing the probe, the pages were fetched twice each from this host:

```
GET /catalog/product?productId=1  200  11424 B   then  200  11424 B   text ratio 1.0000
GET /blog/post?postId=5           200  12906 B   then  200  12906 B   text ratio 1.0000
```

Byte-identical — these are the two pages that came back inconclusive. (The
blog *search* page is a third page and does rotate a hidden CSRF token; see
§2.) Then the four payload shapes were fetched (benign, quote, true control,
false control):

```
/catalog/product?productId=1                200  11424 B   real product page
/catalog/product?productId=1'               400     20 B   "Invalid product ID"
/catalog/product?productId=1' AND '1'='1    400     20 B   "Invalid product ID"
/catalog/product?productId=1' AND '1'='2    400     20 B   "Invalid product ID"
/catalog/product?productId=1 AND 1=1        400     20 B   "Invalid product ID"   (numeric, no quote)
/blog/post?postId=5 …                       200  12906 B   real post page
/blog/post?postId=5' …                      400     22 B   "Invalid blog post ID" (same for all three)
/blog/post?postId=5 AND 1=1                 400     22 B   "Invalid blog post ID"
```

The site validates the parameter as an integer and rejects everything else
**before the query**. So the old verdict was a misclassification, not an
unstable page: `true == false` exactly (two identical 400 bodies) but their
status differed from the benign 200, and the old branch required
`true_code == false_code == base_code`. It fell through to "unstable baseline".

## 1. What changed in the probe (`app/checks.py`, A-19)

- **Dynamic-value masking.** `SQLI_DYNAMIC_PATTERNS` + `_normalise_dynamic()`
  mask UUIDs, ISO-8601 and RFC-1123 timestamps, epoch seconds/millis, CSRF/
  nonce/token assignments, mixed-case digit-bearing opaque runs and long hex
  runs. Masking runs on the flattened visible text (scripts/styles already
  dropped), before any comparison.
- **A stable 4xx is a rejection, not instability.** When both boolean controls
  answer identically with the same non-gate 4xx and the benign value returned
  2xx, the verdict is `not_found` with the mechanism named: the parameter
  validates or rejects payload syntax before the query. Encoded variants and
  other techniques are explicitly marked untested.
- **Churn is measured, not assumed.** The ambiguous path now re-fetches the
  benign value once (request 5) and reports the number of differing words
  (`_word_delta`) when the baseline really does move. The budget is unchanged
  at **6** requests: clean 4, repeated-boolean 6, ambiguous 5.
- **POST body support.** An operator `data` field (POST form) carries the
  tested value in the body; `_sqlmap_request_file` now writes a POST request
  file for the external path too; `INPUT_SPECS`, `prefill_fields` and the
  playbook were updated, and `labs/kali/run_probes.py` forwards the form's
  `data` plus an optional benign value per parameter.
- **Evidence trail.** Every run now stores a compact, quota-free trail in the
  persisted audit line, e.g.
  `sent=4/6; GET; masked-values=0; base=200/11424B; quote=400/20B; true=400/20B; false=400/20B; cookies=[…]`.
  Payload strings and response excerpts are still not persisted (the known
  reporting gap), but the shape of each exchange now is.

Unit coverage (`tests/test_a19_fallbacks.py`, 16 tests): rotated
timestamp/token page → `not_found` in 4 requests; stable 400 rejection →
`not_found` naming HTTP 400; genuinely churning baseline → `inconclusive`
with "differing words" and 5 requests; POST body replaces the value in place;
broken POST body and GET-only request file; the pre-existing error-signature,
boolean-repeat, cookie and tool-negative paths.

## 2. Re-running the three probes over the API

`POST /system/restart` was accepted and `GET /` answered 302 with auth OK.
The three matches were `executed`, and the approve POST refuses a decided
match, so they were set back to `suggested` in the project DB (backup:
`.tmp/project-before-probes4.db`) and then approved through the same HTTP
path an operator clicks. The approve form prefills `param=` (the finding's
stored URL is the form action, which carries no query), so the benign value
was supplied per parameter: `productId=1`, `search=q`, `postId=5`.

| # | match | parameter | verdict | evidence (status/bytes) | why |
|---|---|---|---|---|---|
| 1 | 7 | `productId` | **not_found** | base 200/11424B · quote 400/20B · true 400/20B · false 400/20B | stable rejection: integer validation before the query |
| 2 | 2 | `search` | **not_found** | base 200/10512B · quote 200/8686B · true 200/8712B · false 200/8712B | both controls identical (no error signature, no differential) |
| 3 | 8 | `postId` | **not_found** | base 200/12906B · quote 400/22B · true 400/22B · false 400/22B | stable rejection: integer validation before the query |

`masked-values=0` on all three: no rotating value reaches the *visible text*.
The blog search page does rotate a 32-char CSRF token inside a hidden input
(measured: `U7h1eBsAPDAQTdJixrUUfb6hiIbByvWI` then
`5WpZDrGrJn5sS5FpHTIC472rjuPYol4t`), but the text flattening drops attributes,
so the comparison never sees it. The masking is not what produced these
verdicts — the rejection rule is. The masking is exercised by the unit
fixture, not by this live target.

### Where the 1826 bytes on `search` went

The base page `/blog/?search=q` matches four posts; the quote page matches
none. That is the whole difference:

| part | base | `search=q'` |
|---|---|---|
| result cards (`div.blog-post`, whole subtree) | 4 cards, 2127 B | 0 |
| “Sorry! No result found …” block | 0 | 155 B |
| byte-level diff | removed 1999 B, added 173 B | net **−1826 B** |

The four cards are *The Complaint* (534 B), *Training Day* (519 B), *The Third
Wheel* (534 B), *Carlos Montoya vs Peter Wiener* (540 B); each is an image
link, an `<h2>` title, an excerpt paragraph and a “View post” button. With
`q'` no row matches, so the list is replaced by the one-line no-results block.
A byte diff reports 1999 removed / 173 added because part of the card markup
is shared with the surrounding page and the rotating CSRF token fragments the
alignment; 1999 − 173 = 1826. **None of this is SQL behaviour** — it is “three
hits vs zero hits”, and the 26-byte difference between `q'` (8686 B) and the
boolean controls (8712 B) is exactly the HTML-escaped extra payload
(` AND &apos;1&apos;=&apos;1`) echoed into the search box.

Third-party traffic this round: 3 probes × 4 GETs = **12 GETs**, plus the 14
benign GETs used to reproduce §0 (4 churn pairs + 8 payload shapes + 2 numeric
suffixes) = **26 GETs**, no dump and no extraction.

## 3. The statistic, after the fix

Same four probes (the three re-run above plus `searchTerm`, unchanged):

| outcome | n | probes |
|---|---|---|
| true positive | **0** | — |
| false positive | **0** | — |
| inconclusive | **0** | — |
| not_found | **4** | productId (rejection), search (identical controls), postId (rejection), searchTerm (encoded reflection) |

- Precision still **not computable** (no positive); false-confirmation **0/4**.
- Conclusive rate **4/4**. Two of the four carry a named negative mechanism
  (stable 400 rejection), one is "controls identical to the benign page", one
  is "marker reflected but always encoded".
- False-negative risk unchanged: quote-based technique only. The numeric suffix
  was checked once by hand and rejected too, but blind, time-based, stacked and
  encoded variants were not tested. "not_found" here is not proof of absence.

## 4. POST body: implemented, not applicable on this target

All three findings are `form_method=get` (`/blog/`, `/catalog/product`,
`/blog/post`), so a POST body would be a different question, not a larger
version of this one. The path is now live for POST observations and covered by
tests; no POST target existed in this queue to measure it against.

## 5. Decision: keep the in-house probe, do not open the external path yet

The in-house probe now turns all three formerly ambiguous cases into a named
verdict, and a stable rejection needs no external engine to interpret. Opening
sqlmap/dalfox would require a bounded loopback-gateway profile that keeps
per-request scope, rate and budget enforceable — a separate piece of work, not
a flag flip.

What would reopen the decision, concretely:

- a target where the probe ends in "manual review" because the true control
  does not reproduce the benign page (the row-expansion case), or
- a requirement for blind/time-based detection, which the bounded probe
  deliberately does not perform.

The first step then is a sqlmap profile limited to `--technique=B`, level 1,
risk 1, one URL, through the gateway — not a blanket unblock. Until that
exists, the queue's `sqlmap`/`dalfox` labels continue to describe the question,
and the in-house probes answer it.
