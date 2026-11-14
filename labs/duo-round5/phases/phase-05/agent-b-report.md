# Phase 5 — Agent B: `javascript` / source-map exposure

**Date:** 2026-10-27 · **Agent:** B · **Verdict:** **impossible on this target**, with a recorded response

## 1. Why round 4 could not answer this

Round 4 probed unauthenticated and got:

```
200  /vulnerabilities/javascript/source/medium.js
404  /vulnerabilities/javascript/source/medium.js.map
302  /vulnerabilities/javascript/sourcemaps/medium.js.map
302  /vulnerabilities/javascript/sourcemaps/
```

A 302 on DVWA is the login gate, so `sourcemaps/` was **unknown**, not absent —
and `404` on one `.map` name does not prove no map exists under another name.

## 2. What I did

`labs/duo-round5/agent-b/probe_sourcemap.py` — logs in as admin, pins
`security=medium`, then requests nine candidates with `allow_redirects=False`,
recording status, content-type, byte count, and whether the body declares
`//# sourceMappingURL=`. Raw output: `agent-b/sourcemap-medium.json`.

| path | status | type | bytes | declares a map |
|---|---|---|---|---|
| `/source/medium.js` | 200 | application/javascript | 258 | **no** |
| `/source/medium.js.map` | 404 | text/html | 580 | — |
| `/source/high.js` | 200 | application/javascript | 10 418 | **no** |
| `/source/high.js.map` | 404 | text/html | 578 | — |
| `/source/low.js` | 404 | text/html | 573 | — |
| `/source/low.js.map` | 404 | text/html | 577 | — |
| `/sourcemaps/medium.js.map` | 200 | text/html | 4 396 | — |
| `/sourcemaps/` | 200 | text/html | 4 396 | — |
| `/vulnerabilities/javascript/` | 200 | text/html | 4 396 | — |

## 3. The trap in the table

The three 200s at the bottom are **the same response**: 4 396 bytes, identical
to the module page itself. `/sourcemaps/` is not a directory listing and
`/sourcemaps/medium.js.map` is not a map — DVWA's router falls through to the
module HTML for unknown paths under the module. Anyone reading only the status
code would have recorded "source map exposed, 200" and been wrong. That is why
the probe stores `ctype` and byte count, not just the code.

Corroborating checks:

- `GET /vulnerabilities/javascript/source/` → **404** (no directory listing), so
  there is no way a map could be hiding under an unguessed name.
- `medium.js` (258 B) is a minified one-liner with no comment trailer;
  `high.js` (10 418 B) contains no `sourceMappingURL` either.
- The module page's only script reference is
  `<script src="../../vulnerabilities/javascript/source/medium.js"></script>` —
  no `.map` is referenced anywhere in the page.

## 4. Conclusion

**No map is declared, none is served, and no listing exists that could reveal
one.** The `javascript` module of this DVWA build is a client-side-logic
exercise; a source-map exposure is not part of it. So the cell is:

> **impossible on target** — `EXPECT["javascript"] = javascript-source-map-file-exposure`
> names an exposure this benchmark instance cannot produce.

Classification: **benchmark/EXPECT defect**, not a tool gap. No crawler change
is warranted, because there is nothing for the crawler to find. I did **not**
touch the crawler for this phase — a fix there would have had nothing to
detect.

## 5. Limits of this measurement

- One session at `security=medium`; the served `.js` files are static assets, so
  the level does not change what `/source/*.js` returns. I read `low`, `medium`
  and `high` filenames directly rather than re-logging in per level.
- I did not attempt to reach the `impossible` level's bundle: no `.map`
  candidate exists for it, and DVWA ships no external file for `low` at all
  (404), so there is no evidence path left to try.
