# WebGoat 2025.3 lab pack

Target: WebGoat 2025.3 standalone, bound to Kali loopback only.

- WebGoat: `http://127.0.0.1:8080/WebGoat/`
- WebWolf: `http://127.0.0.1:9090/WebWolf/`
- Project: `webgoat-2025-3` in the Kali runtime, not in this repository.
- Account: local throwaway `udjatlab`; the password and session cookie are
  deliberately kept outside this repository.
- JAR: `/home/kali/webgoat/webgoat-2025.3.jar`.

## Official denominator

`GET /WebGoat/service/lessonmenu.mvc` returns **38 `LESSON` entries in 13
categories**, not 30. The authenticated menu is saved in
`lessonmenu-2026-11-14.json`; the normalized inventory is
`inventory-2026-11-14.json`.

The menu's own `complete` flag is authoritative for lesson completion. On
2026-11-14 it reported **1 of 38 complete** (`WebGoatIntroduction`, which the
application marks complete without an attack). The remaining 37 were false.

The inventory found 105 HTML forms, 99 unique form actions, and 57 internal
lesson routes. Those are surface counts, not 38 independent assignments; one
lesson may contain several pages and several forms. Lesson pages were fetched
with the authenticated session and saved under
`evidence/lesson-pages-2026-11-14/`. Thirty-seven pages were retrievable;
`ChallengeIntro.lesson` returned HTTP 500, and that failure is recorded rather
than treated as an empty page.

## Why 38 and not 30

The user's brief named 30 units. The live 2025.3 build exposes 38 menu lessons,
including the introduction, five challenge lessons, and the client-side and
mitigation pages. The report uses 38 as the only denominator that the target
itself reports, and calls out the discrepancy instead of silently dropping eight
lessons.

## Safety boundary used for this pack

This pack follows `AGENTS.md` even where the live-lab brief is broader:

- **Executed:** read-only GET/header discovery and bounded read-only probes.
- **Dossier only, not executed:** AUTHN/JWT/session attacks, CSRF and other
  state-changing actions, XXE, deserialization exploitation, SSRF to external
  resources, RCE/command execution, and destructive actions.
- **Not run:** password spraying or repeated failed logins.
- The one login used the throwaway account; the password is not in Git.

A lesson can be "covered" without being "solved": a read-only detector may
prove the vulnerable behavior while the menu's completion flag stays false.
Both columns are reported separately.

## Current result (2026-11-14)

- Official menu: **1/38 complete**, not 30 courses.
- Bounded probes: **3 assignment confirmations** (reflected XSS, numeric
  SQL injection, IDOR) and **1 header configuration finding** (clickjacking).
- Clean: XST, CORS and host-header probes.
- Existing bWAPP-era detectors: **0 confirmed** unmodified; dalfox reported
  0 findings despite the manual XSS, and the reflected-script detector could
  not pass the authenticated login gate (302). See
  `existing-detectors-2026-11-14.json`.
- Dossier-only: CSRF, XXE, SSRF, JWT bypass, Java deserialization exploitation
  and path-traversal upload.
- The harness and its offline tests are `probe_readonly.py` and
  `test_probe_readonly.py`; the detailed evidence is in
  `REPORT-2026-11-14.md`.

## Path-aware scan and suggestion precision (later on 2026-11-14)

A second project, `webgoat-path`, was scanned from the real context path
`http://127.0.0.1:8080/WebGoat/` with the authenticated `wg-path` session. It
produced **21 endpoints, 2 tech rows, 37 findings and 16 suggestion rows**.
The scan is `partial` because `hakrawler` returned no output and
`subdomain_enum` was budget-blocked; three safe checks also refused their
`%2500` paths as out of scope.

**Of the 16 suggestions, 11 were exercised:** 4 confirmed, 3 `not_found`, 4
`inconclusive`. The conservative precision is **4/11 = 36.4%**. Three of the
four confirmations are the same clickjacking-header gap on three pages
(login, registration, start.mvc); the fourth is a missing enforced CSP on the
login page. A fifth suggestion, `session-id-in-url`, has direct raw evidence
(`;jsessionid=` in a redirect `Location`) but its authenticated replay returned
`not_found` after session rotation, so it is reported separately, not counted
as an automated confirmation. The other five were not run: three critical
classes, one suggestion with no automated check, and one WEB-INF pilot that
was tested manually (authenticated 404).

The earlier `transport-hygiene-check` confirmation on `/` was a false positive:
`/` answers 404 there. The check now requires a 2xx final response before judging
headers, and the same check confirms the missing CSP on the real `/WebGoat/login`
page. `udjat-dashboard-webgoat.png` is a Playwright/Chromium capture of the
project page; it is presentation evidence, not vulnerability evidence.

## Initial active-web result

The bWAPP-era safe GET family was run against WebGoat through the Udjat project
with 12 safe checks. It made 48 requests and produced **0 findings**; every check
was `clean`. That is a real negative result for those fixed Juice-Shop-oriented
paths, not evidence that WebGoat has no vulnerabilities. The WebGoat-specific
lesson routes require separate probes.

The first project scan was not used as evidence: the initial base URL pointed at
`/`, which WebGoat answers with 404, and the crawler found only `robots.txt`.
The project was retargeted to `/WebGoat`, but the crawler still discovered only
the context root. This is recorded as a scanner limitation, not a target result.

## Assignment denominator and detector round (2026-11-14)

The menu has **38 lessons**, not 30. The comparable individual-assignment
denominator is **91 pages**: 89 `.assignment-success` markers plus the two
`CrossSiteScriptingMitigation` forms that have assignment classes but no marker.
Only **4** are named CTF challenge pages (`Challenge1/5/7/8`), and
`ChallengeIntro.lesson` answers 500. The 105 attack forms are not 105 challenges;
they include login/register/reset/helper actions. The 93 JAR classes that
implement `AssignmentEndpoint` are not a clean denominator either (base/helper
classes and inherited assignments distort both directions). See
`assignments-2026-11-14.json` for the per-lesson count.

The full suite on Kali finished **3211 tests, 1194.381s, OK (skipped=1)** after
the new checks and a rebuilt curriculum index. The initial post-path-fix run was
3202 tests, OK; the final run is the one reported.

New detector work:

- **Path traversal (confirmed, unique):** the read-only
  `traversal-file-read` check now accepts a custom file/marker and preserves
  fully encoded payloads. `GET /WebGoat/PathTraversal/random-picture?id=`
  returned the 63-byte secret with `%2e%2e%2f%2e%2e%2fpath-traversal-secret`;
  the control was 404. Raw exchange:
  `evidence/probes-2026-11-14/path-traversal-read-2026-11-14.txt`.
- **IDOR (confirmed, duplicate):** the existing `idor-swap` check reproduced
  `IDORViewOtherProfile` with Tom reading Buffalo Bill; this is the same root
  cause already reported in section 3.3, not a second vulnerability.
- **Java deserialization (new, surface only):**
  `java-deserialization-surface` found a valid `rO0AB` stream and the `token`
  field on the lesson page, but returned `inconclusive` because no object was
  submitted. The playbook is read-only and fail-closed.
- **JWT:** `jwt-alg-none-bypass` already covered `alg=none` and empty-signature
  twins; it now also supports `location=query` for `?token=`. It was **not run**
  live because it is AUTHN-critical; the dossier remains the execution route.

The new surface result and uniqueness notes are in `checks-2026-11-14.json`.

## Files

- `inventory-2026-11-14.json` — normalized menu + per-lesson forms/actions.
- `lessonmenu-2026-11-14.json` — raw authenticated menu response.
- `evidence/lesson-pages-2026-11-14/` — raw lesson HTML (no cookies).
- `probes-2026-11-14.json` — bounded read-only probe results (generated by the
  lab harness).
- `coverage.json` — the 38-row coverage table and status counts.
- `assignments-2026-11-14.json` — per-lesson assignment-page counts and the
  91-page denominator.
- `checks-2026-11-14.json` — new detector results, uniqueness and false negatives.
- `existing-detectors-2026-11-14.json` — unmodified bWAPP-era detector
  results, including the dalfox false negative and the 302 gate.
- `probe_readonly.py` / `test_probe_readonly.py` — the bounded harness and its
  14 offline regression tests.
- `dossiers/` — manual-only critical-class requests; never auto-run.
- `REPORT-2026-11-14.md` — final evidence report, coverage table, and the
  path-aware scan/suggestion-precision section.
- `udjat-dashboard-webgoat.png` — dashboard capture from Kali after the
  path-aware scan.
