# Authenticated crawl on DVWA (security = high) — results and review

Target: DVWA 2.5 checked out at `.lab-runtime/dvwa-src/DVWA-master`, served by
PHP's built-in server (`PHP 8.3.36`) on `127.0.0.1:8123`, MariaDB 11.4 on
`127.0.0.1:3307`. Session: `admin` / `password`, `security=high`, saved as the
operator session `dvwa-admin` bound to `127.0.0.1:8123`.

Command (cookie redacted):

```bash
DVWA_SESSION="PHPSESSID=...; security=high" \
  python labs/dvwa-lab/run_scan.py --project dvwa-auth-high-fixed --port 8123 \
  --security high \
  --collectors live_hosts,crawler,crawl_modes,tech_fingerprint --perf-profile low
```

Artifacts:

- `projects/dvwa-auth-high-fixed/project.db` — findings, endpoints, mode rows
- `projects/dvwa-auth-high-fixed/runs/<timestamp>/crawl-modes.json` — same rows as the page
- `projects/dvwa-auth-high-fixed/runs/<timestamp>/crawled_urls.txt` — 65 URLs
- `projects/dvwa-auth-high/` — the same run **before** the login-redirect fix

Scan: 4 collectors, low profile, **76 s**, status `partial` because every
external binary is blocked (`BUDGET BLOCKED`) or missing (katana/hakrawler);
all crawling in this run is the Python fallback.

## What the run produced

| metric | value |
|---|---|
| findings | 66 (65 `endpoint`, 1 `subdomain`) |
| endpoints persisted | 65 |
| routes observed in both modes | 30 |
| `auth-gated` | **21** |
| `same` | 6 |
| `anon-only` / `uncompared` / `unreachable` | 1 / 1 / 1 |
| suggestions | **3**, all on `/phpinfo.php` |
| suggestions backed by Tier B evidence | 3 |
| suggestions for the 18 vulnerable modules | **0** |

Coverage: the authenticated menu links 18 modules and the crawl reached all 18,
plus `/`, `/security.php`, `/phpinfo.php` and `/vulnerabilities/bac/log_viewer.php`
(21 gated routes). No module was missed, and the session survived the crawl —
`/logout.php` was never fetched with cookies, so every later page stayed
authenticated (that regression is fixed in `app/crawl_modes.py`).

## Defect fixed during this review

**Login-wall redirects to script URLs were never recognised.**
`LOGIN_HINT` required `/`, `?`, `#` or end-of-path after `login`, so the DVWA
Location `../../login.php` — and every `login.php` / `login.aspx` / `login.do` —
did not count as a login bounce. The classifier fell through to the
title/final-URL branch and labelled 20 login-walled routes `auth-diff`; the
headline said **0 `auth-gated`**.

Fix: a dot is now a delimiter (`(?:^|/)(?:login|…)(?:[./?#]|$)`), with tests for
`../../login.php`, `/login.php`, `/login.aspx`, `/auth/login.do`, `login.html`,
and a negative case for `/login-help`.

After the fix, the same target produced **21 `auth-gated`** and 6 `same`; the
only difference in the two databases is that label change. Full suite:
**1355 tests OK (1 skipped)**.

## Problems found (open)

### 1. Evidence can be attached to the wrong origin — correctness

`crawl_modes._attach` keys comparison rows by **bare host + path**, while
endpoints are per service (`host:port`). Two services that expose the same path
collide, last row wins.

Concrete: `http://127.0.0.1:80/login.php` was never reachable (nothing listens on
:80; its mode row says `URLError`), yet finding id 2 for that endpoint carries a
synthesised response block with `status 200`, `title "Login :: …"` and
`final_url http://127.0.0.1:8123/login.php` — the **other** service's response.
The UI therefore shows a healthy page for a dead origin, and the matcher can
score evidence from an origin the finding does not describe.

Fix direction: key `_attach` by `(host, service port, path)` using
`findings.service_id` / `services.port`, never collapse two services into one.

### 2. `tech_fingerprint` ignores non-standard ports

`_probe()` only tries `https://host` then `http://host` (443/80). Every captured
response in this scan carried `x-powered-by: PHP/8.3.36`, yet the run produced
**zero `tech` findings** because the app lives on `:8123`. The crawler and
`crawl_modes` know the service; the tech tier does not.

Impact beyond DVWA: any app on 8080/8443/3000 is invisible to the tech tier, and
`tech_map`-dependent `applies_to` gating stays empty.

### 3. The authenticated crawl is GET-only and never extracts forms

The 21 gated routes were reached, but every endpoint row has `method = NULL`;
the only parameters recorded are query strings that appeared in links
(`fi/?page=file1.php`, `instructions.php?doc=PDF`). DVWA's vulnerable inputs are
form fields (`id`, `ip`, `page`, `user_token`, file upload). The crawler proves
reachability but hands nothing testable downstream, which is a large part of why
the suggestion list is empty.

### 4. A real exposure is visible in the data but the engine cannot name it

`/vulnerabilities/api/openapi.yml` is **anonymously readable**: 200 in both
modes, `text/yaml`, 10,421 bytes, i.e. the API specification is public. The mode
row correctly says `same` (no auth difference), but no suggestion is produced.
`detect_body_formats` has no `openapi`/`swagger` id, so the response contributes
only the route words `api`, `openapi`, `yml` (Tier A), and
`opencode2-api-doc-exposure` — whose marker list is literally
“openapi/swagger” — never passes the Tier B gate.

Fix direction: add an `openapi` body format (`openapi:`, `"openapi"` + `"paths"`,
`"swagger"` version key) so the served document itself is the structural signal.

### 5. Five drafts are dead on arrival

`playbooks_drafts/opencode4-cors-*.yaml` (5 files) declare `category: CORS`,
which is not in the WSTG set, so `load_playbooks` logs a schema warning and
skips them on **every** scan. They can never be suggested. Either normalise the
category at ingestion (CORS → CONFIG) or surface “draft rejected” in the UI
instead of only in the log.

### 6. Duplicate suggestions for one endpoint

All three suggestions point at the same `/phpinfo.php` finding:

| playbook | score |
|---|---|
| `php-info-page-exposure-check` | 0.651 |
| `phpinfo-page-exposed` | 0.595 |
| `opencode2-info-debug-page` | 0.531 |

The first two describe the same test. There is no collapse by
(finding, test class), so the operator's queue fills with near-duplicates while
the 21 gated routes get nothing.

### 7. Query strings are dropped before the authenticated observation

`urls_for_host` strips the query “because the mode question is about the route”.
On DVWA that means `/vulnerabilities/fi/` is fetched without `?page=…`, and the
authenticated response is a PHP warning page (200, 403 bytes, empty title)
instead of the File Inclusion module. After the login fix the route is
still labelled correctly, but the captured evidence describes an error page.

DVWA's own menu link is `fi/.?page=include.php`; keeping one representative
query per route (deduped by path) would observe the real page.

### 8. Smaller labelling / noise issues

- `/logout.php` → `uncompared`. The auth fetch was deliberately skipped
  (`is_destructive`), but the label is indistinguishable from “no session
  saved”. A `skipped-destructive` label would say what happened.
- `/vulnerabilities/open_redirect/source/high.php` → `anon-only` although both
  modes returned 500 (this route also fatals on PHP 8.3). “anon-only” implies
  the session was refused; it was not.
- A duplicate `unreachable /login.php` row exists for `:80` because the lab
  scope contains the bare host `127.0.0.1`. Real projects with
  `example.com` + `https://example.com` will see the same duplicate-probe noise.
- The run is marked `partial` only because external tools are blocked/missing;
  the UI gives no per-collector “coverage incomplete, fallback used” summary at
  the top level.

## What worked well

- **Dual-mode rule**: all 21 gated routes share one clean signature — `anon
  302 → login.php` (18 relative, 3 bare), `auth 200` — and the 6 public pages are
  `same`. That is a readable, low-noise signal once the login regex is fixed.
  Comparing the two databases shows exactly 21 changed labels and nothing else.
- **No invented findings**: no suggestion without Tier B evidence; the previous
  PAN-OS false positive on `/login.php` stays gone (`cve-2024-0012-…` scores 0.0
  against that finding).
- **Session hygiene**: cookie bound to `127.0.0.1:8123`, not sent to `:80`
  (`session-not-bound-to-host`), cleartext warning emitted, values redacted in
  everything stored.
- **One source of truth**: `crawl-modes.json` and the stored rows agree, and the
  response block is attached to the endpoint finding the operator clicks.
- `/logout.php` is never fetched with cookies (the earlier DVWA regression).

## Bottom line

The authenticated crawl itself is credible: it reached every module behind the
login and labelled the wall correctly after the fix. The weak half is what
happens next — the crawl collects pages, not inputs, so on a target whose
vulnerabilities live in forms the evidence-gated matcher can only stay silent.
For this run: **21/21 gated routes covered, 0 false positives, 3 suggestions of
which 2 are duplicates, and 8 known vulnerable modules with no follow-up test.**
