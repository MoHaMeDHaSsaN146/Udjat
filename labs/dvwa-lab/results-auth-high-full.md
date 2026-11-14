# DVWA authenticated crawl — full evaluation report (security = high)

Target: DVWA 2.5 at `.lab-runtime/dvwa-src/DVWA-master`, served by PHP's
built-in server on `127.0.0.1:8123` with MariaDB 11.4 on `127.0.0.1:3307`.
Operator session `dvwa-admin` (`admin` / `password`, `security=high`) bound to
`127.0.0.1:8123`. This report is extracted from the saved run; it was not
re-scanned.

- Project: `projects/dvwa-auth-high-fixed/`
- Scan: id 1, 2026-10-23 17:51:35 → 17:52:51 UTC, status `partial`
  (external tools blocked/missing; every crawl step is the Python fallback)
- Collectors: `live_hosts,crawler,crawl_modes,tech_fingerprint`, low profile
- Pre-fix comparison run: `projects/dvwa-auth-high/`

## 1. Numbers

| Metric | Value |
|---|---|
| Findings | 66 (65 `endpoint`, 1 `subdomain`) |
| Endpoints | 65 |
| Routes observed in both modes | 30 |
| `auth-gated` | **21** |
| `same` | 6 |
| `unreachable` / `uncompared` / `anon-only` | 1 / 1 / 1 |
| Suggestions (DB) | **4** |
| Suggestions backed by Tier B evidence | 3 |
| Suggestions for the 18 vulnerable modules | 0 vulnerabilities; 1 coverage bridge |
| False positives | **0** |
| False negatives on the modules | 18/18 modules reached, 0 tested |

Before the login-redirect fix the same target produced 20 `auth-diff`, 7 `same`
and **0** `auth-gated`; the fix changed exactly those 21 labels and nothing
else.

## 2. Suggestions produced (all four, raw)

| # | Finding | Playbook | Score | Raw match string |
|---|---|---|---|---|
| 1 | `/phpinfo.php` (finding 36) | `php-info-page-exposure-check` | 0.651 | `phpinfo.php [Tier B], phpinfo (body format) [Tier B], 3xx (status) [Tier B]` |
| 2 | `/phpinfo.php` (finding 36) | `phpinfo-page-exposed` | 0.595 | `phpinfo.php [Tier B], phpinfo (body format) [Tier B]` |
| 3 | `/phpinfo.php` (finding 36) | `opencode2-info-debug-page` | 0.531 | `phpinfo.php [Tier B], phpinfo (body format) [Tier B]` |
| 4 | `/vulnerabilities/upload/` (finding 62) | `file-upload-probe` | — (bridge) | `[scan 1] coverage bridge: upload-shaped endpoint path` |

The earlier hand-off said "3 suggestions"; the database has **four**. The
fourth is the upload coverage bridge (`scan.py::_bridge_upload_paths`), which
is deliberately unscored and not evidence-gated.

### Raw evidence for #1–#3 (`/phpinfo.php`)

Stored on the endpoint finding:

```json
{"response": {
  "modes": "anon+auth",
  "classification": "auth-gated",
  "anon": {"status": 302, "location": "login.php", "length": 0,
           "title": "", "formats": []},
  "auth": {"status": 200, "length": 75546,
           "title": "PHP 8.3.36 - phpinfo()",
           "content_type": "text/html; charset=UTF-8",
           "formats": ["phpinfo"],
           "headers": {"x-powered-by": "PHP/8.3.36"}},
  "sources": ["endpoint", "python-crawler-auth"]
}}
```

The three suggestions all point at this one exposure. They are **true
positives for exposure**, but two of them are duplicates of the same test.

### Raw evidence for #4 (`/vulnerabilities/upload/`)

```json
{"response": {
  "modes": "anon+auth",
  "classification": "auth-gated",
  "anon": {"status": 302, "location": "../../login.php", "length": 0},
  "auth": {"status": 200, "length": 4492,
           "title": "Vulnerability: File Upload :: Damn Vulnerable Web Application (DVWA)",
           "formats": []}
}}
```

The page exists and is login-gated; this is route evidence only. No upload
vulnerability was tested or claimed.

## 3. True positives vs false positives

| Suggestion | Verdict | Reason |
|---|---|---|
| phpinfo ×3 | **TP (exposure), 2 duplicates** | `/phpinfo.php` is real, login-gated, returns a 75,546-byte phpinfo table with `PHP 8.3.36`; matcher cited path + body format. |
| file-upload-probe | **Not a VP, not an FP** | The route is real and gated, but the suggestion is a path-shaped coverage bridge with no vulnerability evidence and no score. |
| anything else | — | None produced. |

**False positives: 0.** No suggestion claimed a mechanism that is absent on
the target. The phpinfo claims are true but redundant; the upload bridge is
honest about being route coverage, not proof.

## 4. DVWA coverage: reached vs. understood

All 18 vulnerable modules were reached behind the login. Only one has a
follow-up suggestion, and it is the upload *bridge*.

| DVWA module | Route | Mode | Suggestion |
|---|---|---|---|
| Brute Force | `/vulnerabilities/brute/` | auth-gated | — |
| Command Injection | `/vulnerabilities/exec/` | auth-gated | — |
| CSRF | `/vulnerabilities/csrf/` | auth-gated | — |
| File Inclusion | `/vulnerabilities/fi/` (+4 query variants) | auth-gated | — |
| File Upload | `/vulnerabilities/upload/` | auth-gated | bridge only |
| Insecure CAPTCHA | `/vulnerabilities/captcha/` | auth-gated | — |
| SQL Injection | `/vulnerabilities/sqli/` | auth-gated | — |
| SQL Injection (Blind) | `/vulnerabilities/sqli_blind/` | auth-gated | — |
| Weak Session IDs | `/vulnerabilities/weak_id/` | auth-gated | — |
| XSS (DOM) | `/vulnerabilities/xss_d/` | auth-gated | — |
| XSS (Reflected) | `/vulnerabilities/xss_r/` | auth-gated | — |
| XSS (Stored) | `/vulnerabilities/xss_s/` | auth-gated | — |
| CSP Bypass | `/vulnerabilities/csp/` | auth-gated | — |
| JavaScript Attacks | `/vulnerabilities/javascript/` | auth-gated | — |
| Authorization Bypass | `/vulnerabilities/authbypass/` | auth-gated | — |
| Cryptography | `/vulnerabilities/cryptography/` | auth-gated | — |
| Open Redirect | `/vulnerabilities/open_redirect/` | auth-gated | — |
| API Security | `/vulnerabilities/api/` (spec at `/vulnerabilities/api/openapi.yml`) | auth-gated; spec `same`, anonymous 200 | — |
| BAC (extra) | `/vulnerabilities/bac/log_viewer.php` | `same`, anonymous 200 | — |

Categories represented in the suggestion queue: **INFO / CONFIG only**
(phpinfo). Behavioral categories — INPVAL (SQLi/XSS/LFI/command injection),
SESS, AUTHZ, CLIENT — are **0**. The crawl proved reachability, not
testability: every endpoint row has `method = NULL`, and no form fields were
extracted.

## 5. Issues found while acting as evaluator

1. **Evidence can be attached to the wrong origin — correctness.**
   `crawl_modes._attach` keys rows by bare host + path, while endpoints are
   per service (`host:port`). A dead `:80/login.php` endpoint carries the
   response of the live `:8123/login.php`. The matcher can score evidence from
   an origin the finding does not describe.
2. **`tech_fingerprint` ignores non-standard ports.** It probes only
   `https://host` / `http://host` (443/80). Every captured response has
   `x-powered-by: PHP/8.3.36`, yet the run produced zero `tech` findings
   because the app is on `:8123`.
3. **GET-only crawl, no form extraction.** The 21 gated routes were reached,
   but the vulnerable inputs (`id`, `ip`, `page`, `user_token`, upload) never
   became parameters. This is the main reason the suggestion list is empty.
4. **A real anonymous exposure is not named.** `/vulnerabilities/api/openapi.yml`
   is publicly readable: 200 in both modes, `text/yaml`, 10,421 bytes. The mode
   row correctly says `same`, but `detect_body_formats` has no
   `openapi`/`swagger` id, so no suggestion is produced. `opencode2-api-doc-exposure`
   literally names “openapi/swagger” yet never passes the gate.
5. **Five drafts are dead on arrival.** `opencode4-cors-*.yaml` use
   `category: CORS`, which is not in the WSTG set; `load_playbooks` skips them
   on every scan. They can never be suggested.
6. **Duplicate suggestions.** Three playbooks point at one `/phpinfo.php`
   exposure; the automated lab shows the same pattern (two on one autoindex).
   There is no collapse by (finding, test class).
7. **Query strings are dropped before the authenticated observation.**
   `urls_for_host` strips the query, so `/vulnerabilities/fi/` is fetched
   without `?page=…`; the stored auth response is a PHP warning page, not the
   module.
8. **Labelling noise.** `/logout.php` → `uncompared` although the auth fetch
   was deliberately skipped (`is_destructive`); a `skipped-destructive` label
   would say why. `/vulnerabilities/open_redirect/source/high.php` → `anon-only`
   although both modes returned 500 (PHP 8.3 fatal). A duplicate
   `unreachable /login.php` exists for `:80`.
9. **Source-tree noise inflates the endpoint count.** 14 of 65 endpoints are
   `/README.*.md` from PHP's built-in server, plus `docs/`, `config/` and
   `compose.yml`. A real Apache deployment would not serve them. The lab's
   `.scope` denies `README` exactly, not `README.*`.
10. **Stale body-format false positive found from this data (fixed).**
    The stored scan labels `/instructions.php` and `/setup.php` as
    `phpinfo` (their pages *discuss* PHP configuration). With the new
    strong-format rule that would have produced 18 false phpinfo suggestions.
    The `phpinfo` fingerprint was tightened to require the table's
    `PHP Version` + `Zend Engine` / `PHP Credits` pair. Re-probing the live
    pages with the tightened detector:
    `instructions.php anon formats=[]`, `setup.php anon formats=[]`,
    `phpinfo.php auth formats=['phpinfo']`. The old database still contains
    the pre-fix labels; a fresh scan would not.
11. **Report/data discrepancy.** The first hand-off said 3 suggestions; the DB
    contains 4 (the upload bridge). This report reports the DB.

## 6. What worked

- **Dual-mode rule**: 21 gated routes share one clean signature — anonymous
  `302 → login.php` (relative or bare), authenticated `200`; the 6 public
  pages are `same`. Comparing pre/post-fix databases changes exactly 21 labels.
- **No invented findings**: every evidence-backed suggestion cites an
  observable header/body/path; the old PAN-OS false positive on `/login.php`
  stays gone.
- **Session hygiene**: the cookie is bound to `127.0.0.1:8123`, never sent to
  `:80`; values are redacted in stored evidence.
- **Session survival**: `/logout.php` was never fetched with cookies, so every
  later module page stayed authenticated.
- **One source of truth**: stored mode rows and `runs/<ts>/crawl-modes.json`
  agree.

## Bottom line

For this run: **21/21 gated routes covered, 0 false positives, 1 real exposure
found (phpinfo, with 3 duplicate suggestions), 18/18 vulnerable modules
reached but 0 tested, and one anonymous OpenAPI spec that the engine could
not name.** The authenticated crawl is credible; the weak half is turning
reachability into testable inputs and evidence-gated tests.
