# Documented vulnerabilities in demo.testfire.net (AltoroJ) — source list

Compiled 2026-11-02 before live verification. Nothing in this file is a claim
about what the live site still has: it is the *published* list, and every row
still needs a live GET check plus a check of whether Udjat ever reported it.

## Primary source

OWASP ZAP's test-app page states it uses HCL's own sample DAST report as the
definitive list, and publishes per-URL dispositions from its own active scan:

- https://www.zaproxy.org/docs/testapps/altoroj/
- HCL sample DAST report (PDF, not machine-readable here):
  https://help.hcl-software.com/appscan/ASoC/ja/PDF/Sample_DAST_Report.pdf
- App source (confirms the code paths exist):
  https://github.com/HCL-TECH-SOFTWARE/AltoroJ

ZAP marks `/bank/showTransactions` SQLi as a **False Negative** — i.e. the site
is vulnerable but ZAP did not report it. That row is the strongest known gap to
test against our own scanner, because a missed-by-ZAP issue cannot be excused by
"the scanner is like ZAP".

## List (ZAP dispositions)

| # | Category | Endpoint | ZAP disposition | Auth | Live? | Udjat found? |
|---|----------|----------|-----------------|------|-------|--------------|
| 1 | Reflected XSS | `/bank/customize.jsp` | True Positive | yes | TBD | TBD |
| 2 | Reflected XSS | `/bank/queryxpath.jsp` | True Positive | yes | TBD | TBD |
| 3 | Reflected XSS | `/search.jsp` | True Positive | no | TBD | TBD |
| 4 | Reflected XSS | `/sendFeedback` | True Positive | no | TBD | TBD |
| 5 | SQL Injection | `/bank/ccApply` | True Positive | yes | TBD | TBD |
| 6 | SQL Injection | `/doLogin` | True Positive | no | TBD | TBD |
| 7 | SQL Injection | `/bank/showTransactions` | **False Negative** (vulnerable, ZAP missed) | yes | TBD | TBD |
| 8 | External Redirect | `/bank/customize.jsp` | True Positive | yes | TBD | TBD |
| 9 | PII Disclosure | `/bank/main.jsp` | True Positive | yes | TBD | TBD |
| 10 | Missing CSP header | site-wide | True Positive | no | TBD | TBD |
| 11 | No anti-CSRF tokens | forms | True Positive | — | TBD | TBD |
| 12 | Missing anti-clickjacking header | site-wide | True Positive | no | TBD | TBD |
| 13 | Relative path confusion | site-wide | True Positive | no | TBD | TBD |
| 14 | Secure pages include mixed content | site-wide | True Positive | no | TBD | TBD |
| 15 | Sub-resource integrity missing | site-wide | True Positive | no | TBD | TBD |
| 16 | Insecure HTTP method | — | False Positive (not a real issue) | — | — | — |
| 17 | Source code disclosure - SQL | — | False Positive (not a real issue) | — | — | — |

Rows 16-17 are listed only so nobody re-reports them as discoveries.

## Documented credentials (ZAP page + app README)

- `admin` / `admin`
- `jsmith` / `demo1234`
- API login: `POST /api/login` with JSON `{"username","password"}`, token in
  the `Authorization` header; Swagger at `/swagger/properties.json`.

## Known surface not covered by ZAP's table

These are part of the app and are legitimate coverage targets, but they are not
in the published vuln list, so they must not be counted as "documented
vulnerabilities" in the final report:

- REST API under `/api/*` (login, accounts, transactions) — separate auth path.
- `/swagger/*` (API description exposure).
- Admin/maintenance JSPs reachable after `admin` login.

## How this list will be used

1. Live GET each URL (read-only) on the Kali box and record status, whether the
   response still renders the vulnerable parameter, and whether it needs a
   session.
2. Pull the project's per-scan findings from the Kali API and search each of the
   nine vulnerability rows by endpoint and by kind.
3. For every miss: name the exact stage (crawl / input discovery / probe /
   matcher / auth) with the artefact that shows it, then fix the general cause.
