# DVWA validation — forms/parameters (scan 8)

> **Superseded in part (2026-10-27 review).** This report described the feature
> as "passive extraction"; that framing was wrong. `crawl_modes.compare_urls`
> re-fetches every registered endpoint anonymously and with the bound session
> (5 req/s, scope-checked) — the parse is value-free, the traffic is not
> passive. The numbers below are also pre-fix: the review removed the
> generic-name bridge (the `?name=` XSS suggestion), removed `doc` from the LFI
> vocabulary (`/instructions.php?doc`), stopped promoting 3xx/404/410 as
> positive evidence, added POST body/method prefill, and deduped repeated
> request-test clicks. The DVWA server was not running for the fix pass, so this
> report was not re-run; treat the tables below as the pre-review baseline. See
> PROGRESS.md, "Form/parameter evidence: independent-review fixes".

Project: `projects/dvwa-auth-high-fixed` (saved; no re-clone, no re-seed).
Target: `http://127.0.0.1:8123` (live DVWA, PHP 8.3.36).
Session: saved operator session `dvwa-admin` (host `127.0.0.1:8123`).
Collectors: `live_hosts,crawler,crawl_modes,tech_fingerprint`.
Command: `scan.run_scan(project, [...], session="dvwa-admin", max_workers=2)`.

```text
{'id': 8, 'status': 'partial', 'started_at': '2026-10-23T21:30:40.972598+00:00',
 'finished_at': '2026-10-23T21:31:58.001835+00:00'}
```

`partial` is the external-tool state (ffuf/sqlmap/dalfox/nuclei unavailable on
this host), same as scan 1. It is not an extraction failure.

## Inventory totals (scan 8)

```text
endpoints: 65 with_forms: 14 with_params: 10 with_query: 10
endpoints with a suggestion in this run: 9
endpoint rows with inputs but no suggestion: 16
matches recorded for scan 8: 11
```

Pre-review baseline only. After P1/P3 the `?name=` (xss_r) and
`/instructions.php?doc` (lfi) suggestions no longer reproduce; the forms still
appear in the inventory page, they just do not queue a probe on a generic or
whitelist-key name.

`with_params` counts stored parameter rows plus names parsed from each
endpoint's query string (source_mode `url`). `with_query` counts endpoints
whose stored URL carries a query string.

## The 18 reached modules: which now have input evidence

```text
modules with input evidence: 12
['brute', 'captcha', 'cryptography', 'csrf', 'exec', 'fi',
 'javascript', 'open_redirect', 'upload', 'xss_d', 'xss_r', 'xss_s']
```

Per module (path, forms, parameter names):

```text
brute          /vulnerabilities/brute/            1 form   []
captcha        /vulnerabilities/captcha/          1 form   []
cryptography   /vulnerabilities/cryptography/     1 form   []
csrf           /vulnerabilities/csrf/             1 form   []
exec           /vulnerabilities/exec/             1 form   []
fi             /vulnerabilities/fi/               0 forms  ['page'] (4 URL variants)
javascript     /vulnerabilities/javascript/       1 form   []
open_redirect  /vulnerabilities/open_redirect/source/high.php  0 forms  ['redirect']
upload         /vulnerabilities/upload/           1 form   []
xss_d          /vulnerabilities/xss_d/            1 form   []
xss_r          /vulnerabilities/xss_r/            1 form   []
xss_s          /vulnerabilities/xss_s/            1 form   []
```

No input evidence is possible for `sqli`, `sqli_blind` on this install: the
served pages contain no `<form>` and no input at all (verified by fetching
them with the saved session; the only tags are two `input type=button`
help/source buttons). `weak_id`, `csp`, `authbypass`, `API` likewise expose no
form or parameter on the reached routes.

## Forms actually extracted (examples)

```text
ENDPOINT 61 /vulnerabilities/upload/ (auth)
  POST /vulnerabilities/upload/
  [{"name": "MAX_FILE_SIZE", "type": "hidden"},
   {"name": "uploaded", "type": "file"}]

ENDPOINT 43 /vulnerabilities/brute/ (auth)
  GET /vulnerabilities/brute/
  [{"name": "username", "type": "text"},
   {"name": "password", "type": "password"},
   {"name": "user_token", "type": "hidden"}]

ENDPOINT 64 /vulnerabilities/xss_r/ (auth)
  GET /vulnerabilities/xss_r/
  [{"name": "name", "type": "text"}]

ENDPOINT 65 /vulnerabilities/xss_s/ (auth)
  POST /vulnerabilities/xss_s/
  [{"name": "txtName", "type": "text"},
   {"name": "mtxMessage", "type": "textarea"}]
```

`user_token` is a hidden CSRF token: only its NAME is stored, never its value.

## Suggestions recorded in scan 8 (11)

```text
64  file-upload-probe              endpoint         127.0.0.1/vulnerabilities/upload/
    matched 2 keyword(s) [upload [Tier A], file (form field) [Tier B]]
    (score 0.74 x prior 1.00 = 0.74)

65  php-info-page-exposure-check   endpoint         127.0.0.1/phpinfo.php
    [phpinfo.php [Tier B], phpinfo (body format) [Tier B], 3xx (status) [Tier B]]
    (score 0.73)

66  phpinfo-page-exposed           endpoint         127.0.0.1/phpinfo.php
    [phpinfo.php [Tier B], phpinfo (body format) [Tier B]] (score 0.68)

67  opencode2-info-debug-page      endpoint         127.0.0.1/phpinfo.php
    [phpinfo.php [Tier B], phpinfo (body format) [Tier B]] (score 0.63)

68  lfi-traversal-probe            discovered_param 127.0.0.1/instructions.php ? doc
69  command-injection-probe        discovered_param 127.0.0.1/vulnerabilities/exec/ ? ip
70  lfi-traversal-probe            discovered_param 127.0.0.1/vulnerabilities/fi/ ? page
71  dalfox-xss-probe               discovered_param 127.0.0.1/vulnerabilities/javascript/ ? phrase
72  open-redirect-probe            discovered_param 127.0.0.1/vulnerabilities/open_redirect/source/high.php ? redirect
73  dalfox-xss-probe               discovered_param 127.0.0.1/vulnerabilities/xss_r/ ? name
74  dalfox-xss-probe               discovered_param 127.0.0.1/vulnerabilities/xss_s/ ? txtName
```

All seven `discovered_param` rows carry `status=suggested`, no approver and no
execution. Raw evidence, verbatim from `findings.raw_json`:

```json
{"endpoint_id": 29, "field_type": "query", "form_method": "get", "host": "127.0.0.1",
 "param": "doc", "path": "/instructions.php", "source": "endpoint_inventory",
 "url": "http://127.0.0.1:8123/instructions.php"}
{"endpoint_id": 49, "field_type": "text", "form_method": "post", "host": "127.0.0.1",
 "param": "ip", "path": "/vulnerabilities/exec/", "source": "endpoint_inventory",
 "url": "http://127.0.0.1:8123/vulnerabilities/exec/"}
{"endpoint_id": 50, "field_type": "query", "form_method": "get", "host": "127.0.0.1",
 "param": "page", "path": "/vulnerabilities/fi/", "source": "endpoint_inventory",
 "url": "http://127.0.0.1:8123/vulnerabilities/fi/"}
{"endpoint_id": 54, "field_type": "text", "form_method": "post", "host": "127.0.0.1",
 "param": "phrase", "path": "/vulnerabilities/javascript/", "source": "endpoint_inventory",
 "url": "http://127.0.0.1:8123/vulnerabilities/javascript/"}
{"endpoint_id": 57, "field_type": "query", "form_method": "get", "host": "127.0.0.1",
 "param": "redirect", "path": "/vulnerabilities/open_redirect/source/high.php",
 "source": "endpoint_inventory",
 "url": "http://127.0.0.1:8123/vulnerabilities/open_redirect/source/high.php"}
{"endpoint_id": 64, "field_type": "text", "form_method": "get", "host": "127.0.0.1",
 "param": "name", "path": "/vulnerabilities/xss_r/", "source": "endpoint_inventory",
 "url": "http://127.0.0.1:8123/vulnerabilities/xss_r/"}
{"endpoint_id": 65, "field_type": "text", "form_method": "post", "host": "127.0.0.1",
 "param": "txtName", "path": "/vulnerabilities/xss_s/", "source": "endpoint_inventory",
 "url": "http://127.0.0.1:8123/vulnerabilities/xss_s/"}
```

Matcher evidence that produced suggestion 53, from the endpoint finding:

```json
{"response": {"anon": {"status": 302, "location": "../../login.php", "length": 0},
              "auth": {"status": 200, "length": 4492,
                       "title": "Vulnerability: File Upload :: Damn Vulnerable Web Application (DVWA)",
                       "content_type": "text/html;charset=utf-8",
                       "headers": {"x-powered-by": "PHP/8.3.36"}},
              "classification": "auth-gated", "modes": "anon+auth"},
 "url": "http://127.0.0.1:8123/vulnerabilities/upload/"}
```

## What the page returns

```text
GET /projects/x/endpoints                     200  109383 bytes
  <p><b>65</b> endpoints · <b>14</b> with forms · <b>10</b> with params
     · <b>9</b> with a suggestion · <b>16</b> inputs but no suggestion yet</p>
GET /projects/x/endpoints?view=candidates     200   65025 bytes, 16 rows
request-test forms rendered: 24
GET /projects/x/suggestions/69/approve        200   10884 bytes (existing approval page)
name="param" selectors rendered: yes
```

The `view=candidates` page lists every endpoint that has inputs and no
suggestion in the selected run, so routes nothing matched are still visible.

## Active testing

No active test was executed during validation. The request-test path was
exercised by unit tests and by rendering its target approval page; it only
creates a `suggested` match and redirects to `/suggestions/<id>/approve`
(Hard Rules 1-5 remain in the existing approve/run path). Because nothing
executed, there is no execution log entry to show.

## False positives found during this validation (fixed before scan 8)

The first pass after adding form evidence produced 21 suggestions. Four were
unsupported mechanism claims and were fixed, not explained away:

```text
ssti-probe on /vulnerabilities/xss_r/     <- form field `name`
node-package-manifest-file-exposure       <- the same `name` field + 3xx
cve-2017-5638 (Struts) on upload          <- `file` input, playbook only
                                             mentioned upload in a step
directory-listing-exposure on upload      <- `/uploads/` path matched the
                                             word "upload"
```

Fix: form/query names in a generic set (name, username, password, security,
default, ...) are not mechanism evidence unless sink-shaped; `form-type:file`
is claimed only by a playbook whose identity is about uploads; login-form
text fields and `<select>` options are not injection candidates; bridge
suggestions dedupe per host+path+playbook. Re-scan 8 above is the result.

`/instructions.php?doc=` (LFI) is a genuine coverage candidate, not a verified
vulnerability: it is suggested for operator confirmation, never claimed.
