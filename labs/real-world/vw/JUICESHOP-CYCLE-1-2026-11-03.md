# Juice Shop — cycle 1 (2026-11-03)

Target: local OWASP Juice Shop v20.3.0 on `http://192.168.8.51:3000`, scanned
from the Kali box. POST/mutation work is authorized for this environment.

## Defect: the declared port was lost before every request

Measured on `juiceshop-local` scan 2: **13/13 captures failed** with
`URLError`, and the stored URLs were `https://192.168.8.51:443/api/Products`
(or `/rest/products/search`, `/ftp/`) while the app listened on
`http://192.168.8.51:3000`.

Three general causes, each fixed at its own layer:

1. `parse_target_input` turned `IP:port` back into a bare IP before reading the
   port, so no `base_url` was ever stored for an IP target on a custom port.
   It now keeps the port and sets `scope_url = http://ip:port`.
2. `scope_mode=auto` rebuilt the scope rule from the bare `root_target`, so a
   project created with `http://host:3000` had its rule overwritten with
   `=host` at scan start. Auto mode now uses the declared origin when present.
3. URL builders trusted a service row or a scheme guess (`https:443`) instead
   of the declared origin. A new `app/origins.py` is the single source of
   truth; capture `_origin`, `checks._base_url` and `crawl_modes` ask it first,
   and `services.add_endpoint` rewrites a root-host URL to the declared origin
   before creating the service row. `POST /api/projects/{name}/settings` now
   also accepts `base_url` for projects created before the fix, and the
   captures API returns the captured URL.

## Verification (before → after)

- Before: 13 captured rows, all `error / URLError`, URLs on `:443`.
- After (`juiceshop-port` scan 1): **30/30 captures `captured`**, every URL
  `http://192.168.8.51:3000/...`, including `/`, `/ftp`, `/ftp/acquisitions.md`
  and the Angular chunks. No `URLError` row.

## Suggestion executed by hand

`sqlmap-injection-probe` on `/rest/products/search?q` (match 2, scan 2):

- baseline `q=apple`: **3 products**, 1,617 bytes.
- payload `q=apple')) OR 1=1--`: **56 products**, 34,254 bytes.
- Confirmed; recorded with the manual-verdict endpoint as `confirmed` with the
  measurement in the note (match 2 is now `confirmed`).

`dalfox-xss-probe` on the same endpoint: the payload
`<iframe src="javascript:alert(1)">` returned `{"status":"success","data":[]}`
with no reflection, so the suggestion is **not confirmed**. A parameter-based
XSS suggestion that does not require a reflection observation is a
matcher-quality issue to address in the next cycle.

## New surface found after the fix

- `/ftp/` serves a **directory listing**, and `/ftp/acquisitions.md` is a
  readable internal document. Both are captured; there is no dedicated
  directory-listing finding yet.

## Still open

- `js_analysis` still stops with BUDGET BLOCKED, so SPA routes inside the
  Angular bundle are not extracted.
- `/redirect?to=` and `/api-docs/` are still not registered as endpoints.
- The fresh project produced three dalfox suggestions on `/?v`,
  `/sitemap.xml?v` and `/{{href}}?v` — unverified and likely false positives —
  while no sqlmap suggestion appeared for the seeded `q` parameter even though
  that parameter is confirmed injectable. Both are matcher coverage gaps.

Next cycle: explain the missing sqlmap match on the fresh project, verify or
deny the three dalfox suggestions, add directory-listing detection, then move
to authenticated flows (login, basket, API) under the same protocol.
