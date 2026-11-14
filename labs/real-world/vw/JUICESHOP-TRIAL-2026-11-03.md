# OWASP Juice Shop — first Udjat trial (2026-11-03)

## Target availability

- `https://demo.owasp-juice.shop/` → **503 Application Error** (Heroku).
- `https://juice-shop.herokuapp.com/` → **503** as well.

The public instances were down, so the trial used a local build:

- Juice Shop v20.3.0 from GitHub, built on the Windows host.
- Angular 22 requires Node >= 22.22.3; the system Node 22.18 refused the build,
  so a portable Node 22.23.4 was unpacked inside the project and used only for
  the build. `npm@11` was needed as well: npm 10.9.3 failed with
  `Cannot read properties of null (reading 'edgesOut')` on the frontend tree.
- Server listened on `0.0.0.0:3000`; the Kali box reached it at
  `http://192.168.8.51:3000`. A temporary inbound firewall rule for TCP 3000
  was added for the trial and removed afterwards.

## Scan 1 — no seeds

Collectors: crawler, js_analysis, form_probe, crawl_modes.

- 3 hosts, **7 endpoints**, 14 findings — all INFO.
- katana returned 4 endpoints, hakrawler returned nothing.
- `js_analysis` stopped with
  `BUDGET BLOCKED: adapter has no enforceable shared per-request transport`,
  so the Angular bundle was fetched but its routes were not extracted.

## Scan 2 — operator seeds for the public API

Seeds: `/api/Products`, `/rest/products/search?q=apple`, `/api/Feedbacks`,
`/api/Challenges`, `/api/SecurityQuestions`, `/ftp/`,
`/redirect?to=https://owasp.org`, `/api-docs/`, `/rest/user/whoami`.

Collectors: crawler, form_probe, crawl_modes, param_discovery.

- 3 hosts, **13 endpoints**, 21 findings.
- Parameter discovery registered `q` on `/rest/products/search`.
- Suggestions (4): `sqlmap-injection-probe` and `dalfox-xss-probe` on
  `/rest/products/search?q` (two rows each). No confirmed SQLi/XSS finding.
- `/redirect?to=` never registered as an endpoint; `/api-docs/` did not either.

## Measured defect: the port is lost in the capture layer

Capture rows for `/api/Products`, `/rest/products/search` and `/ftp/` are
`error` / `URLError`, even though the crawler fetched those same URLs from
`:3000` minutes earlier. The endpoint rows store the host without the port, and
the capture layer rebuilds the URL from host + default port, so it connects to
port 80. On the earlier target (default 80/443) this never showed.

Impact: on any non-default port every capture is marked `unreachable`, so the
authenticated/anonymous comparison and the auth-gated classification are empty.
This was not fixed in this trial.

## Reading of the result

The tool is built around server-rendered HTML. On a JavaScript SPA the crawl
sees only the shell, and the collector that could read the bundle
(`js_analysis`) is blocked by the budget gate. Seeds compensate for known
routes, and on those the parameter probes do fire — but the capture layer
cannot confirm or classify them because of the port defect.
