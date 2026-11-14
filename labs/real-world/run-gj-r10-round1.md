# Browser verification — 2026-10-29T11:39:31+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 2 |
| probes | 67 |
| pages opened | 201 |
| confirmed findings | 6 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 8 |
| stopped | no |

## Confirmed findings

### 1. `csti` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `search`
- source: URL parameter 'search'
- sink: client-side template evaluation (live DOM attribute)
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- template expression 1337*7 rendered as 9359 next to canary cstid0702ac86cf6 in the live DOM attribute
- payload injected through 'search': {{1337*7}}cstid0702ac86cf6

### 2. `dom_manipulation` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `back`
- source: URL parameter 'back'
- sink: anchor href (javascript: URL) executed on click
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- clicked anchor whose href carried canary dommana97f133a0405
- javascript: URL executed in the page (hit at https://ginandjuice.shop/blog?search=test&back=javascript%3Awindow.__UDJAT__.hit%28%27dom_manipulation%27%2C%27dommana97f133a0405%27%29)

### 3. `dom_redirect` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `back`
- source: URL parameter 'back'
- sink: navigation to an attacker-controlled origin
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- page attempted a document navigation to redireebaf98fc36b.udjat.invalid after clicking an inert location-handler anchor
- guard blocked it: host not in allowlist
- payload: https://redireebaf98fc36b.udjat.invalid/redirect

### 4. `js_versions` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `angular`
- source: window runtime version
- sink: AngularJS 1.7.7
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- AngularJS 1.7.7 detected from runtime (version object exposed on window)
- MEDIUM CVE-2020-7676: XSS via regex-based HTML input replacement (affects <1.8.0) — https://www.cve.org/CVERecord?id=CVE-2020-7676

### 5. `prototype_pollution` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `back`
- source: URL query keys __proto__/constructor[prototype] on 'back'
- sink: Object.prototype.udjat_pp_ppbcb46e2e80a5
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- fresh object read back property udjat_pp_ppbcb46e2e80a5 = 'udjat_polluted_ppbcb46e2e80a5'
- prototype setter observed for udjat_pp_ppbcb46e2e80a5 (probe value udjat_polluted_ppbcb46e2e80a5)
- payload: udjat_polluted_ppbcb46e2e80a5

### 6. `prototype_pollution` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `search`
- source: URL query keys __proto__/constructor[prototype] on 'search'
- sink: Object.prototype.udjat_pp_ppbc51dfb8d30c
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- fresh object read back property udjat_pp_ppbc51dfb8d30c = 'udjat_polluted_ppbc51dfb8d30c'
- prototype setter observed for udjat_pp_ppbc51dfb8d30c (probe value udjat_polluted_ppbc51dfb8d30c)
- payload: udjat_polluted_ppbc51dfb8d30c

## Inconclusive notes

- `csti` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `searchTerm` (x3): canary cstibee7f36e3e41 is reflected but 1337*7 was not evaluated beside it — reflection, not template injection
- `dom_data_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `search` (x3): canary domdatae777350c975d is present in the response markup but no instrumented DOM write was observed
- `dom_xss` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `back` (x9): canary xssf369d9d9d479 reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)
- `dom_xss` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `back` (x8): canary xss3c967b696042 reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)
- `dom_xss` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `search` (x9): canary xssb09eb087d21e reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)
- `dom_xss` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `searchTerm` (x9): canary xssc59d4763faff reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)
- `link_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `back` (x3): href was written with a value containing linkman39281f163c84, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation
- `link_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `search` (x3): href was written with a value containing linkman3a22e332e8b9, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation

## Network guard

- allowed requests: 2020
- blocked requests: 63
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T113110Z.jsonl`

First 30 blocked requests:

- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)
- `POST https://ginandjuice.shop/logger` — method POST not in allowed methods (fetch)

## Effective configuration

```yaml
path: D:\Udjat\config\browser-verify.yaml
allowlist:
- ginandjuice.shop
methods:
- GET
- HEAD
pacing:
  delay_ms: 900
  max_rps: 0.9
  max_pages: 220
timeouts:
  navigation_ms: 20000
  settle_ms: 2200
runs:
  confirmations: 3
  parallel_pages: 1
detectors:
  dom_xss: true
  csti: true
  prototype_pollution: true
  dom_redirect: true
  dom_manipulation: true
  dom_data_manipulation: true
  link_manipulation: true
  js_versions: true
instrumentation:
  sinks:
  - innerHTML
  - outerHTML
  - insertAdjacentHTML
  - document_write
  - eval
  - function_ctor
  - timer_string
  - object_prototype
  - location
  - set_attribute
  - text_content
  - input_value
  - anchor_href
browser:
  headless: true
  downloads: false
  user_agent: UdjatBrowserVerify/1.0 (read-only verifier)
  headers: []
logging:
  level: INFO
  dir: data/browser-verify
report:
  dir: labs/real-world/browser
  json_name: ''
  markdown_name: ''
cve_db: app/browser/cve-db.yaml
```

Targets: https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F, https://ginandjuice.shop/catalog?searchTerm=test&category=Books
