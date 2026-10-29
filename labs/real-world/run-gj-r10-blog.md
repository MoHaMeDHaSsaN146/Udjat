# Browser verification — 2026-10-29T12:20:46+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 25 |
| pages opened | 75 |
| confirmed findings | 6 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 5 |
| stopped | no |

## Confirmed findings

### 1. `csti` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `search`
- source: URL parameter 'search'
- sink: client-side template evaluation (live DOM attribute)
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- template expression 1337*7 rendered as 9359 next to canary csti709e03ad9e44 in the live DOM attribute
- payload injected through 'search': {{1337*7}}csti709e03ad9e44

### 2. `dom_redirect` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `back`
- source: URL parameter 'back'
- sink: navigation to an attacker-controlled origin
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- page attempted a document navigation to redir0a39a951bfc5.udjat.invalid after clicking an inert location-handler anchor
- guard blocked it: host not in allowlist
- payload: https://redir0a39a951bfc5.udjat.invalid/redirect

### 3. `dom_xss` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `back`
- source: URL parameter 'back' consumed as a URL
- sink: javascript: URL executed by a location handler on click
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- canary xssjs28064d45bf04 executed after clicking an inert anchor whose inline handler assigns 'back' (hit at https://ginandjuice.shop/blog?search=test&back=javascript%3Awindow.__UDJAT__.hit%28%27dom_xss%27%2C%27xssjs28064d45bf04%27%29)
- payload: javascript:window.__UDJAT__.hit('dom_xss','xssjs28064d45bf04')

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
- sink: Object.prototype.udjat_pp_pp0e8faefecc3c
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- fresh object read back property udjat_pp_pp0e8faefecc3c = 'udjat_polluted_pp0e8faefecc3c'
- prototype setter observed for udjat_pp_pp0e8faefecc3c (probe value udjat_polluted_pp0e8faefecc3c)
- payload: udjat_polluted_pp0e8faefecc3c

### 6. `prototype_pollution` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `search`
- source: URL query keys __proto__/constructor[prototype] on 'search'
- sink: Object.prototype.udjat_pp_pp6a310b6fd5f5
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- fresh object read back property udjat_pp_pp6a310b6fd5f5 = 'udjat_polluted_pp6a310b6fd5f5'
- prototype setter observed for udjat_pp_pp6a310b6fd5f5 (probe value udjat_polluted_pp6a310b6fd5f5)
- payload: udjat_polluted_pp6a310b6fd5f5

## Inconclusive notes

- `dom_data_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `search` (x3): canary domdata4a1314338af2 is present in the response markup but no instrumented DOM write was observed
- `dom_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `search` (x3): canary domman85b74b2325e4 was written into the DOM but no clickable anchor carried it or the click did not execute
- `dom_xss` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `back` (x9): canary xss762e6646bd6a reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)
- `link_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `back` (x3): href was written with a value containing linkmanb8de3928b8f6, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation
- `link_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `search` (x3): href was written with a value containing linkman8ac09f3f19c9, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation

## Network guard

- allowed requests: 1579
- blocked requests: 69
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T121638Z.jsonl`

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
  max_pages: 140
timeouts:
  navigation_ms: 20000
  settle_ms: 2000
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

Targets: https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F
