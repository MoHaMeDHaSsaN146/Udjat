# Browser verification — 2026-10-29T12:14:00+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 23 |
| pages opened | 69 |
| confirmed findings | 6 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 4 |
| stopped | no |

## Confirmed findings

### 1. `csti` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `search`
- source: URL parameter 'search'
- sink: client-side template evaluation (live DOM attribute)
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- template expression 1337*7 rendered as 9359 next to canary cstiea94f5108abc in the live DOM attribute
- payload injected through 'search': {{1337*7}}cstiea94f5108abc

### 2. `dom_manipulation` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `back`
- source: URL parameter 'back'
- sink: anchor href (javascript: URL) executed on click
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- clicked anchor whose href carried canary dommane6762585efaf
- javascript: URL executed in the page (hit at https://ginandjuice.shop/blog?search=test&back=javascript%3Awindow.__UDJAT__.hit%28%27dom_manipulation%27%2C%27dommane6762585efaf%27%29)

### 3. `dom_redirect` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `back`
- source: URL parameter 'back'
- sink: navigation to an attacker-controlled origin
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- page attempted a document navigation to redir0cd650de7c7e.udjat.invalid after clicking an inert location-handler anchor
- guard blocked it: host not in allowlist
- payload: https://redir0cd650de7c7e.udjat.invalid/redirect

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
- sink: Object.prototype.udjat_pp_ppe8c27a142552
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- fresh object read back property udjat_pp_ppe8c27a142552 = 'udjat_polluted_ppe8c27a142552'
- prototype setter observed for udjat_pp_ppe8c27a142552 (probe value udjat_polluted_ppe8c27a142552)
- payload: udjat_polluted_ppe8c27a142552

### 6. `prototype_pollution` — https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F

- parameter: `search`
- source: URL query keys __proto__/constructor[prototype] on 'search'
- sink: Object.prototype.udjat_pp_pp40039db48018
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- fresh object read back property udjat_pp_pp40039db48018 = 'udjat_polluted_pp40039db48018'
- prototype setter observed for udjat_pp_pp40039db48018 (probe value udjat_polluted_pp40039db48018)
- payload: udjat_polluted_pp40039db48018

## Inconclusive notes

- `dom_data_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `search` (x3): canary domdata4bd270866437 is present in the response markup but no instrumented DOM write was observed
- `dom_xss` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `back` (x9): canary xssfbec99b24b6c reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)
- `link_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `back` (x3): href was written with a value containing linkmanbdc887e5615d, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation
- `link_manipulation` https://ginandjuice.shop/blog?search=test&back=%2Fblog%2F param `search` (x3): href was written with a value containing linkman487a99d9d4d5, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation

## Network guard

- allowed requests: 1397
- blocked requests: 62
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T120935Z.jsonl`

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
  max_pages: 120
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
