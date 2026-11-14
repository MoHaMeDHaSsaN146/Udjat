# Browser verification — 2026-10-29T11:20:14+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 12 |
| pages opened | 12 |
| confirmed findings | 3 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 2 |
| stopped | no |

## Confirmed findings

### 1. `js_versions` — https://ginandjuice.shop/blog?search=test

- parameter: `angular`
- source: window runtime version
- sink: AngularJS 1.7.7
- confidence: **high**
- confirmed: 1/1 runs

Evidence:
- AngularJS 1.7.7 detected from runtime (version object exposed on window)
- MEDIUM CVE-2020-7676: XSS via regex-based HTML input replacement (affects <1.8.0) — https://www.cve.org/CVERecord?id=CVE-2020-7676

### 2. `link_manipulation` — https://ginandjuice.shop/blog?search=test

- parameter: `search`
- source: URL parameter 'search'
- sink: setAttribute[href]
- confidence: **high**
- confirmed: 1/1 runs

Evidence:
- sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271))
- link target controlled by 'search': https://linkmand87837a74f9e.udjat.invalid/link

### 3. `prototype_pollution` — https://ginandjuice.shop/blog?search=test

- parameter: `search`
- source: URL query keys __proto__/constructor[prototype] on 'search'
- sink: Object.prototype.udjat_pp_pp5d730dec5483
- confidence: **high**
- confirmed: 1/1 runs

Evidence:
- fresh object read back property udjat_pp_pp5d730dec5483 = 'udjat_polluted_pp5d730dec5483'
- prototype setter observed for udjat_pp_pp5d730dec5483 (probe value udjat_polluted_pp5d730dec5483)
- payload: udjat_polluted_pp5d730dec5483

## Inconclusive notes

- `dom_data_manipulation` https://ginandjuice.shop/blog?search=test param `search` (x1): canary domdatac70197abaa74 is present in the response markup but no instrumented DOM write was observed
- `dom_redirect` https://ginandjuice.shop/blog?search=test param `search` (x1): canary redir413cc3750d19 reached a location sink but no navigation request was observed

## Network guard

- allowed requests: 209
- blocked requests: 9
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T111918Z.jsonl`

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

## Effective configuration

```yaml
path: D:\Udjat\config\browser-verify.yaml
allowlist:
- ginandjuice.shop
methods:
- GET
- HEAD
pacing:
  delay_ms: 1200
  max_rps: 2.0
  max_pages: 40
timeouts:
  navigation_ms: 20000
  settle_ms: 2500
runs:
  confirmations: 1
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

Targets: https://ginandjuice.shop/blog?search=test
