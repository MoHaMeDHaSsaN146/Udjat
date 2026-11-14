# Browser verification — 2026-10-29T09:46:42+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 2 |
| pages opened | 6 |
| confirmed findings | 2 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 0 |
| stopped | no |

## Confirmed findings

### 1. `dom_data_manipulation` — https://ginandjuice.shop/catalog

- parameter: `searchTerm`
- source: URL parameter 'searchTerm'
- sink: input.value
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- sink input.value received the canary (caller:  at push (<anonymous>:14:28) | at HTMLInputElement.set [as value] (<anonymous>:131:36) | at https://ginandjuice.shop/catalog?searchTerm=domdataafcd1ce90882:74:76)
- canary written into the DOM by page script: domdataafcd1ce90882

### 2. `link_manipulation` — https://ginandjuice.shop/catalog

- parameter: `searchTerm`
- source: URL parameter 'searchTerm'
- sink: setAttribute[href]
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271))
- link target controlled by 'searchTerm': https://linkman7046cad6dcd5.udjat.invalid/link

## Network guard

- allowed requests: 108
- blocked requests: 0
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T094607Z.jsonl`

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
  max_rps: 1.0
  max_pages: 8
timeouts:
  navigation_ms: 25000
  settle_ms: 2500
runs:
  confirmations: 3
  parallel_pages: 1
detectors:
  dom_xss: false
  csti: false
  prototype_pollution: false
  dom_redirect: false
  dom_manipulation: false
  dom_data_manipulation: true
  link_manipulation: true
  js_versions: false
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

Targets: https://ginandjuice.shop/catalog
