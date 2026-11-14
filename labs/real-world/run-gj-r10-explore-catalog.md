# Browser verification — 2026-10-29T11:22:30+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 23 |
| pages opened | 23 |
| confirmed findings | 4 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 4 |
| stopped | no |

## Confirmed findings

### 1. `dom_data_manipulation` — https://ginandjuice.shop/catalog?searchTerm=test&category=Books

- parameter: `searchTerm`
- source: URL parameter 'searchTerm'
- sink: input.value
- confidence: **high**
- confirmed: 1/1 runs

Evidence:
- sink input.value received the canary (caller:  at push (<anonymous>:14:28) | at HTMLInputElement.set [as value] (<anonymous>:131:36) | at https://ginandjuice.shop/catalog?searchTerm=domdata76ce947c8905&category=Books:74:76)
- canary written into the DOM by page script: domdata76ce947c8905

### 2. `js_versions` — https://ginandjuice.shop/catalog?searchTerm=test&category=Books

- parameter: `angular`
- source: window runtime version
- sink: AngularJS 1.7.7
- confidence: **high**
- confirmed: 1/1 runs

Evidence:
- AngularJS 1.7.7 detected from runtime (version object exposed on window)
- MEDIUM CVE-2020-7676: XSS via regex-based HTML input replacement (affects <1.8.0) — https://www.cve.org/CVERecord?id=CVE-2020-7676

### 3. `link_manipulation` — https://ginandjuice.shop/catalog?searchTerm=test&category=Books

- parameter: `category`
- source: URL parameter 'category'
- sink: setAttribute[href]
- confidence: **high**
- confirmed: 1/1 runs

Evidence:
- sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271))
- link target controlled by 'category': https://linkmanaf23383b27ec.udjat.invalid/link

### 4. `link_manipulation` — https://ginandjuice.shop/catalog?searchTerm=test&category=Books

- parameter: `searchTerm`
- source: URL parameter 'searchTerm'
- sink: setAttribute[href]
- confidence: **high**
- confirmed: 1/1 runs

Evidence:
- sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271))
- link target controlled by 'searchTerm': https://linkman819e507c2828.udjat.invalid/link

## Inconclusive notes

- `dom_data_manipulation` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `category` (x1): canary domdatad564bc809448 is present in the response markup but no instrumented DOM write was observed
- `dom_redirect` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `category` (x1): canary redir37473cc00759 reached a location sink but no navigation request was observed
- `dom_redirect` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `searchTerm` (x1): canary redir30b09542f6c7 reached a location sink but no navigation request was observed
- `dom_xss` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `searchTerm` (x3): canary xssdce3050f9589 reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)

## Network guard

- allowed requests: 399
- blocked requests: 0
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T112034Z.jsonl`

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
  max_pages: 60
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

Targets: https://ginandjuice.shop/catalog?searchTerm=test&category=Books
