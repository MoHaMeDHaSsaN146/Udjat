# Browser verification — 2026-10-29T12:47:06+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 27 |
| pages opened | 81 |
| confirmed findings | 3 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 8 |
| stopped | no |

## Confirmed findings

### 1. `csti` — https://ginandjuice.shop/catalog?searchTerm=test&category=Books

- parameter: `category`
- source: URL parameter 'category'
- sink: client-side template evaluation (live DOM attribute)
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- template expression 1337*7 rendered as 9359 next to canary cstie37342409222 in the live DOM attribute
- payload injected through 'category': {{1337*7}}cstie37342409222

### 2. `dom_data_manipulation` — https://ginandjuice.shop/catalog?searchTerm=test&category=Books

- parameter: `searchTerm`
- source: URL parameter 'searchTerm'
- sink: input.value
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- sink input.value received the canary (caller:  at push (<anonymous>:14:28) | at HTMLInputElement.set [as value] (<anonymous>:131:36) | at https://ginandjuice.shop/catalog?searchTerm=domdatad3f088d21a20&category=Books:74:76)
- canary written into the DOM by page script: domdatad3f088d21a20

### 3. `js_versions` — https://ginandjuice.shop/catalog?searchTerm=test&category=Books

- parameter: `angular`
- source: window runtime version
- sink: AngularJS 1.7.7
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- AngularJS 1.7.7 detected from runtime (version object exposed on window)
- MEDIUM CVE-2020-7676: XSS via regex-based HTML input replacement (affects <1.8.0) — https://www.cve.org/CVERecord?id=CVE-2020-7676

## Inconclusive notes

- `csti` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `searchTerm` (x6): canary cstiecf2125c9ce2 is reflected but 1337*7 was not evaluated beside it — reflection, not template injection
- `dom_data_manipulation` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `category` (x3): canary domdata8fefb38790c2 is present in the response markup but no instrumented DOM write was observed
- `dom_manipulation` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `searchTerm` (x3): canary dommanff4c47311c38 was written into the DOM but no clickable anchor carried it or the click did not execute
- `dom_redirect` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `category` (x3): canary redir6dbbf1c67ac8 reached a location sink but no navigation request was observed
- `dom_redirect` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `searchTerm` (x3): canary redird05c1420d5c2 reached a location sink but no navigation request was observed
- `dom_xss` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `searchTerm` (x15): canary xssc981f558df4c reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)
- `link_manipulation` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `category` (x3): href was written with a value containing linkmanb80eae091763, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation
- `link_manipulation` https://ginandjuice.shop/catalog?searchTerm=test&category=Books param `searchTerm` (x3): href was written with a value containing linkman359353745bd6, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation

## Network guard

- allowed requests: 1393
- blocked requests: 0
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T124202Z.jsonl`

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
  max_pages: 150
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

Targets: https://ginandjuice.shop/catalog?searchTerm=test&category=Books
