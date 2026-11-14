# Browser verification — 2026-10-29T13:16:34+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 27 |
| pages opened | 81 |
| confirmed findings | 1 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 6 |
| stopped | no |

## Confirmed findings

### 1. `js_versions` — https://ginandjuice.shop/login?error=udjatprobe&username=udjatprobe

- parameter: `angular`
- source: window runtime version
- sink: AngularJS 1.7.7
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- AngularJS 1.7.7 detected from runtime (version object exposed on window)
- MEDIUM CVE-2020-7676: XSS via regex-based HTML input replacement (affects <1.8.0) — https://www.cve.org/CVERecord?id=CVE-2020-7676

## Inconclusive notes

- `dom_redirect` https://ginandjuice.shop/login?error=udjatprobe&username=udjatprobe param `error` (x3): canary redirab2579ee4b2f reached a location sink but no navigation request was observed
- `dom_redirect` https://ginandjuice.shop/login?error=udjatprobe&username=udjatprobe param `username` (x3): canary redir0d4eb2215233 reached a location sink but no navigation request was observed
- `dom_xss` https://ginandjuice.shop/login?error=udjatprobe&username=udjatprobe param `error` (x15): canary xss5b0d30947bde reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)
- `dom_xss` https://ginandjuice.shop/login?error=udjatprobe&username=udjatprobe param `username` (x15): canary xss9ccea7cf0302 reached sink setAttribute[href] received the canary (caller:  at push (<anonymous>:14:28) | at Element.setAttribute (<anonymous>:106:29) | at ga (https://ginandjuice.shop/resources/js/angular_1-7-7.js:170:271)) but no script executed (CSP or an inert sink)
- `link_manipulation` https://ginandjuice.shop/login?error=udjatprobe&username=udjatprobe param `error` (x3): href was written with a value containing linkmanfd2e5b6578ab, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation
- `link_manipulation` https://ginandjuice.shop/login?error=udjatprobe&username=udjatprobe param `username` (x3): href was written with a value containing linkman6570ac73b46c, but the link still resolves to the page's own origin (canary only in a query string) - not link manipulation

## Network guard

- allowed requests: 1260
- blocked requests: 0
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T131106Z.jsonl`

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

Targets: https://ginandjuice.shop/login?error=udjatprobe&username=udjatprobe
