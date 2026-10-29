# Browser verification — 2026-10-29T16:36:28+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 1 |
| pages opened | 3 |
| confirmed findings | 1 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 0 |
| stopped | no |

## Confirmed findings

### 1. `js_versions` — https://ginandjuice.shop/catalog

- parameter: `angular`
- source: window runtime version
- sink: AngularJS 1.7.7
- confidence: **high**
- confirmed: 3/3 runs

Evidence:
- AngularJS 1.7.7 detected from runtime (version object exposed on window)
- MEDIUM CVE-2020-7676: XSS via regex-based HTML input replacement (affects <1.8.0) — https://www.cve.org/CVERecord?id=CVE-2020-7676

## Network guard

- allowed requests: 123
- blocked requests: 0
- stop reason: none
- guard log: `/mnt/hgfs/Udjat/data/browser-verify/guard-20261029T163604Z.jsonl`

## Effective configuration

```yaml
path: /mnt/hgfs/Udjat/config/browser-verify.yaml
allowlist:
- ginandjuice.shop
methods:
- GET
- HEAD
pacing:
  delay_ms: 1000
  max_rps: 1.0
  max_pages: 4
timeouts:
  navigation_ms: 20000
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
  dom_data_manipulation: false
  link_manipulation: false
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

Targets: https://ginandjuice.shop/catalog
