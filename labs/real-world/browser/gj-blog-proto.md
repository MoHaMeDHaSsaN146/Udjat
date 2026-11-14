# Browser verification — 2026-10-29T09:42:08+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 2 |
| pages opened | 2 |
| confirmed findings | 1 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 0 |
| stopped | no |

## Confirmed findings

### 1. `prototype_pollution` — https://ginandjuice.shop/blog/

- parameter: `search`
- source: URL query keys __proto__/constructor[prototype] on 'search'
- sink: Object.prototype.udjat_pp_ppcdcb8dbb5525
- confidence: **high**
- confirmed: 1/1 runs

Evidence:
- fresh object read back property udjat_pp_ppcdcb8dbb5525 = 'udjat_polluted_ppcdcb8dbb5525'
- prototype setter observed for udjat_pp_ppcdcb8dbb5525 (probe value udjat_polluted_ppcdcb8dbb5525)
- payload: udjat_polluted_ppcdcb8dbb5525

## Network guard

- allowed requests: 50
- blocked requests: 0
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T094153Z.jsonl`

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
  max_rps: 1.0
  max_pages: 6
timeouts:
  navigation_ms: 25000
  settle_ms: 4000
runs:
  confirmations: 1
  parallel_pages: 1
detectors:
  dom_xss: false
  csti: false
  prototype_pollution: true
  dom_redirect: false
  dom_manipulation: false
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

Targets: https://ginandjuice.shop/blog/
