# Browser verification — 2026-10-29T09:41:41+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 6 |
| pages opened | 6 |
| confirmed findings | 0 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 1 |
| stopped | no |

## Confirmed findings

None. Absence of a finding here means no canary was observed at a sink in every run — not that the target was proven clean.

## Inconclusive notes

- `dom_redirect` https://ginandjuice.shop/blog/ param `search` (x1): canary redire3be05a8e7f2 reached a location sink but no navigation request was observed

## Network guard

- allowed requests: 99
- blocked requests: 4
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T094109Z.jsonl`

First 30 blocked requests:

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
  max_rps: 1.0
  max_pages: 14
timeouts:
  navigation_ms: 25000
  settle_ms: 4000
runs:
  confirmations: 1
  parallel_pages: 1
detectors:
  dom_xss: true
  csti: true
  prototype_pollution: false
  dom_redirect: true
  dom_manipulation: true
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
