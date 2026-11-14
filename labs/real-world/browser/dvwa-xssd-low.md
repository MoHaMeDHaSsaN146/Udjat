# Browser verification — 2026-10-29T09:38:22+00:00

> Read-only verification pass. A finding exists only when the run's unique canary was observed at the named sink in every confirmation run.

## Result

| metric | value |
|---|---|
| candidates | 1 |
| probes | 2 |
| pages opened | 4 |
| confirmed findings | 0 |
| unconfirmed (not reported as findings) | 0 |
| inconclusive notes | 0 |
| stopped | no |

## Confirmed findings

None. Absence of a finding here means no canary was observed at a sink in every run — not that the target was proven clean.

## Network guard

- allowed requests: 12
- blocked requests: 0
- stop reason: none
- guard log: `D:\Udjat\data\browser-verify\guard-20261029T093807Z.jsonl`

## Effective configuration

```yaml
path: D:\Udjat\config\browser-verify.yaml
allowlist:
- 192.168.1.15
methods:
- GET
- HEAD
pacing:
  delay_ms: 400
  max_rps: 2.0
  max_pages: 8
timeouts:
  navigation_ms: 20000
  settle_ms: 1200
runs:
  confirmations: 2
  parallel_pages: 1
detectors:
  dom_xss: true
  csti: false
  prototype_pollution: false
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

Targets: http://192.168.1.15/vulnerabilities/xss_d/
