# DVWA browser control — low

Target: `http://127.0.0.1:8081` · confirmations per probe: 3

| metric | value |
|---|---|
| pages | 81 |
| findings | 1 |
| unconfirmed | 0 |
| notes | 13 |
| guard blocked | 0 |

## Findings

### dom_xss — `default`

- sink: DOM HTML sink followed by script execution
- runs: 3/3
- sink write received the canary (caller:  at push (<anonymous>:14:28) | at Document.<computed> [as write] (<anonymous>:51:28) | at http://127.0.0.1:8081/vulnerabilities/xss_d/?default=%3Cimg%20src=x%20onerror=%22window.__)
- canary xss149857787965 executed in the page (hit at http://127.0.0.1:8081/vulnerabilities/xss_d/?default=%3Cimg%20src=x%20onerror=%22window.__UDJAT__.hit(%27dom_xss%27,%27xss149857787965%27)%22%3E)
- payload injected through 'default': <img src=x onerror="window.__UDJAT__.hit('dom_xss','xss149857787965')">

## Notes (no finding)

- `csti` default: canary csti565a746e557a is reflected but 1337*7 was not evaluated beside it — reflection, not template injection
- `csti` name: canary cstic615e600b208 is reflected but 1337*7 was not evaluated beside it — reflection, not template injection
- `dom_data_manipulation` default: canary domdataffad7cde4cb7 is present in the response markup but no instrumented DOM write was observed
- `dom_data_manipulation` name: canary domdata47a8cbb15256 is present in the response markup but no instrumented DOM write was observed
- `dom_manipulation` default: canary domman5667781027da was written into the DOM but no clickable anchor carried it or the click did not execute
- `dom_manipulation` name: canary domman61c286946523 was written into the DOM but no clickable anchor carried it or the click did not execute
- `dom_redirect` default: canary redirf4e426f63987 reached a location sink but no navigation request was observed
- `dom_xss` default: canary xssjs1f1b9eddf394 reached sink write received the canary (caller:  at push (<anonymous>:14:28) | at Document.<computed> [as write] (<anonymous>:51:28) | at http://127.0.0.1:8081/vulnerabilities/xss_d/?default=javascript:window.__UDJAT__.hit(%27do) but no script executed (CSP or an inert sink)
- `dom_xss` name: canary xss777be417e9f1 executed but no page-side markup sink wrote it — server-rendered reflection, not DOM XSS
- `js_versions` : no runtime version object and no versioned script filename matched
- `link_manipulation` default: canary linkmanca1896fba8eb appears in link markup from the server but no instrumented href write was observed
- `link_manipulation` name: canary linkmane63dd97b4072 appears in link markup from the server but no instrumented href write was observed
- `prototype_pollution` default: pollution value udjat_polluted_pp2d414126089c is reflected but a fresh object did not inherit it — no prototype write observed
