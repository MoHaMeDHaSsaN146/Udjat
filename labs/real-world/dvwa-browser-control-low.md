# DVWA browser control — low

Target: `http://127.0.0.1:8081` · confirmations per probe: 3

| metric | value |
|---|---|
| pages | 75 |
| findings | 1 |
| unconfirmed | 0 |
| notes | 12 |
| guard blocked | 0 |

## Findings

### dom_xss — `name`

- sink: DOM HTML sink followed by script execution
- runs: 3/3
- canary xss1faaa52c041e executed in the page (hit at http://127.0.0.1:8081/vulnerabilities/xss_r/?name=%3Cimg+src%3Dx+onerror%3D%22window.__UDJAT__.hit%28%27dom_xss%27%2C%27xss1faaa52c041e%27%29%22%3E)
- payload injected through 'name': <img src=x onerror="window.__UDJAT__.hit('dom_xss','xss1faaa52c041e')">

## Notes (no finding)

- `csti` default: canary csti933faabfecd1 is reflected but 1337*7 was not evaluated beside it — reflection, not template injection
- `csti` name: canary cstic28c72fb6cab is reflected but 1337*7 was not evaluated beside it — reflection, not template injection
- `dom_data_manipulation` default: canary domdata092d34593bc1 is present in the response markup but no instrumented DOM write was observed
- `dom_data_manipulation` name: canary domdataf211598f9459 is present in the response markup but no instrumented DOM write was observed
- `dom_manipulation` default: canary dommand5d8943b5682 was written into the DOM but no clickable anchor carried it or the click did not execute
- `dom_manipulation` name: canary domman2ecd6353956b was written into the DOM but no clickable anchor carried it or the click did not execute
- `dom_redirect` default: canary redir7bbe0b113d5a reached a location sink but no navigation request was observed
- `dom_xss` default: canary xssdb56cd176645 reached sink write received the canary (caller:  at push (<anonymous>:14:28) | at Document.<computed> [as write] (<anonymous>:51:28) | at http://127.0.0.1:8081/vulnerabilities/xss_d/?default=%3Cimg+src%3Dx+onerror%3D%22window.__) but no script executed (CSP or an inert sink)
- `js_versions` : no runtime version object and no versioned script filename matched
- `link_manipulation` default: canary linkman91b87c88a466 appears in link markup from the server but no instrumented href write was observed
- `link_manipulation` name: canary linkmane12d86b93114 appears in link markup from the server but no instrumented href write was observed
- `prototype_pollution` default: pollution value udjat_polluted_pp929ba1baad6c is reflected but a fresh object did not inherit it — no prototype write observed
