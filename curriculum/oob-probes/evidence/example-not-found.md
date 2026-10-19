# Example outcome — not_found (synthetic, redacted)

All hosts use reserved example domains. This is the negative twin of
`example-confirmed.md`: the same cards, the same operator discipline, no
finding.

## SSRF card

- Endpoint: `https://shop.example.test/product?image=https://cdn.example.test/a.png`
- Parameter tested: `image`
- Baseline: `200`, product page rendered.
- Probe value: `https://udjat-ssrf-5e6f7a8b.invalid/`
- Probe: `200`, byte-identical product page; canary absent.
- Metadata: `allow_metadata` was off; nothing was sent to metadata ranges.
- Verdict: `not_found`.

Why this is not a finding: the canary never appears, the status does not
change, and no OAST event was requested. A generic page that echoes the
whole URL is not evidence; neither is a WAF block page.

## XXE card

- Endpoint: `https://api.example.test/import`
- OAST session: `oast-2b8d` (synthetic id)
- Token: `udjat-xxe-4a1f`
- Result: the endpoint answered `400` with a generic parser error; no event
  was correlated to the token.
- Verdict: `not_found`.

Why this is not a finding: a parser error is not entity resolution, and no
callback was observed. If the tool had refused to run (environment or
budget), the correct result would be `error` / "did not run", not this
`not_found`.

## Debrief prompts

1. Which signal was missing, and which one would have been enough?
2. Did you change only the parameter, or did another variable change too?
3. What would you check before calling the `400` a security control?
