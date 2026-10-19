# Example outcome — confirmed (synthetic, redacted)

All hosts use reserved example domains. The cookie and authorization values
are placeholders, not real secrets. This example is a reading exercise, not
a transcript from a live client.

## SSRF card — reflection signal

- Endpoint: `https://shop.example.test/product?image=https://cdn.example.test/a.png`
- Parameter tested: `image`
- Baseline: `200`, product page rendered, canary absent.
- Probe value: `https://udjat-ssrf-1a2b3c4d.invalid/`
- Probe: `502` (baseline was below 400).
- Tool output (quoted): `probe flipped the response to 502 (baseline 200)`.

Why this is confirmation: the only variable changed was the URL value, the
canary is unique to this run, and the server-side fetch failed on a
reserved `.invalid` name. The response is not proof of what the server
fetched; it is proof that the parameter reached a server-side fetch path.

What was deliberately not sent: cloud-metadata requests (`allow_metadata`
off), any internal host, any redirect chain.

## XXE card — correlated OAST event

- Endpoint: `https://api.example.test/import`
- Content type sent: `application/xml`
- OAST session: `oast-7f3c` (synthetic id)
- Token: `udjat-xxe-9c2e`
- Correlated event: DNS lookup for the session callback at the timestamp of
  the probe; event token matched the body sent by this run.

Why this is confirmation: the callback is unique to this run's token and
was observed by the project OAST session, not inferred from a body or a
status code. No file-read or exfiltration payload was sent.

## Reporting notes

- The confirmed SSRF claim is scoped to "the parameter reaches a
  server-side fetch", not "internal network access was achieved".
- The confirmed XXE claim is scoped to "the parser resolved an external
  entity", not "files were read".
- Redaction: `Cookie: [REDACTED]`, `Authorization: [REDACTED]`.
