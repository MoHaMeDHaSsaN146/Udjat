# Juice Shop — cycle 2 (2026-11-03)

Target: local v20.3.0 on `http://192.168.8.51:3000` (project `juiceshop-port`,
scan 1, 30 endpoints, 33 findings, partial).

## The three dalfox suggestions are false positives

The fresh project produced `dalfox-xss-probe` on `/?v`, `/sitemap.xml?v` and
`/{{href}}?v`. Each was requested by hand with a unique canary:

| URL | canary reflected |
|-----|------------------|
| `/?v=udjatprobe123` | no |
| `/sitemap.xml?v=udjatprobe123` | no |
| `/{{href}}?v=udjatprobe123` | no |

No reflection at all, so none of the three is a real reflected-XSS candidate.
Two problems are visible in the suggestion itself:

1. `v` is not a parameter the application declares; it looks like a synthetic
   probe parameter that the matcher then treats as a real input.
2. An XSS suggestion is emitted without any observation that the parameter is
   reflected into an HTML response, even though the playbook text itself says
   "the parameter must be reflected into an HTML response".

## SQLi suggestion missing on a confirmed injectable parameter

`/rest/products/search?q` is injectable (cycle 1: 3 products baseline, 56 with
`apple')) OR 1=1--`, recorded as `confirmed` on match 2 of `juiceshop-local`).
In `juiceshop-port` scan 1:

- the seed `/rest/products/search?q=apple` was fetched and captured on
  `http://192.168.8.51:3000` (capture status `captured`);
- no `sqlmap-injection-probe` match was created for `q`;
- the only XSS matches were the three `v` false positives above.

So the parameter→playbook mapping did not turn a real, seeded query parameter
into a SQLi suggestion, while it did turn synthetic `v` parameters into XSS
suggestions. That is a matcher coverage gap, not a target limitation.

## Still open

- Why `q` produced no SQLi match in the fresh project (endpoint exists and is
  captured; the same target produced the match in `juiceshop-local`).
- Where the synthetic `v` parameter comes from and how to stop it from
  producing suggestions without consumption evidence.
- `js_analysis` remains BUDGET BLOCKED, so SPA routes are not extracted.
- `/redirect?to=` and `/api-docs/` still do not register as endpoints.
- `/ftp/` directory listing and `/ftp/acquisitions.md` are captured but have no
  dedicated finding yet.
- Authenticated flows (login, basket, API) are not tested yet.
