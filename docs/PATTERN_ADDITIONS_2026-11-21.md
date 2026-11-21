# Pattern additions — 2026-11-21

The approved table, executed. Every row names a shape, not a product: no
application, company or domain appears anywhere in this file or in the modules
it points at, so the same pattern is recognisable in another target.

Levels: **detector** (automatic verdict), **probe** (sends a request, evidence,
`candidate` ceiling), **dossier** (manual, with a concrete request), **suggestion**
(named, no automatic verification).

## P1 — implemented

| Pattern | Source | Level | Artifact | Signal |
|---|---|---|---|---|
| ESI marker | HackTricks (ESI/SSI) | detector | `app/capabilities/esi_marker_probe.py` | `udjat<!--esi-->mark` comes back joined -> candidate; literal -> negative. Never sends `esi:include`, a URL or a cookie variable |
| XSSI | HackTricks (`xssi`) | detector | `app/capabilities/xssi_probe.py` | bare JSON, no prefix, no `nosniff` -> candidate |
| UUID insecurities | HackTricks (`uuid-insecurities`) | detector | `app/capabilities/uuid_insecurity_probe.py` | v1/v7 in the response -> candidate; v4/v3/v5 -> negative |
| Reflected file download | HackTricks (`reflected-file-download`) | detector | `app/capabilities/reflected_file_download_probe.py` | `attachment` + request value inside `filename=` -> candidate |

Tests: 17 across four files.

## P2 — implemented, with one decision

| Pattern | Source | Level | Artifact | Decision |
|---|---|---|---|---|
| Negative quantity | HackTricks (`bypass-payment-process`) | probe | `app/capabilities/negative_quantity_probe.py` | runs **only** on a declared quote/preview endpoint; refuses to guess a cart or checkout path. Two requests, totals compared |
| Payment link | HackTricks (`bypass-payment-process`) | probe | `app/capabilities/payment_link_probe.py` | anonymous vs session GET; never pays or cancels |
| RSQL injection | HackTricks (`rsql-injection`) | probe | `app/capabilities/rsql_injection_probe.py` | exact filter vs wildcard, record count compared |
| Stale pricing | HackTricks (`bypass-payment-process`) | **dossier** | `docs/CHECK_DOSSIERS_P2_P3.md` §22 | **decision at implementation:** the probe would have to mutate the cart, and a cart mutation is a state change. The quote-only half cannot show the stale total without the mutation, so the whole pattern stays manual |

Tests: 12 across three files.

## P3 — dossiers

| Pattern | Level | Where |
|---|---|---|
| Stale pricing | dossier | `CHECK_DOSSIERS_P2_P3.md` §22 |
| SSRF -> instance metadata (root only) | dossier | §23 — `GET /latest/meta-data/` and a non-existent path; **`iam/security-credentials/` forbidden** |
| XSLT injection | dossier | §24 — vendor string first, `document()` never in the probe |
| SOAP thread-local auth leak | dossier | §25 |
| Rate-limit bypass by header rotation | dossier | §26 |
| Integer overflow / rounding / currency | dossier | §27 |
| Coupon stacking | dossier | §28 |
| SAML | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §8 |
| Webhook forgery / approval-capture | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §21 area |
| Workflow step skip | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §20 |
| JSON parser differentials | dossier | `CHECK_DOSSIER_json-parser-differential.md` |
| Padding oracle | dossier | `CHECK_DOSSIER_padding-oracle.md` |
| Kill-switch replay | dossier | `CHECK_DOSSIER_killswitch-stale-assertion.md` |
| Routing-cookie SSRF | dossier | `CHECK_DOSSIER_routing-cookie-ssrf.md` |
| Encoded-`?` truncation | dossier | `CHECK_DOSSIER_encoded-question-truncation.md` |
| Document rendering (file/URL/script half) | dossier | `CHECK_DOSSIER_document-rendering-escape.md` |

## P4 — suggestions only

| Pattern | Why no code |
|---|---|
| postMessage | needs a browser context and a listener page |
| gRPC-Web | HTTP/2 + protobuf transport the tool does not speak |
| iframe traps | browser rendering and drag-drop |
| Reverse tabnabbing | browser behaviour on a link target |
| Unrestricted flow automation (scalping) | a business impact statement, not a request check |

## Partial duplicates — recorded, not implemented

| Pattern | Primary location | Why it is not a second implementation |
|---|---|---|
| Dangling markup breakout | `reflected-marker` (payload reflection) | the probe's core is the same reflection test; the scriptless-exfil half needs a victim browser |
| Hop-by-hop / h2c / connection contamination | `app/desync.py` (another agent, in progress) | same transport-framing family; a second module would duplicate the parser work |

## Out of scope

| Pattern | Why |
|---|---|
| GTFOBins (275 binaries) | Linux local privilege escalation; no HTTP request represents it |
| Project Zero memory-safety posts | binary exploitation, not web |

## Totals

| Level | Count |
|---|---|
| detector | 4 |
| probe | 3 |
| dossier | 16 (7 new + 9 existing) |
| suggestion | 5 |
| partial duplicate | 2 |
| out of scope | 2 sources |
