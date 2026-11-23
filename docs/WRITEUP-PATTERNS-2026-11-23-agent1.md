# Write-up patterns — agent-1, 2026-11-23

Scope: PortSwigger Research, Google Project Zero, Assetnote, Trail of Bits.
Twelve patterns were extracted from published 2024–2026 material: three are
implemented and nine are recorded as pending/dossier. No live scan was run
against any real site; every implemented pattern was converted into a generic
detector and exercised against `labs/cspt-alias-lab` on loopback only.

## Implemented

| Pattern | Source | Generic detector | Class |
|---|---|---|---|
| Client-side path traversal: a script joins a URL fragment/query/path value to a request prefix and hands it to `fetch`/XHR/`axios`; the browser collapses literal `../` before the request leaves. | PortSwigger client-side path traversal research — <https://github.com/PortSwigger/client-side-path-traversal-exploitation> | `app/capabilities/client_side_path_traversal_probe.py` | exact + renamed helper + structural template |
| Static alias traversal: a location/alias pair without a matching trailing slash lets `/static../<file>` escape one directory and serve a file outside the static root. | Assetnote path-confusion research — <https://www.assetnote.io/resources/research/nginx-apache-path-confusion-to-auth-bypass-in-pan-os> | `app/capabilities/static_alias_traversal_probe.py` | off-by-slash, encoded slash, encoded dot |
| Source maps embedded as `data:` URIs are skipped by a reader that only follows a URL. | Trail of Bits JS review material — <https://blog.trailofbits.com/category/reversing/> (topic index: no single post selected) | `app/capabilities/source_map_probe.py` (`_inline_map`) | base64 + percent-encoded inline payloads |

The two new detectors are anonymous (no owner session needed), run in the
default `bypass_probes` plan, are read-only GETs, and have hard request caps.
The CSPT verdict is `candidate` by design: the scanner reads the served script
and never builds or sends the traversed request. The alias verdict is
`confirmed` only when the off-by-slash response matches the direct public
file by hash, the no-traversal form is refused, and a random control is
refused; a catch-all becomes `inconclusive`.

## Pending / dossier-only

These were recorded, not executed. None is a state-changing request.

| Pattern | Source | Why it is not a detector here |
|---|---|---|
| JSON duplicate-key parsing differences between a proxy and the origin. | Project Zero request-smuggling-adjacent posts — <https://googleprojectzero.blogspot.com/> (topic index: no single post selected) | Needs a parser differential harness and a mutation gate; a false positive is a normal duplicate key, not a vulnerability. |
| Cookie `$Version` / cookie-chaos parsing differences. | Project Zero cookie parsing — <https://googleprojectzero.blogspot.com/> (topic index: no single post selected) | Same differential problem; a malformed cookie is not proof of a bypass. |
| Cache deception through `..%2f` in a static-looking path. | PortSwigger cache deception research — <https://portswigger.net/research> (topic index: no single post selected) | Requires a cache oracle and a victim session; the scanner must not poison a shared cache. |
| CRLF/request desynchronisation between proxy and origin. | PortSwigger HTTP desync research — <https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn> | Critical by classification: a probe can affect another request. Dossier only. |
| XS-Leaks via COOP/CORP combinations. | Project Zero XS-Leaks — <https://googleprojectzero.blogspot.com/> (topic index: no single post selected) | A browser-context observation, not a server response; needs a real browser and a victim origin. |
| SAML response wrapping / signature confusion. | PortSwigger SAML research — <https://portswigger.net/research> (topic index: no single post selected) | Already covered by the existing SAML playbook; no new detector. |
| Angular/Vue template injection through client-side expressions. | PortSwigger client-side template injection — <https://portswigger.net/research> (topic index: no single post selected) | Needs a browser AST and a DOM oracle; a static `{{ }}` match is too weak. |
| Prototype pollution through a JSON merge sink. | PortSwigger prototype pollution — <https://portswigger.net/research> (topic index: no single post selected) | Dossier only: `docs/CHECK_DOSSIER_sspp-and-swagger-ui-2026-11-23.md`. The published confirmation mutates `Object.prototype` process-wide (DoS/state change), so there is no automated probe in this round. |
| WebSocket message authorization (missing per-message checks). | Trail of Bits web review material — <https://blog.trailofbits.com/category/reversing/> (topic index: no single post selected) | Needs a live bidirectional session and a second account; stateful, not a bounded GET. |

## Exact / renamed / structural coverage

The CSPT detector was measured against three shapes that share no identifier:

- **exact** — `location.hash` → `fetch('/api/items/' + ref)`;
- **renamed** — a helper named anything returns `URLSearchParams(...).get('ref')`,
  assigned to a local, then `axios.get('/api/items/' + item)`;
- **structural** — a template literal `` `/api/notes/${window.location.pathname}` ``
  passed to `fetch`.

All three are `candidate`; the guarded control (`Number(...)`) is `negative`.
The alias detector was measured on three prefixes (`/static`, `/assets`,
`/media`), each `confirmed`; a safe trailing-slash prefix is `negative`.

## Limits

- No live target was touched; the evidence is the loopback lab only.
- The CSPT result says the code *can* build a traversed URL, not that the
  deployment is exploitable. A numeric cast, `encodeURIComponent`, an
  allow-list or a fixed route table refutes it.
- The alias result is limited to one directory above the prefix and to public
  reference files. No sensitive file is requested.
- The inline source-map change reads at most 2 MB of `data:` payload and never
  requests the URI.
