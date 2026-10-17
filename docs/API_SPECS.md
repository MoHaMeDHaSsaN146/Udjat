# API schema import and JS/sourcemap extension (decision 17.9)

## Operations as first-class entities (`app/api_specs.py`)

- OpenAPI/Swagger documents (local paste/upload) and fetched documents become
  operation entities: source label + schema version + method + parameter
  names/types + completeness degree, stored as `api_operation` findings and —
  when sendable — as endpoint rows (GET and POST on one path are two
  entities). Dedup merges source labels, so provenance is never lost.
- A path with an unresolved placeholder is an operation template: recorded
  for review, never a sendable endpoint row. An external `$ref` that cannot
  be resolved marks the operation `partial` — never silently "full".
- Values are never copied: only parameter name/in/required/type. Defaults and
  examples cannot become stored credentials.
- Local imports touch nothing; the module has no send path from a document —
  importing never executes operations or mutations.

## Active fetches (consent-gated)

- Fetching a document, resolving external `$ref`s, GraphQL introspection and
  `.well-known` probes are active requests: operator-consented in the UI,
  scope-checked and budget-metered through `scope.urlopen` (decisions 1/2).
- Caps: 2 MiB per document, 50 external refs, depth 5, 500 operations; every
  stop is explicit coverage (`ref_cap`, `ref_depth`, `ref_out_of_scope`,
  `ref_skipped_offline`, `ref_too_large`, `operations_truncated`).
- Out-of-scope refs are counted and never fetched; unresolved internal refs
  (cycles included) resolve once and are reported, never looped.
- GraphQL: introspection-disabled/refused is reported as "the API may still
  exist" — absence of introspection is never recorded as absence of an API.
- `.well-known`: the fixed set (security.txt, openid-configuration,
  assetlinks.json, change-password, nodeinfo). openid-configuration endpoint
  URLs become operations; same-root ones are sendable, off-root ones are
  declared-only (`declared-off-root`, never fetched, never endpoint rows).

## Sourcemap reconstruction (`js_analysis.reconstruct_sources`)

- Extends the Phase 14 sourcemap path extraction with bounded, traversal-safe
  reconstruction of `sourcesContent` as evidence files under
  `workdir/sourcemaps/<host>/` — no eval, no JS execution, no use of the
  content beyond storage.
- Traversal safety: `sourceRoot` and `sources` entries are joined, normalized
  and refused if they escape the store (`..`, drive letters, backslash tricks,
  null bytes) — refusals are counted (`traversal_skipped`), never written.
  A leading `/` is contained project-relative, not treated as an absolute
  filesystem path.
- Bounded: 100 files, 200 KB per file, 2 MB total; corrupt maps and index
  maps with `sections` are counted explicitly. When any anomaly exists the
  run emits a `js_sourcemap_coverage` finding and writes the full coverage
  counters into `js_analysis.txt` — corrupt or hostile maps degrade
  coverage loudly, not silently.

## Surface and verification

- Dashboard: `/projects/{name}/api-specs` (local import, consent-gated fetch,
  introspection, .well-known, operations table with completeness + template
  flags); linked from the project page.
- `tests/test_api_specs.py` (21 tests): GET/POST two entities, templates not
  sendable, defaults never stored, partial/unresolved refs, zero-network
  local import, out-of-scope refs never fetched, in-scope ref fetch + caps
  (ref_cap/ref_depth), scope-checked document fetch, GraphQL operations +
  introspection-disabled honesty, openid-configuration same-root/off-root
  split, explicit missing-file coverage, store-contained reconstruction,
  traversal refusals (sources + sourceRoot), corrupt/sections/size caps,
  evidence-only storage, and the consent-gated web surface.
