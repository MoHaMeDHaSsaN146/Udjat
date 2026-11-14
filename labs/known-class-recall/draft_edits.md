# Draft edits for the evidence-tier audit (step 2)

Policy: no draft deleted; drafts_* changed only to add a missing structural
trigger where the source write-up/CVE describes one, or to mark the draft
`confidence: low` + `needs_structural_signal: true` when the source genuinely
carries none.

## Structural signal added (4)

| draft | change | source basis |
|---|---|---|
| `opencode2-api-mass-assignment` | trigger.context now names the JSON field `"chosen_discount"` (quoted identifier → `param:` Tier B) | PortSwigger mass-assignment lab: GET /api/checkout returns the hidden `chosen_discount` field |
| `opencode3-graphql-introspection` | trigger.context now names the response key `"queryType"`/`"__schema"` | PortSwigger GraphQL: introspection query returns `queryType` |
| `opencode3-jwt-none-alg` | trigger.context now names the JWT header field `"alg"` set to `"none"` | PortSwigger JWT: unsigned token with `alg: none` reaches the account page |
| `opencode2-api-doc-exposure` | trigger.context now names the `"openapi"`/`"swagger"` version key | PortSwigger API-documentation lab: exposed OpenAPI/Swagger document |

## Marked `needs_structural_signal: true` (9)

All nine already had `confidence: low`. Their sources describe a *behavioural
or absence* observable (differential response, entity expansion, arithmetic
evaluation, header absence), not a target-side structural unit the matcher
can key on; they remain valid drafts for check execution.

`nosql-injection-category-detection`,
`opencode2-info-debug-page`,
`opencode3-ldap-error-differential`,
`opencode3-reflected-xss-marker`,
`opencode3-sqli-boolean-differential`,
`opencode3-ssti-arithmetic`,
`opencode3-xxe-internal-entity`,
`username-enumeration-different-responses`,
`verbose-error-information-disclosure`

## Post-edit audit

```
drafts without Tier B: 9   (exactly the 9 marked above)
mismatch (no Tier B but unmarked): []
marked but has Tier B: []
valid playbooks: 133, invalid: []
```
