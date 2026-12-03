MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `object-reference-graphql` and `object-delete-idor`

Classification: **critical**
Reason: both confirmations need a second (peer) account, and the delete variant
changes real object state. The read variant exposes another tenant's data.

Category: AUTHZ
Draft/YAML: `playbooks/idor-swap.yaml` covers the read-only path/query case;
neither variant below is authored as a check.
Scope line: two disposable accounts the operator owns on an isolated lab, with
one object created by each.

## 1. What would be sent

`OWNER` and `PEER` are disposable accounts; `PEER_OBJECT` is an object created by
`PEER` whose id the operator knows; `MARKER` is a value only that object contains.

Variant A — object reference inside a GraphQL operation (HackerOne #2207248):

```bash
curl -i -sS -b owner.jar -X POST '<TARGET>/<GRAPHQL_ROUTE>' \
  -H 'Content-Type: application/json' \
  --data '{"query":"query($id:ID!){ billDetails(id:$id){ id total } }",
           "variables":{"id":"<PEER_OBJECT>"}}'
```

Variant B — ownership check missing on delete (HackerOne #3401612):

```bash
# control first: OWNER tries to delete PEER's object
curl -i -sS -b owner.jar -X POST '<TARGET>/<DELETE_ROUTE>' \
  --data 'id=<PEER_OBJECT>&parent=<OWNER_PARENT>'

# then the peer's own delete as the positive control, on a throwaway object
curl -i -sS -b peer.jar -X POST '<TARGET>/<DELETE_ROUTE>' \
  --data 'id=<THROWAWAY_PEER_OBJECT>&parent=<PEER_PARENT>'
```

Variants:

1. `graphql-read` — peer id in a GraphQL variable, owner session.
2. `rest-delete` — peer id in a form field, owner session, disposable object.

## 2. Expected result if the target is weak

- **graphql-read:** the response returns the peer object's fields (`MARKER`,
  totals, addresses) while the same query with the owner's own id returns the
  owner's object. No error and no empty node.
- **rest-delete:** the owner session receives the same success response the peer
  receives for their own object, and the peer object is gone (or its state
  changed). A `403`, `404`, or an ownership error is the healthy answer.
- A healthy GraphQL API resolves the id against the caller's tenant and returns
  `null` plus a authorization error, or refuses the operation.

## 3. Distinguishing a false positive

- A generic success page or `{"ok":true}` without the peer object in a follow-up
  read is not proof; re-read the object with the peer session.
- A public/shared object is not a finding: confirm the peer object is private
  and that the owner's own session cannot see it before the test.
- Sequential/incremental ids are not the bug by themselves; the missing
  authorization check is.
- A cache serving the owner's own object, or a resolver that silently swaps the
  id back to the caller's tenant, mimics a hit — compare the returned id and
  `MARKER`.

## 4. Limits and warnings

- Side effects: variant B deletes an object. Use a throwaway object created for
  this test only; never delete a peer's real object.
- Two disposable accounts are mandatory. Without a peer account the test is
  inconclusive, not negative.
- Request budget: 2 GraphQL reads, 3 delete calls maximum; stop on the first
  success and do not enumerate ids.
- Do not run these against production data; the lab must be isolated.

## 5. Raw evidence to keep

- Both request lines, both sessions, and the returned object ids.
- The peer object's `MARKER` presence/absence in both responses.
- For the delete variant: the pre-test object listing, the delete response, and
  the post-test listing by the peer session.
- Timestamp, target, authorization reference; redact cookies and tokens.

## 6. Reviewer sign-off (human)

- [ ] Two disposable accounts exist and the peer object is private.
- [ ] The delete target is a throwaway object, not a peer's real data.
- [ ] Healthy-vs-weak distinction is testable from one response pair.
- [ ] No auto-run path exists for either variant.

Operator notes:

```
<free text>
```
