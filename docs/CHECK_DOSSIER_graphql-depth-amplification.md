MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `graphql-depth-amplification`

Classification: **critical**
Reason: the family is a denial-of-service primitive; the load is the finding.

Category: INFO
Draft/YAML: not authored
Scope line: a lab GraphQL service you own, with a query-cost limit you can
observe; never a shared or third-party endpoint.

## 1. What would be sent

Two shapes, each sent **once**, with the smallest count that can show a cost
curve. The list connection must be small (a page size of 1) so the total work is
bounded by the nesting, not by the data.

```bash
# baseline: one level, one item
curl -i -sS -X POST '<TARGET>/<GRAPHQL_ROUTE>' \
  -H 'Content-Type: application/json' \
  --data '{"query":"{ items(first:1) { id } }"}'

# depth: the same field nested one more level, still one item per level
curl -i -sS -X POST '<TARGET>/<GRAPHQL_ROUTE>' \
  -H 'Content-Type: application/json' \
  --data '{"query":"{ items(first:1) { id children(first:1) { id children(first:1) { id } } } }"}'

# fragments: the same selection repeated through named fragments
curl -i -sS -X POST '<TARGET>/<GRAPHQL_ROUTE>' \
  -H 'Content-Type: application/json' \
  --data '{"query":"fragment F on Item { id } query { items(first:1) { ...F } }"}'
```

Do not increase the depth or the page size between requests. The three requests
are the whole test; a cost curve is inferred from them, not searched for.

## 2. Expected result if the target is weak

- All three answer 200 with data, and the elapsed time or the response size grows
  with the depth while the returned item count stays at one — the server
  evaluates the nested resolvers per level with no depth or cost ceiling.
- A `complexity`/`cost` error, or a 400 naming a maximum depth, is a healthy
  answer: the service has a limit.
- The amplified response being larger is **not** the finding on its own; the
  finding is unbounded evaluation, shown by a limit that never triggers.

## 3. Distinguishing a false positive

- Latency from a cold cache or a JIT warm-up explains one slow response; repeat
  the baseline after the depth query and compare the pair, not a single number.
- A resolver that returns the same object at every level (no fan-out) is cheap
  even at depth; check the response shape, not just the time.
- A gateway that rejects the query with 200 and an `errors` array is enforcing a
  rule; read the error message before calling it acceptance.
- Paging limits can mask depth cost; keep `first:1` in every level and say so in
  the report.

## 4. Limits and warnings

- Three requests total. Never raise the depth, never fan out a list, never run a
  loop: that is the attack, not the check.
- Stop if the service's latency crosses a threshold you set beforehand, or if
  any response is a 5xx.
- Use a lab instance with a request budget; a shared service may rate-limit or
  alert.
- Record the exact query text so the numbers are reproducible without guessing.

## 5. Raw evidence to keep

- The three queries, their statuses, elapsed times and response sizes.
- Whether the response carried a cost/depth error, and its text.
- The baseline repeated after the depth query, to separate warm-up from cost.
- The service's declared limit, if its documentation or an error names one.
