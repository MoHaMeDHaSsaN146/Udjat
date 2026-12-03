MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `nul-byte-sql-truncation`

Classification: **critical**
Reason: the probe targets a SQL injection path and its goal is to make the
database parse attacker-controlled syntax; confirming it means a query ran with
modified structure.

Category: INPVAL
Draft/YAML: not authored. `scope.normalized_path` deliberately refuses encoded
`%00`, so no existing detector can send this; the refusal is by design, not a
bug to work around.
Scope line: an isolated lab instance running PHP with `pdo_firebird` and a
throwaway database, on a host the operator owns.

## 1. What would be sent

`PARAM` is the quoted parameter the application passes through `PDO::quote()`
before `PDO::prepare()`. The payload is a NUL byte followed by SQL syntax; the
rest of the query must be the operator's own lab query shape.

```bash
# baseline: a normal value that returns a row
curl -i -sS '<TARGET>/<ROUTE>?<PARAM>=alice'

# probe: NUL byte terminates the literal during the driver's re-parse
curl -i -sS --path-as-is \
  '<TARGET>/<ROUTE>?<PARAM>=a%00%27%20OR%201=1--%20'
```

Variants:

1. `boolean-or` — `%00' OR 1=1-- ` changes the row count.
2. `time` — `%00' AND SLEEP(2)-- ` only if the backend supports it; skip on
   Firebird.

## 2. Expected result if the target is weak

- The probe returns rows the baseline did not (boolean) or the same row set with
  a measurable extra delay (time), while the baseline is stable.
- A database error that quotes the reconstructed statement is weaker evidence:
  it shows the quote boundary collapsed, but not that the injected syntax ran.
- The vulnerable pattern is `PDO::quote()` output passed into
  `PDO::prepare()`; native prepares with bound parameters never rebuild the SQL
  string and are not affected.

## 3. Distinguishing a false positive

- A validation error mentioning `\0` means the input was rejected — not a
  finding.
- A row-count change with no NUL byte in the request is a different bug; keep
  the baseline and probe differ only by the payload.
- Caches, WAF normalisation and URL decoding layers can strip `%00`; verify the
  byte reached the driver by testing the operator's own lab code path first.
- Generic 500s on both baseline and probe prove nothing.

## 4. Limits and warnings

- Side effects: a successful boolean payload only reads; the time variant adds
  load. Never send `UPDATE`/`DELETE` payloads.
- Use the operator's isolated Firebird lab and a disposable table; do not point
  this at a shared database.
- Request budget: 1 baseline + 2 probes; stop on the first confirmed difference.
- Do not change `scope.normalized_path` to make a scanner send this; the bypass
  is an operator decision, not an agent one.

## 5. Raw evidence to keep

- Both request lines (with the NUL byte shown as `%00`).
- Both response bodies' row counts, or the timing series for the time variant.
- The application's PHP version and `pdo_firebird` version (CVE-2025-14179 is
  fixed in later releases).
- Timestamp, target, authorization reference; redact cookies and tokens.

## 6. Reviewer sign-off (human)

- [ ] The lab really uses `PDO::quote()` then `PDO::prepare()`.
- [ ] The baseline and probe differ only by the payload.
- [ ] No state-changing SQL is sent.
- [ ] The scope-file `%00` refusal was not modified.
- [ ] No auto-run path exists for this check.

Operator notes:

```
<free text>
```
