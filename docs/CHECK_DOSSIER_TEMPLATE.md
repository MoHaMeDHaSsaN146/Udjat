MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `<check-id>`

Classification: **critical**  
Reason: `<AUTHN | requires_second_confirmation | RCE/command-execution
potential | account/session state change | weapon-content denylist | ambiguous>`

Category: `<category>`  
Draft/YAML: `<path or "not authored">`  
Scope line: `<target + authorization this request is valid under>`

## 1. What would be sent

One ready-to-run command per variant. Method, path, headers and body must be
literal; no placeholders other than clearly marked values the operator must
supply.

```bash
curl -i -sS -X <METHOD> '<URL>' \
  -H '<Header: value>' \
  --data '<body>'
```

Variants:

1. `<name>` — `<what changes vs baseline>`
2. `<name>` — `<what changes vs baseline>`

## 2. Expected result if the target is weak

- Status/headers/body shape that would prove the weakness.
- The exact field, header or token that carries the signal.
- What the check would record as `confirmed`, and why.

## 3. Distinguishing a false positive

- What a healthy target returns instead.
- Guards, caches, WAFs, login redirects or generic error pages that mimic
  the signal.
- The negative control that must be sent first.

## 4. Limits and warnings

- Side effects: `<single-use token | lockout | account change | cache write |
  file created | session consumed>`.
- Use `<throwaway account | isolated lab | disposable session>`; never a real
  account or shared system.
- Cleanup: `<delete marker | rotate credential | expire session | none>`.
- Request budget: `<N>` requests; do not retry beyond it.

## 5. Raw evidence to keep

- Full request line and status.
- Response headers/body excerpt that contains the signal.
- Timestamp, target, and the authorization reference.
- Redact cookies, tokens, OTPs and passwords before saving.

## 6. Reviewer sign-off (human)

- [ ] Request matches the stated scope and budget.
- [ ] Weak-vs-false-positive distinction is testable from one response.
- [ ] Side effects and cleanup are explicit.
- [ ] No auto-run path exists for this check in code or UI.

Operator notes:

```
<free text>
```
