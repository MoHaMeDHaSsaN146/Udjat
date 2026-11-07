MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `sqlmap-injection-probe` (JSON login)

Classification: **critical**  
Reason: `requires_second_confirmation` (SQLi probe can create an authenticated session; detection-only, no extraction)

Category: `INPVAL`  
Draft/YAML: `playbooks/sqlmap-injection-probe.yaml`  
Scope line: `juice-live-20261105` scope is `http://192.168.1.2:3000`; operator-authorized local Juice Shop lab only.

Context: scan 2 (`partial`, 2026-11-05T22:21:56Z–22:27:58Z) did not auto-discover this endpoint because the target's `frontend/dist/frontend/main.js` is a 25-byte placeholder. The endpoint was confirmed separately to return 401 for an invalid login. This dossier does not claim the endpoint is injectable.

## 1. What would be sent

Run the negative control first, then the true/false pair. Do not use a real account.

Baseline (negative control):

```bash
curl -i -sS --max-time 10 -X POST 'http://192.168.1.2:3000/rest/user/login' \
  -H 'Content-Type: application/json' \
  --data-raw '{"email":"udjat-baseline@example.invalid","password":"not-a-real-password"}'
```

Variant 1 — boolean-true probe:

```bash
curl -i -sS --max-time 10 -X POST 'http://192.168.1.2:3000/rest/user/login' \
  -H 'Content-Type: application/json' \
  --data-raw '{"email":"'"'"' OR 1=1--","password":"x"}'
```

Variant 2 — boolean-false probe:

```bash
curl -i -sS --max-time 10 -X POST 'http://192.168.1.2:3000/rest/user/login' \
  -H 'Content-Type: application/json' \
  --data-raw '{"email":"'"'"' AND 1=2--","password":"x"}'
```

If this is run through Udjat's check runner after human review, the equivalent inputs are: `url=http://192.168.1.2:3000/rest/user/login`, `param=email`, `data={"email":"...","password":"..."}`, `method=POST`, `content_type=application/json`, `confirm=on`, `level=1`, `risk=1`. This dossier itself is the only prepared path; no match was auto-approved and no check was executed by the agent.

## 2. Expected result if the target is weak

- Baseline: `401 Unauthorized` with `Invalid email or password.` and no authentication token.
- Variant 1: a repeatable `2xx` JSON response containing an authentication token (for example `authentication.token`) while Variant 2 remains `401`.
- The signal is the status/body differential between the true and false controls, not merely an error page.
- If confirmed, record only the status, response shape and a redacted excerpt. Never save or use the returned token.

## 3. Distinguishing a false positive

- A healthy/parameterized target returns `401` for all three requests; the true and false controls do not differ.
- A WAF or generic error page may return `403`, `429`, or an HTML page for both controls; that is not injection evidence.
- A `200` from the baseline, or a `200` page without the authentication-token field, is not proof.
- Login rate-limiting/lockout can change status independently of SQL semantics; stop instead of retrying.
- Require the false control to differ from the true control and the baseline; one anomalous response is inconclusive.

## 4. Limits and warnings

- Side effects: a successful true probe can create an authenticated session and issue a token; no user, password, role or persistent account change is intended.
- Use an isolated lab/target only, with a throwaway invalid identity; never a real account.
- Request budget: **3 requests total** (baseline + true + false). Do not retry or expand payloads after a negative or ambiguous result.
- Do not extract rows, enumerate users, save tokens, or reuse any returned session.
- Cleanup: discard the session token immediately; do not write it to the project DB, terminal transcript, or report.
- If the response is inconclusive, record it as such and stop.

## 5. Raw evidence to keep

- Full request line, status and relevant response headers for each variant.
- Response-body excerpt containing the status/token-shape signal, with token, cookie and password values redacted.
- UTC timestamp, target, project name and operator authorization reference.
- The three-request count and confirmation that no follow-up extraction was performed.

## 6. Reviewer sign-off (human)

- [ ] Request matches the stated scope and budget.
- [ ] Weak-vs-false-positive distinction is testable from one response pair.
- [ ] Side effects and cleanup are explicit.
- [ ] No auto-run path exists for this check in code or UI.

Operator notes:

```
<free text>
```
