MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — agent-2 state-changing and destructive classes

Classification: **critical / high**
Reason: every class below writes persistent state, spends money, burns a
single-use value, or asks the target to fetch/execute attacker material. None
of them has a read-only oracle that proves the impact, so the scanner stops at
the safe half and the rest is a manual procedure on a disposable lab.

Scope: a lab you own, a disposable account and a canary resource. Never a real
coupon, order, payment instrument, mailbox or production bucket.

The read-only precursor already in code is named per class; this dossier covers
only the step that must not run automatically.

---

## 1. Coupon reuse and stacking

**Sub-type:** `business-logic/coupon-abuse`
**Read-only precursor:** `coupon_sqli` (injection in the coupon field only).
**What would change:** applying a coupon mutates the cart, consumes a
single-use code, or creates a discount line that survives the session.

**Why not automated:** there is no way to apply a coupon without changing the
cart, and a single-use code is burned by the first successful application. A
scanner that retries turns one test into a permanent discount or a dead code.

**Manual procedure**
1. Create a canary code that is valid exactly once and a cart with one cheap
   item; record the pre-test total and the code's redemption count.
2. Apply the code once; read the total and the redemption count. This is the
   control.
3. In a second cart, apply the same code again; then apply two different codes
   that should not combine. Read the total after each step.
4. Restore: remove the discount lines, delete the orders, and record the final
   redemption count.

**Signal:** a second successful application, a total below the sum of the
individual discounts, or a redemption count that does not match the number of
successful carts.

**False positives:** a code that is intentionally multi-use; a cart that keeps
a discount line after the code is removed; a total that includes tax or
shipping applied after the discount.

---

## 2. Payment callback signature

**Sub-type:** `business-logic/payment-manipulation`
**Read-only precursor:** `payment_link_probe` (anonymous vs session payment
link; no payment is made).
**What would change:** posting a forged callback marks an order paid, credits a
balance, or ships goods.

**Why not automated:** the only proof is a state transition on the payment
provider's side. A forged callback is a financial action even on a lab, and a
replayed real callback is worse.

**Manual procedure**
1. Use a sandbox payment provider and a canary order; record the order state
   and the provider's event id.
2. Send one callback with a modified amount, then one with a modified order id,
   then one with the signature removed. Each is a separate order in a fresh
   state.
3. Verify the order state and the provider dashboard after each attempt.
4. Restore: cancel the canary orders and reconcile the sandbox balance.

**Signal:** an order moves to paid without a matching provider event, or a
callback for amount A marks an order for amount B paid.

**False positives:** the provider's retry delivering the same event twice
(idempotency is correct); a sandbox that auto-approves; a status page that
shows "paid" from a cached read.

---

## 3. Rate-limit rotation

**Sub-type:** `business-logic/rate-limit-bypass`
**Read-only precursor:** `otp-rate-limit-check`, `login-throttle-probe`
(count a bounded number of attempts and compare the response).
**What would change:** many failed logins or OTP guesses across headers, IP
representations or sessions; the account can lock or the OTP can be consumed.

**Why not automated:** the bypass is defined by volume and rotation, and the
side effect is a locked account or a burned OTP. The existing checks measure
one window; proving rotation needs a burst the scanner must not send.

**Manual procedure**
1. Use a disposable account and a canary OTP; record the lockout policy.
2. Send `limit + 1` attempts in one window as the control. Confirm the lock.
3. Unlock, then repeat with one rotation axis at a time: `X-Forwarded-For`,
   `X-Real-IP`, a second session, a different casing of the username. Stop at
   the first axis that resets the counter.
4. Restore: unlock the account and invalidate the canary OTP.

**Signal:** the counter resets when only a client-controlled header or a second
session changes, while the control locks.

**False positives:** a WAF that blocks the burst before the app sees it; a
per-IP limit that is documented and intentional; a lockout that is global and
therefore also hides the rotation.

---

## 4. Workflow step skipping

**Sub-type:** `business-logic/workflow-step-skipping`
**Read-only precursor:** none that is safe on every app; the route map and the
authorization matrix show which later steps exist.
**What would change:** a GET to a later step can finalize an order, issue a
ticket, or mark onboarding complete in apps that act on GET; a POST definitely
does.

**Why not automated:** the proof is reaching a later state without its
prerequisite, and the later state is the side effect. Even a GET can commit in
a badly designed flow.

**Manual procedure**
1. Start a canary flow and record the state after each legitimate step.
2. Request the last step directly, with the session from step 1, without
   performing the intermediate steps. Use GET first; do not POST.
3. Read the resource state, not only the page: an order that exists, a ticket
   that is issued, a flag that is set.
4. Restore: cancel the canary order/ticket and record the state.

**Signal:** the last step returns the final state or performs the action while
the prerequisite is absent.

**False positives:** a page that renders the form but refuses the submit; a
state that was already reached in a previous test; a confirmation page that is
read-only and does not commit.

---

## 5. Remote file inclusion

**Sub-type:** `file-handling/rfi`
**Read-only precursor:** `ssrf_url_fetch` proves the target can be made to
fetch an operator URL; it does not include the fetched bytes.
**What would change:** the target fetches attacker-controlled code and executes
it in the server process.

**Why not automated:** inclusion executes code. Even a benign file read from an
operator host proves the primitive but leaves a request in the target's logs
and, on a misconfigured host, executes it.

**Manual procedure**
1. Stand up an operator-controlled HTTP server that serves a file whose only
   action is to write a canary line to a path you can read.
2. Pass its URL in the include parameter; use the parameter shape the
   application already accepts (path, page, template, lang).
3. Read the canary file. A line means inclusion executed; a request in the
   server log without a line means fetch-only.
4. Remove the canary file and stop the server.

**Signal:** the canary line appears, or the response contains the served file's
unique marker.

**False positives:** the target fetched the URL but rendered it as text; an
intermediary cache served the file; the marker came from the request log, not
from execution.

---

## 6. XSLT `document()` and extension functions

**Sub-type:** `file-handling/xslt-injection`
**Read-only precursor:** `document_render_probe` (does a field reach a renderer
as markup?) and the XXE surface checks.
**What would change:** a stylesheet reads local files or calls an extension
function; the output carries the file.

**Why not automated:** the dangerous half reads server files or executes
extension code. The read-only half (markup survives into the document) is
already measured; the file read is not.

**Manual procedure**
1. Use a lab renderer and a canary file containing a unique marker.
2. Submit a stylesheet that uses `document('file:///…/canary')` and outputs one
   node. Do not use `system-property`, `php:function` or network URLs.
3. Read the generated document for the marker.
4. Delete the canary file and the generated document.

**Signal:** the marker appears in the output; a parser error that names the
file means the read was attempted but blocked.

**False positives:** the marker is echoed from the request; the renderer
resolved a relative path inside its own sandbox; the output is cached from an
earlier run.

---

## 7. Zip slip

**Sub-type:** `file-handling/zip-slip`
**Read-only precursor:** `file-upload-probe` / `upload-canary` (an inert file
is accepted and fetched back; no archive is extracted).
**What would change:** extracting an archive writes a file outside the intended
directory, possibly over a config or a web shell.

**Why not automated:** the proof is a file written outside the extraction root.
On a shared host that can overwrite another tenant's file; even a canary path
is a write primitive.

**Manual procedure**
1. Build an archive with one entry named `../../udjat-zipslip-canary.txt` and a
   unique marker; keep every other entry benign.
2. Upload it to a lab instance whose extraction root you control; trigger the
   extraction once.
3. Check only the canary path outside the root; do not probe system paths.
4. Delete the canary file and the uploaded archive.

**Signal:** the canary file exists outside the extraction root with the marker.

**False positives:** the archive was rejected before extraction; the server
sanitized the name and wrote inside the root; the canary was already there.

---

## 8. IMDS credential retrieval

**Sub-type:** `info-disclosure/imds`
**Read-only precursor:** `ssrf_url_fetch` (a canary callback proves the fetch).
**What would change:** the target fetches cloud instance metadata and returns
credentials or a token; using them is a cloud-account action.

**Why not automated:** the first request reads a credential; the second uses
it. Neither belongs in an automatic scanner. The SSRF primitive is already
proven without touching the metadata service.

**Manual procedure**
1. On a lab instance you own, prove the fetch with an operator callback first.
2. Request only the metadata root or the instance-id path, never a credential
   path, to confirm reachability. Record the response length, not the body.
3. If a credential path must be tested, use a disposable instance role with no
   permissions and revoke it afterwards; never print the token.
4. Record the request ids and the role policy; destroy the instance.

**Signal:** a metadata response with a cloud-specific shape, or a credential
path that answers instead of timing out.

**False positives:** a proxy that returns its own error page for every host; a
WAF block that looks like a timeout; an instance-id echoed from the request.

---

## What stays out of the scanner

The following are deliberately not implemented as probes, with the verified
reason:

| Class | Reason |
|---|---|
| coupon reuse/stacking | applying a coupon is the state change; a single-use code is burned by the first success |
| payment callback forgery | marks an order paid; financial state, even in a sandbox |
| rate-limit rotation | needs a burst that can lock the account or burn the OTP |
| workflow skip | the later step is the side effect, including on GET |
| RFI | executes attacker code in the server process |
| XSLT `document()` | reads server files; extension functions execute code |
| zip slip | writes outside the extraction root |
| IMDS credentials | reads and then uses cloud credentials |

Every one of them has a read-only precursor in code, so the scanner can still
say "the surface exists" without performing the destructive step. The manual
procedure above is the only path to a confirmed impact.
