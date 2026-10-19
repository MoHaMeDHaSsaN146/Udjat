# Mistake: a 200 is not access

**Symptom.** The operator sees HTTP 200 on a protected page and writes
"authorization bypass" or "stale session still valid".

**Code anchor.** `app/detection_probes.py:check_role_page` returns confirmed
only when the anonymous control lacks the protected marker *and* the
privileged session has it *and* the restricted session still sees it. It
returns inconclusive when the marker is absent from a 200. The same pattern
is in `app/checks.py:check_session_invalidation` (anonymous-negative control,
private marker) and `app/detection_probes.py:check_login_throttle` (a 200
without the failure marker is not a rejected login).

**Correct reading.** A 200 proves the server answered, nothing more. The
finding is the presence of the private marker (or the exact authenticated
body), established against a negative control. A 200 without the marker is
inconclusive; a 200 that is a login or error page is noise.

**Drill question.** Which control proved the page was protected before you
looked at the privileged response?

**Related pack card:** `role-page-access-probe`,
`session-invalidation-replay`.
