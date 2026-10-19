# Mistake: a reflected marker is not execution

**Symptom.** An injected string comes back in the response, and the operator
reports command execution or stored XSS.

**Code anchor.** `app/checks.py:check_shellshock_cgi` returns inconclusive by
design when the harmless marker appears only in the crafted response; it
never returns confirmed. `app/detection_probes.py:check_stored_markup`
requires an independent GET to contain the exact inert payload that the
baseline lacked; a marker present only in the POST response is inconclusive.

**Correct reading.** Reflection means the page echoed your input. Execution
needs an independent observation: an out-of-band callback, a persisted marker
fetched on a later request, or an isolated-copy reproduction. Stored markup
is not script execution either — say "stored markup" until a browser runs it.

**Drill question.** Was the signal observed on a *different* request than the
one that carried the payload?

**Related pack card:** `shellshock-cgi-probe`, `stored-markup-probe`.
