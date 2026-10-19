# Training-lab debriefs

Revision pin: `b90ace3` (2026-10-19).

Prose only, keyed by fixture id. Nothing here changes the thresholds digest;
wording edits never churn the baseline.

## session-fixation-vulnerable

The pre-login identifier is preserved across a successful login. Say which
cookie was compared, why “same value after login” is the signal, and what a
rotated identifier in the secure twin proves. If the session was dead, name
the baseline failure instead of calling it not_found.

## session-fixation-secure

A fresh identifier is the control. The lesson is not “no bug”; it is that
the pair makes the vulnerable observation meaningful. Explain why a single
run without the twin is weaker evidence.

## oauth-open-redirect-vulnerable

The redirect_uri is echoed into Location. Debrief the difference between
“the server redirected” and “the server redirected to an operator-chosen
foreign origin”. Name the reserved example host.

## oauth-open-redirect-secure

The allow-list rejects the tampered variants. Explain why a 400 is the
expected secure signal and why a 302 to the original client callback would
also be acceptable.

## auth-boundary-word-boundaries

`/oauthx` is not a login page; `/oauth/login` contains a login token.
Debrief the word-boundary rule and one real-world page that would fool a
substring matcher.

## reflection-param-miner

The miner found the exact parameter set. Over-reflection would be a false
positive. Explain the difference between “the value appeared” and “this
parameter is reflected by the application”.

## graphql-introspection-vulnerable / graphql-introspection-secure

Vulnerable answers introspection; secure disables it. Debrief why an
introspection response is a configuration finding, not proof of a data
breach, and why the secure twin stays silent.

## tech-fingerprint-vulnerable / tech-fingerprint-bare-unknown

Banner + body signature versus a deliberately bare mode. Debrief fail-closed
`applies_to`: unknown technology suppresses targeted playbooks rather than
guessing.

## waf-header-vulnerable / waf-bare-none-detected

A header heuristic, not wafw00f. Debrief what the header can and cannot
prove, and why a missing header is reported as “no WAF detected” rather than
“no WAF exists”.

## budget-csrf-403-vs-rate-limit-vs-waf

Three signals that look similar. CSRF 403 is not a WAF block, 429 is rate
limiting, and a natural block page is a WAF signal. Explain the cost of
mistaking one for another.

## matcher-graphql-suggestion

The expected proposal is present and forbidden proposals are absent.
Debrief the reason string as a reading exercise: it names the matched
trigger, not a vulnerability.

## exclude-suppression-and-control

Suppression with a control twin. Debrief why an excluded suggestion is a
safety behavior, and what would make the control a false negative.

## dbms-two-services-one-host / dbms-family-conflict

Pins are per service; a conflict falls back safely. Debrief why one host
with two DBMS services must not share a pin, and what “conflict” means for
probe selection.

## http-methods-xst

OPTIONS enumerates methods; TRACE is the interesting one. Debrief why TRACE
alone is low-impact and what combination would raise severity.

## perf-10k-matcher-ceiling

A same-host ceiling, not a CI model. Debrief what the number proves (no
quadratic blow-up at 10k) and what it does not prove (production latency).

## otp-rate-limit-crossref / authz-matrix-crossref

Covered elsewhere. Debrief where the real fixture lives and why a crossref
is not a duplicate table.

## Declared external fixtures

`sqlmap`, `dalfox`, `command-injection`, `shellshock`, `smuggling`, `jwt`,
`heartbleed`. Debrief lane discipline: skipped means not run, and a report
may not claim live coverage without the documented acceptance evidence.
