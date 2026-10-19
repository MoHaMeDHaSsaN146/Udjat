# Example outcome — not_found (synthetic, redacted)

Reserved example hosts. The negative twin of `example-confirmed.md`.

## SSTI (`ssti-probe`)

- Baseline marker `UdjatProbe7` was not reflected.
- Result: `not_found` after the baseline, because the input is not rendered
  into the response at all. No probe was sent.
- Why it counts as negative: this is not “template engine absent”; it is
  “this parameter cannot be tested by this method”.

## SQL injection (`sqlmap-injection-probe`)

- First pass: no injectable parameter.
- Full-suite retry: same negative.
- Result: `not_found`; both passes negative.
- If the tool had been missing or refused, the correct result would be an
  environment `error`, not this negative.

## Reflected XSS (`dalfox-xss-probe`)

- The parameter was reflected only inside a safely encoded attribute.
- Tool output: no verified marker.
- Result: `not_found`; a weak marker alone is not confirmation.

## Command injection (`command-injection-probe`)

- Baseline value present and stable.
- commix: parameter not injectable.
- Bounded fallback (if used): control clean, no split markers printed.
- Result: `not_found`; unsupported syntax would instead be `inconclusive`.

## HTTP request smuggling (`http-smuggling-probe`)

- One variant produced a timeout; the second variant showed no desync.
- Result: `not_found`. A single timeout is not a desync, and a CDN may
  normalize the request.

## Debrief prompts

1. Which negative was a real test and which was a precondition failure?
2. Did any output contain the word “injectable” without naming your
   parameter and payload class?
3. Which result would have changed to `error` if the environment refused
   the tool?
