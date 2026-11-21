MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `log-injection`

Classification: **critical**
Reason: writes attacker-controlled lines into an audit/log surface that outlives
the request; a forged entry can mislead the operator.

Category: CONFIG
Draft/YAML: not authored
Scope line: the operator's own lab instance and its own log viewer; never a
third-party logging service.

## 1. What would be sent

```bash
# baseline: a value the app is known to log (a failed lookup is enough)
curl -i -sS '<TARGET>/<LOGGED_ROUTE>?<PARAM>=udjat-baseline' \
  -H 'Cookie: <operator session>'

# probe: CRLF plus a forged trailing line, still inside the same parameter
curl -i -sS '<TARGET>/<LOGGED_ROUTE>?<PARAM>=udjat%0d%0aFORGED-ENTRY' \
  -H 'Cookie: <operator session>'
```

Variants: `%0a` alone, `%0d%0a` plus a tab-indented continuation, and an ANSI
escape (`%1b[2J`) for terminal-clearing behaviour.

## 2. Expected result if the target is weak

- The log viewer shows two lines: the real one and `FORGED-ENTRY` as its own
  record, or the forged text inside the structured field unescaped.
- A JSON log line breaks into two records, or the extra key appears at the top
  level of the parsed record.
- In a terminal tail, the escape clears or rewrites the visible line.

The signal is in the **log surface**, not in the HTTP response — the response
usually looks normal.

## 3. Distinguishing a false positive

- The response echoing the value is not evidence; only the log line counts.
- A logger that percent-encodes or JSON-escapes the value keeps one record and
  one field — that is the healthy result.
- A WAF rejecting the request means the value never reached the logger.
- Check the *operator's own* log page after each variant, and diff the number
  of records.

## 4. Limits and warnings

- Side effects: lines are appended to a real log; they must be removed or the
  lab reset afterwards, and a forged line can trip an alert.
- Never target a log that another team monitors.
- Request budget: 3 requests (baseline, CRLF probe, ANSI probe), then read the
  log once per request.
- Do not inject a line that resembles a real authentication or admin event.

## 5. Raw evidence to keep

- Both requests and their statuses.
- A screenshot or text excerpt of the log surface showing the forged line as a
  separate record, with the timestamp.
