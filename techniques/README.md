# Technique packs

A technique pack is YAML, not code: preconditions, a probe, an oracle with a
control, references, and a maturity tier.  The loader validates it; the runner
(`app/technique_runner.py`) consumes it.  Nothing in this directory is executed
by the loader.

## Tiers

| Tier | Requirement | Behaviour |
|---|---|---|
| `draft` | valid schema, references, one control | lab / review only; never runnable |
| `tested` | `draft` + an existing `lab_fixture` | runnable if the pack is not critical |
| `trusted` | `tested` + `false_positive_notes` | runnable if the pack is not critical |

`lab_fixture` is a path relative to the repository root.  Absolute paths and
`..` are rejected.  A pack that claims `tested` or `trusted` without an
existing fixture fails validation; a pack without a fixture cannot be
promoted by editing the tier alone.

The blueprint's "no false positive in the last 100 runs" condition is an
operational record, not a YAML field.  The loader enforces the structural
part of the ladder and does not pretend to verify run history.

## Safety

A pack is **critical** when its `safety_class` is `state_change` or its
`severity` is `critical`.  A critical pack is dossier-only by construction:
`runnable` is always false.  It may still be `tested` (it has a fixture), but
it is never executed by an agent.

`AUTHN` and `auth_attempt` packs are not dossier-only, but
`requires_second_confirmation` is true: a runner may use them only after the
separate operator confirmation, never automatically.  A `read_only` pack
must use `GET` or `HEAD`; declaring `read_only` and sending `DELETE` or
`POST` is a schema error, not a label.  `auth_attempt` may use `POST`; a
`state_change` pack may use any method but remains a dossier.

The pack itself is an expectation list, not an authorization to send
anything.

## Card vs capability: two layers, one class

A card records a technique; `app/capabilities/*.py` may already *implement* it
as a bounded probe.  The classifier reports that overlap, so a `draft` tier is
never mistaken for "nothing exists":

```bash
python -m app.techniques.classify --coverage          # cards, covered, the rest
python -m app.techniques.classify --coverage --json   # the same as data
```

The rule is a name rule, fixed and deterministic: a module covers a card when
every one of the module's tokens (after dropping `probe`, `oracle`,
`detection`, `surface`, `check`, `test`) appears in the card's tokens.  So
`cookie_prefix_probe` covers `cookie-prefix-rules`, while
`command_injection_probe` does not cover `cassandra-cql-injection`.

A card may also name its module explicitly with an optional top-level
`capability: <module_name>`.  That declaration wins over token matching, and
when the named module is absent the card is reported uncovered instead of
silently matching a different module that happens to share a word.  Leave the
field out to keep the deterministic name rule.

A match is an identity claim, not reach: the capability collector
(`app/collectors/capabilities.py`) runs only when the operator sets
`UDJAT_CAPABILITIES` and supplies a profile (`labs/<lab>/capabilities.json`).

## What the runner supports today

| Piece | Supported |
|---|---|
| probes | `http` (GET/HEAD/OPTIONS/TRACE), `matrix` (GET, or a read-only POST; each identity carries its stored session headers, `{object}` is substituted), `browser` (lab-only: one page load and one script, with the result treated as a JSON body) |
| oracles | `status_delta`, `header_delta`, `content_similarity`, `content_match`, `content_diff`, `reflection`, `error_signature`, `state_delta`, `time_delay`, `oob`, `object_existence`, `path_bypass` |
| safety | `read_only` only; AUTHN, `auth_attempt`, `state_change` and critical cards return a dossier |

`reflection` and `error_signature` need a probe mutation.  A card writes
`{marker}` inside `probe.mutate`; the runner substitutes one deterministic
nonce per (run, pack) and gives the control a different one, so the baseline
can never already contain the probe's marker.  `content_similarity` on an
HTTP probe with no mutation is skipped: comparing a page with itself cannot
differ, and promoting such a card would only manufacture a `candidate`.

`content_match` is the content-policy oracle: `pattern`/`not_pattern` are
regular expressions over the body, and `json_path` (dotted keys) with an
optional `json_contains` (any of a string/list) decides a JSON document.  One
observation without a mutation is a medium `candidate`; with a mutation the
control must not already meet the same policy.  The detail never quotes the
matched text, because a configuration card can match a value that must not
enter evidence.

`content_diff` compares the probe with an allow/observe baseline.  `change` is
one of `different`, `same`, `status_differs`, `status_same`, `token_same`,
`token_differs`, `body_same`, `body_differs` or `body_matches`; token modes
need a `token` regex and `body_matches` needs `pattern`.  `probe.variants`
may name path spellings, and `{path}` is replaced with the baseline path.  A
missing baseline is inconclusive, never a negative.

`object_existence` needs three observations (known and two absent ids) and
reports a candidate only when the known id differs from two absent ids that
agree with each other.  `path_bypass` needs a denied baseline and
`probe.variants`; a 2xx variant whose body differs from the denial page is a
candidate.

`query.{param}` takes its name from the endpoint's own query string (or the
collector's parameter table).  The runner replaces the existing query value
instead of appending `?term=&term=payload`, and a card with no discovered
name is skipped before a request.  `{callback}` in a mutation is filled from
`TargetContext.callback_url`.

`state_delta` and `time_delay` are **lab-only** in the runner: both need a
controlled baseline, and a real target with a state-changing probe is a
dossier.  `oob` needs a caller-supplied callback URL and `oob_count`; without
a listener it is skipped, never guessed.  `length_delta` still has no runner
implementation, so the classifier names it a control gap instead of promising
a run.

`sse` samples an event stream instead of waiting for a body: the transport
reads at most 4096 bytes or two seconds, and one `data:` line received without
credentials is a candidate in the coverage matrix (whether the fields are
personal is the operator's call).

Two oracles answer questions a regex cannot.  `reflection_context` classifies
where a marker landed (`executable` inside a script or an `on*` attribute,
`link` inside href/src/action, otherwise text).  `policy` runs one structural
check: `url_param_absent` (a published URL omits a parameter),
`foreign_origin` (a resource resolves to another origin) or
`json_host_suffix` (a JSON value is not the host or a parent domain).

```yaml
oracle: {type: policy, check: url_param_absent, param: state, url_marker: authorize}
oracle: {type: policy, check: foreign_origin, source: importScripts}
oracle: {type: policy, check: json_host_suffix, value_path: rp.id}
oracle: {type: reflection_context, context: executable}
```

The classifier's current measurement is 55 executable, 0 suggestion, 0
control_gap and 40 reference across 95 cards.  The last four gaps closed in
v8: `trace-method-enabled` sends TRACE (RFC 9110 lists it as safe, so
`app/scope.py` treats it as read-only), `sse-stream-disclosure` reads a
stream, `jquery-extend-pp` declares `probe.type: browser` and runs in the lab
driver through Playwright, and `business-logic-flaw` is a manual dossier
because a flow rule is decided by a step that changes state.  The four WSTG categories that had no card now do: `session-cookie-flags`
(SESS, `header_delta` on `Set-Cookie`), `stack-trace-disclosure` (ERR,
`content_match` on an engine frame), `username-enumeration` (IDENT, a known
name versus the plain form), and `tls-weak-configuration` (CRYPST, a manual
dossier because TLS is decided before HTTP).  A card whose
`safety_class` is `auth_attempt` is a dossier by definition: the runner asks
for approval on every host.  A matrix probe accepts only `status_delta` and
`content_similarity`; any other oracle is skipped rather than borrowed from
the content path.  A browser probe needs `context.lab` and a browser
transport; without either it is skipped before a page is loaded.

## Validation

```bash
python -m unittest tests.test_techniques -v
```

`load_packs()` returns the valid packs plus per-file errors.  `strict=True`
raises on the first scan if any file is invalid; duplicate ids are errors, not
silent overwrites.
