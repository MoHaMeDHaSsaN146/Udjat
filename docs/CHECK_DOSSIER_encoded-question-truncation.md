MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `encoded-question-truncation`

Classification: **medium to high** (P2–P1 depending on what sits behind it)
Reason: `AUTHZ` — an encoded `?` in the path can cut off a suffix that a rewrite
rule appends, so the request reaches a file or route it was never meant to. It
cannot be proven black-box without knowing the rewrite rule, and a blind version
false-positives on every server that ignores a query string.

Category: `AUTHZ`
Draft/YAML: `not authored`
Scope line: a target you own or are explicitly authorized to test, where you
already know (or can read) that a rewrite rule appends a suffix.

## 1. What would be sent

The shape is a path that would normally receive a suffix, with the suffix cut by
an encoded question mark:

```bash
# the rule rewrites /user/<name> to /var/user/<name>/profile.yml
curl -i 'https://TARGET/user/orange%2Fsecret.yml%3F'

# the rule appends a handler flag to a .php path
curl -i 'https://TARGET/upload/1.gif%3Fooo.php'
```

The control is the same request with a literal `?` (`/user/orange%2Fsecret.yml?`)
and with no suffix at all.

## 2. Expected if the target is weak

The response contains the file the rule was not supposed to reach — a config
file, a source file, or an uploaded polyglot that executes instead of being
served as an image. The control with a literal `?` behaves differently, which is
what proves the encoded form was decoded before routing.

## 3. How to tell it apart from a false positive

Most servers ignore a query string, so "same body with and without `%3F`" is
normal and proves nothing. The finding needs a *third* observation: a path that
cannot exist returns a different result, while the `%3F` form returns the
resource. If every spelling returns the same page, there is no truncation —
there is a catch-all handler.

## 4. Limits and warnings

- Read-only GET, but it can disclose source or configuration. Treat retrieved
  content as sensitive.
- The rule has to be known or inferred; guessing produces noise.
- Do not use the `%3F` form to reach an administrative action.

## 5. Human sign-off

- [ ] the rewrite rule is known or documented
- [ ] a control path that cannot exist was tested
- [ ] retrieved content is handled as sensitive
- [ ] no administrative action was reached
