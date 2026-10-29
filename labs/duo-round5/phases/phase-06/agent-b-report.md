# Phase 6 — Agent B: `cryptography` / `encoding-oracle-probe`

**Date:** 2026-10-27 · **Agent:** B · **Verdict:** **impossible on this target — two independent reasons**

## 1. What the playbook demands

`playbooks/encoding-oracle-probe.yaml` (shipped, `tier: tested`, `category: CRYPST`),
true_positive: *"Two independently generated plaintext markers each appear in the
response as their exact Base64 encoding"*. It needs a **POST endpoint + a message
parameter** that takes plaintext and returns its encoding.

## 2. What the target offers

`GET /vulnerabilities/cryptography/` -> 200, 6 878 B, **one form**:
`<form name="ecb" method='post' action="/vulnerabilities/cryptography/index.php">`
with **exactly one field, `token`**. The page body is the AES-ECB token-splicing
exercise: three captured session tokens, the JSON plaintext format
(`{"user":..,"ex":..,"level":..,"bio":..}`), and the quoted comment *"we use
aes-128-ecb throughout our application"*.

Behaviour probe (no exploitation — no splice attempted, no modified token sent):

```
POST index.php  token=zzzz...(32 chars)   -> 200, "Decryption failed"
POST plaintext=<marker> / message=<marker> / cipher=<base64(marker)>
                                          -> 200, 6 920 B, marker not reflected, base64 absent
```

The module **decrypts** a supplied ciphertext. It never encodes submitted
plaintext to Base64 and exposes no `plaintext` parameter at all.

## 3. Reason 1 — the target has no encoding oracle

The confirmation requires a plaintext->Base64 reflection; this module runs the
opposite direction (ciphertext in, verdict out). That is not a detection failure:
the observable the playbook describes does not exist here.

## 4. Reason 2 — the playbook can never be suggested, on ANY target

Independent of DVWA. `_playbook_evidence()` for `encoding-oracle-probe`:

```
encoding 1.00 prose   message 1.00 prose   authenticated 0.50 prose
module   0.50 prose   operator 0.50 prose  reviewed 0.50 prose   web 0.50 prose
```

**Zero Tier-B tokens.** `_tier_gate` admits a Tier-A-only pair only when two
*distinct* prose/seg tokens hit **different field groups**; this inventory is
seven generic English words. A route finding can never pair with it, so the
matcher cannot produce the suggestion `analyze.py` scores `cryptography` against.
The module would read `none` on any target, including one that really has an
encoding oracle.

That is a **library defect** separate from the benchmark defect. The natural
anchor is the form field the check needs (`param:`/`form-param:<field>`, both
already observed by the crawler). I did **not** add it here: it would suggest on
every page with a text field unless the field name is genuinely distinctive, and
that needs a before/after measurement on the control targets, not a one-line
edit at the end of a session.

## 5. Note on `check_encoding_oracle`

Registered and callable (`app/checks.py:3469`; `INPUTS` at `:3778` requires
`param` + `fields`). It is **operator-driven by design**: the engine refuses to
guess which field is an oracle, because guessing means submitting payloads to
arbitrary fields. Even in the ideal case "OK" here means *"the matcher surfaced
the suggestion and a human approved it"*, never *"a scan confirmed it"*. That
makes this module's ceiling different in kind from `sqli` or `xss`, and it
belongs in the DVWA report.

## 6. Cell classification

| reason | classification |
|---|---|
| target has no plaintext->Base64 oracle | **benchmark/EXPECT defect** (same shape as `csp`, `javascript`) |
| playbook has no Tier-B anchor | **library defect** — unreachable on every target |

Exit criterion met: "OK **or** impossible with evidence". Second case, with both
the HTTP evidence and the matcher-inventory evidence recorded.
