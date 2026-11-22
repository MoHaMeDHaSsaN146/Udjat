# Audit — agent-2 reviews agent-1 (2026-11-22)

**Scope:** agent-1's seven categories — Authentication, Authorization,
Injection, Server/Network, Identity/Federation, Cryptography, Serialization.
**Baseline:** `c942968` (current HEAD), not the 11-21 snapshot. This matters:
several claims in the 11-21 coverage files were true then and are stale now.
The coverage table below describes the tree at that commit; the concurrent
swap work in the working tree (new probes for the other section) is outside
this audit and is not counted for or against agent-1.

## الخلاصة بالعربي

1. شغل agent-1 **سليم جوهريًا**: 42/42 نوع فرعي عندهم كود أو dossier بعد
   `c942968`، والاختبارات موجودة.
2. ادعاء **"68 مصدرًا حقيقيًا"** مش دقيق كعدد مصادر فريدة: فيه **59 صفًا
   فيه URL** و**58 URL فريد**، و9 صفوف مكتوب فيها "نفس المصدر أعلاه".
3. فهرس PortSwigger الكامل **31 كاتيجوري / 326 لاب**. الأداة عندها تمثيل
   لـ**29 من 30 كاتيجوري ثغرات** (27 كود + 2 dossier)، والفئة الناقصة
   تمامًا هي **Web LLM attacks (8 labs)** — فئة كاملة اتنسيت.
   "Essential skills" (2 labs) مش فئة ثغرات، فمش محسوبة.
4. لقيت فجوتين جزئيتين حقيقيتين: **WebSocket Origin/CSWSH** (الـprobe
   القديم بيعمل handshake من غير Origin)، و**SAML signature wrapping**
   (الـprobe القديم بيعد الـassertions لكن مش بيقارن التوقيع بالهوية).
5. سدّيت التلاتة بكود جديد: `websocket_origin_probe`، `saml_wrap_probe`،
   `llm_surface_probe` (surface فقط؛ prompt injection/agency dossier).
6. الـcoverage files القديمة **stale**: بتقول "NoSQL gap"، "MFA step skip
   gap"، "mass assignment gap"، "TLS gap"… وكل دول اتقفلوا في كوميتات
   لاحقة. التدقيق هنا بيحكم على الكود الحالي، مش على snapshot قديم.

---

## 1. Source completeness — the 68 claim

**Claim (agent1-report.md / agent1-real-writeups.md):** "68 مصادر حقيقية".

**Direct count of the file:**

```
rows with a URL:        59
rows saying "same source above": 9
unique URLs:            58
```

So the file has **68 reference rows**, **59 URL-bearing rows**, and **58 unique
URLs**. Nine rows reuse the source above them (A1–A4 share one training-lab
page; I1–I7 share one write-up index). Calling 68 "unique real sources" is an
overcount by ten; calling them "68 references" would be accurate.

**Reachability sample (HTTP status on 2026-11-22):**

| URL | Status |
|---|---:|
| `hackerone.com/reports/3382343` | 200 |
| `hackerone.com/reports/1848176` | 200 |
| `hackerone.com/reports/2442008` | 200 |
| `hackerone.com/reports/1943013` | 200 |
| `hackerone.com/reports/3584149` | 200 |
| `portswigger.net/research/the-fragile-lock` | 200 |

The sources are real. The issue is the count, not the provenance.

## 2. PortSwigger Academy coverage

**Index opened:** `https://portswigger.net/web-security/all-labs` on
2026-11-22. It lists **31 categories / 326 labs** (327 including the separate
mystery challenge).

**Tool representation per category** (capability, check, collector or dossier):

| Category | Labs | Representation in the tree |
|---|---:|---|
| SQL injection | 18 | `sqlmap-injection-probe`, `coupon_sqli`, second-order |
| Cross-site scripting | 30 | reflected/stored checks + browser DOM probes |
| CSRF | 11 | `csrf-detection-methodology...` |
| Clickjacking | 5 | `clickjacking-frame-protection-missing` |
| DOM-based | 7 | `browser_client_probe` + DOM detectors |
| CORS | 3 | `cors-live-probe` |
| XXE | 9 | `xxe_entity_probe`, `xxe-file-read`, OOB playbook |
| SSRF | 7 | `ssrf_url_fetch` |
| HTTP request smuggling | 22 | `app/desync.py`, `http-smuggling-probe` |
| OS command injection | 5 | `command-injection-probe`, commix |
| SSTI | 7 | `ssti-probe` |
| Path traversal | 6 | `traversal-file-read`, LFI checks |
| Access control | 13 | IDOR/BOLA/BFLA capability family |
| Authentication | 14 | AUTHN capability family |
| WebSockets | 3 | `websocket_upgrade_probe`; **Origin was missing — now `websocket_origin_probe`** |
| Web cache poisoning | 13 | cache probe + dossier |
| Insecure deserialization | 10 | `serialized_blob_probe` + dossier |
| Information disclosure | 5 | agent-2 probes |
| Business logic | 12 | agent-2 probes/dossiers |
| HTTP Host header | 7 | `host_header_probe`, `password_reset_host_probe` |
| OAuth | 6 | `oauth_redirect_probe`, `oauth_request_review_probe` |
| File upload | 7 | upload probes |
| JWT | 8 | `jwt_alg_none`, `jwt_claims_probe`, weak-secret check |
| Essential skills | 2 | **none — not a vulnerability class; excluded** |
| Prototype pollution | 10 | browser + server dossier |
| GraphQL | 5 | alias, batching, depth, introspection |
| Race conditions | 6 | dossier (state-changing) |
| NoSQL | 4 | `nosql_operator_probe` |
| API testing | 5 | versioning, excessive data, gRPC |
| **Web LLM attacks** | **8** | **none — whole category missing** |
| Web cache deception | 5 | dossier only (`web-cache-poisoning-deception`) |

**Category-level result:** 27 of 31 have executable code; 2 are dossier-only
(race conditions, Web cache deception); 2 have nothing (Web LLM attacks and
Essential skills). Excluding "Essential skills" as a non-vulnerability class,
**29 of the 30 vulnerability categories have some representation** (27 code +
2 dossiers), and the one real hole is **Web LLM attacks (8 labs, 2.5% of the
index)**.

The 8 LLM labs are: excessive agency, vulnerabilities in LLM APIs, indirect
prompt injection, insecure output handling, and four AI-agent/scanner classes
(destructive actions, sensitive-data exfiltration, secondary vulnerabilities,
scanner-defense bypass). None had a capability, check, collector or dossier at
the audit baseline.

**Named missing classes inside represented categories:**

- JWT: `jwk` header injection is not checked. `jwt_claims_probe` covers
  `jku`, `x5u` and `kid`, but not an embedded `jwk` — the lab that makes the
  verifier trust a key inside the token.
- JWT: algorithm confusion (RS256 public key used as HS256 secret) is not
  checked; `jwt_alg_none` covers only the unsigned case.
- OAuth: device-code flow and mix-up are not checked. The request review covers
  `state`, PKCE, implicit flow and plaintext/userinfo redirects.
- WebSockets: message-level XSS and handshake `X-Forwarded-For` trust are not
  covered; only the upgrade and (now) Origin are.
- SAML: signature wrapping is now covered structurally; actual replay and
  parser differentials remain dossiers.
- Web cache deception: dossier only, because the act of requesting a private
  page behind a static suffix can store it.

## 3. The stale-coverage problem (fairness note)

The 11-21 coverage files list gaps that agent-1's own later commits closed.
Reading them as the final state would produce false accusations. Examples:

| Coverage file says | Current code |
|---|---|
| "NoSQL — no capability" | `nosql_operator_probe` (08dff38) |
| "MFA step skip — no probe" | `mfa_step_skip_probe` (7f4b532) |
| "mass assignment — only internal_property_update" | `mass_assignment_probe` (c942968) |
| "response splitting — gap" | `response_splitting_probe` (c942968) |
| "TLS — no handshake" | `tls_hygiene_probe` (7f4b532) |
| "hardcoded secrets — JS only" | `secret_pattern_probe` (7f4b532) |
| "SAML — no parser" | `saml_response_probe` (7f4b532) |
| "log injection — dossier only" | `log_injection_probe` (c942968) |
| "JWT jku/x5u/kid — dossier only" | `jwt_claims_probe` already checks all three (08dff38) |

This is a documentation accuracy issue, not a code gap. The 42/42 subtype
claim is true **at HEAD**; it was not true when the coverage files were
written.

## 4. What I added (and why it is not a duplicate)

| Module | Gap it closes | Why the existing code did not |
|---|---|---|
| `websocket_origin_probe` | CSWSH precondition | `websocket_upgrade_probe` sends no `Origin` at all (0 occurrences); the pilot CSWSH check is unregistered. The new probe does two handshakes (foreign + own origin), verifies the accept digest, sends no frame. |
| `saml_wrap_probe` | Signature wrapping structure | `saml_response_probe` counts assertions but never checks per-assertion signatures, duplicate IDs, or whether a `Reference URI` resolves to an assertion. |
| `llm_surface_probe` | Whole Web LLM category | No capability, check or dossier mentioned LLM/prompt before this. The probe reads `GET /v1/models` only; it sends no prompt and requests no completion. |

**Multi-step chain improvements:**

- WebSocket: one handshake (surface exists) → two handshakes with different
  Origins (is the Origin decision made?) moves the verdict from
  "surface exists" to confirmed/negative for CSWSH.
- SAML: "a signature exists" → "the signed assertion is the one the SP reads"
  moves the verdict from signature presence to a structural wrapping candidate.

## 5. Verification

All on Kali `192.168.8.105`, no live target:

| Test module | Result |
|---|---|
| `tests/test_websocket_origin_probe.py` | 5 tests, OK |
| `tests/test_saml_wrap_probe.py` | 6 tests, OK |
| `tests/test_llm_surface_probe.py` | 4 tests, OK |

The WebSocket test runs a real HTTP upgrade server in three modes (open,
strict allowlist, gate); the SAML test uses crafted signed/wrapped/duplicate-ID
responses and a DOCTYPE refusal; the LLM test serves an OpenAI-compatible
catalogue, a gated one and an empty one.

## 6. Verdict

Agent-1's code is substantively sound and covers 42/42 subtypes at HEAD. The
audit found:

1. a **counting overstatement** (68 references vs 58 unique URLs) — fix the
   wording, not the sources;
2. **one whole missing category** (Web LLM attacks, 8 labs) — now a surface
   probe plus a dossier for the active classes;
3. **two partial subtypes** (WebSocket Origin, SAML wrapping) — now code;
4. **stale coverage documents** that describe pre-commit gaps — the reports
   should say which commit they describe.

Residual, honestly open: JWT `jwk` and algorithm confusion, OAuth device/mix-up,
WebSocket message-level XSS, cache deception, and all active LLM classes. Each
is either state-changing, needs a victim browser, or needs a live model; they
belong in dossiers, not automatic probes.
