MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `aspnet-cookieless-source-disclosure`

Classification: **critical**
Reason: the technique reads compiled application files (`/bin/*.dll`) and
depends on an ASP.NET path-parsing quirk; confirming it discloses source-level
material from a live server.

Category: INFO
Draft/YAML: not authored; it is a branch candidate on
`path_normalization_bypass` (same `path-join` / `path-normalization` /
`status-delta` node, new shape: a cookieless-session segment inserted into the
path).
Scope line: the operator's own ASP.NET lab (IIS + .NET Framework), never a
third-party host.

## 1. What would be sent

`APP` is the lab application path under the site root.

```bash
# 1. does the app accept cookieless sessions at all?
curl -i -sS '<TARGET>/<APP>/'

# 2. the same file the server refuses on the plain path
curl -i -sS '<TARGET>/<APP>/bin/<ASSEMBLY>.dll'

# 3. the cookieless variant of the same path
curl -i -sS '<TARGET>/<APP>/(S(x))/b/(S(x))in/<ASSEMBLY>.dll'

# 4. the 404 page, to learn whether the patch is installed
curl -i -sS '<TARGET>/<APP>/(S(x))/b/(S(x))in/<MISSING>.dll'
```

Variants:

1. `single-session` — `/(S(x))/b/(S(x))in/...`.
2. `app-prefixed` — `/<APP>/(S(x))/b/(S(x))in/...`.
3. `status-only` — request step 3 without following redirects.

## 2. Expected result if the target is weak

- Step 2 answers `404` while step 3 answers `200` with a PE/DLL body
  (`MZ` magic) or a readable assembly.
- Step 4 is the patch check: if its 404 body still shows
  `.../b/(S(x))in/...`, the server has not normalised the cookieless segment and
  the disclosure is likely reachable; if the 404 echoes `/bin/...` the fix is in
  place.
- A `200` for both step 2 and step 3 is a different misconfiguration (directory
  listing or static-file exposure), not this branch.

## 3. Distinguishing a false positive

- A WAF or custom 200 error page for step 3 is not a DLL: check the body magic
  bytes and `Content-Type`, not the status alone.
- A 302 to a login page means the session segment was accepted but the file was
  not served.
- If step 2 also returns `200`, the file is simply public; report that instead.
- Do not infer the patch state from the 404 status alone; read the body.

## 4. Limits and warnings

- Side effects: read-only, but each DLL download may be large; cap with
  `--max-filesize 2000000`.
- Only the operator's lab; compiled assemblies are the target's intellectual
  property.
- Request budget: 4 requests; no directory brute force (use the shortname
  scanner only if the operator asks for it separately).
- Do not attempt the CVE-2023-36899/36560 auth-bypass POCs here; those are
  separate, state-changing dossiers.

## 5. Raw evidence to keep

- The four request lines and statuses.
- First 32 bytes of any 200 body (hex) and the `Content-Type`.
- The 404 body excerpt showing which path shape was echoed.
- Timestamp, target, authorization reference.

## 6. Reviewer sign-off (human)

- [ ] The host is the operator's ASP.NET lab.
- [ ] The 404 page was read, not just its status.
- [ ] No auth-bypass POC was attempted.
- [ ] Downloads were capped and stored outside the repository.
- [ ] No auto-run path exists for this branch.

Operator notes:

```
<free text>
```
