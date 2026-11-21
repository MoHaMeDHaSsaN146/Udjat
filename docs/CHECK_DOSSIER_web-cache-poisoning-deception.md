MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `web-cache-poisoning-deception`

Classification: **critical**
Reason: writes an entry into a shared cache (poisoning) or makes a private page
storable (deception); both affect other users and outlive the request.

Category: CONFIG
Draft/YAML: not authored
Scope line: an isolated lab with a sacrificial cache key; never a shared CDN or
a production cache.

## 1. What would be sent

```bash
# 1) cache key census: which headers/params change the object?
curl -i -sS '<TARGET>/<KEYED_PATH>' -H 'X-Udjat-Canary: <unique>'

# 2) poisoning candidate: an unkeyed header reflected into the cached object
curl -i -sS '<TARGET>/<KEYED_PATH>' \
  -H 'X-Forwarded-Host: <unique>.invalid' \
  -H 'X-Udjat-Canary: <same unique>'

# 3) deception candidate: a private page behind a static-looking suffix
curl -i -sS '<TARGET>/<PRIVATE_PATH>/udjat.css' \
  -H 'Cookie: <operator session>'
```

Then request each URL **without** the headers/cookie and read the same object.

## 2. Expected result if the target is weak

- Poisoning: the second, header-less request returns the reflected value from
  step 2 (`<unique>.invalid`) inside a link, a redirect or a script source, and
  the response carries `X-Cache: HIT`/`Age` or the cache's hit marker.
- Deception: the private page answered 200 for the `.css` path and the
  header-less request afterwards still returns the private content, with a
  cache hit marker and no `Cache-Control: private/no-store`.

The signal is the **same object** served to a request that never sent the
probe.

## 3. Distinguishing a false positive

- A reflected header in an uncached response is not poisoning; the read-back
  must come from the cache (hit marker or `Age > 0`).
- `Vary` on the header, or a cache that keys on the full query string, keeps
  two distinct objects — that is the healthy result.
- A WAF or an error page may echo the value; compare byte-for-byte with the
  baseline object.
- A response that is `private`/`no-store` cannot be stored; deception needs a
  storable response.

## 4. Limits and warnings

- Side effects: a poisoned object is served to every later visitor until it
  expires or is purged; a deceived object can expose another account's page.
- Use a unique canary per attempt and purge the key immediately afterwards.
- Never run this against a shared CDN or a production host; one poisoned key
  can affect real users.
- Request budget: 6 requests (census, probe, read-back per case).
- Stop after the first confirmed read-back; do not scale to other keys.

## 5. Raw evidence to keep

- The probe request with its unique header and the cached response headers.
- The header-less read-back with the cache marker and the reflected value.
- For deception, both responses and the private-field excerpt that proves the
  content is account-specific (redact values).
