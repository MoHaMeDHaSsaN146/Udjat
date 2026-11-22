# Configuration — round 3 (sourced)

> Sourced from public research and advisories; abstract text, real reference.
> Anything that writes a shared cache or changes a server setting is a
> **dossier** and is never auto-executed.

1. **Unkeyed forwarded host in a cached page.** The response embeds
   `X-Forwarded-Host` in an absolute link, and the header is not part of the
   cache key. Signal: two requests with different forwarded hosts return the
   same cache entry containing the injected host. Expected: every visitor is
   sent to the attacker's host. Source:
   <https://portswigger.net/web-security/web-cache-poisoning> (**dossier**: the
   first request writes the entry).

2. **Unkeyed scheme header.** `X-Forwarded-Scheme: nothttps` makes the origin
   answer with a redirect to `https://<host>/…`; the redirect is cached under
   the normal URL. Signal: the cached response is a 301 to a host the attacker
   chose. Expected: a site-wide open redirect from a static page. Source:
   <https://portswigger.net/web-security/web-cache-poisoning> (**dossier**).

3. **Parameter cloaking.** The cache treats `?a=1&a=2` as distinct, the origin
   uses only the first value; a junk parameter before the real one changes what
   is cached versus what is executed. Signal: the cached body corresponds to a
   different parameter than the URL shows. Expected: a poisoned response keyed
   to a legitimate URL. Source:
   <https://portswigger.net/research/gotta-cache-em-all> (**dossier**).

4. **Cache deception at the edge, not the origin.** A CDN rule matches a path
   prefix before percent-decoding while the backend routes after decoding.
   Signal: the same path returns a static header from the edge and private JSON
   from the origin. Expected: the private response is stored under the public
   prefix. Source: <https://portswigger.net/research/top-10-web-hacking-techniques-of-2024>

5. **CORS origin reflection with credentials.** The response echoes any
   `Origin` and sets `Access-Control-Allow-Credentials: true`. Signal: a
   request with `Origin: https://udjat-invalid.example` is reflected verbatim
   and the credentials header is present. Expected: any site can read the
   authenticated response. Source:
   <https://portswigger.net/web-security/cors>

6. **`null` origin accepted.** A sandboxed iframe or a `data:` document sends
   `Origin: null` and the server allows it. Signal: `null` is echoed in
   `Access-Control-Allow-Origin`. Expected: a sandboxed attacker page reads
   authenticated data. Source: <https://portswigger.net/web-security/cors>

7. **Report-Only policy mistaken for enforcement.** The application ships
   `Content-Security-Policy-Report-Only` and the team believes script injection
   is blocked. Signal: the enforced header is absent while the report-only one
   exists. Expected: no protection at all; violations are only reported.
   Source:
   <https://portswigger.net/web-security/cross-site-scripting/content-security-policy>

8. **Source map deployed with the bundle.** The production script still ends in
   `//# sourceMappingURL=` and the map is readable. Signal: the map JSON has
   `sources`, and often `sourcesContent`. Expected: original source and internal
   paths disclosed. Source: <https://hackerone.com/reports/2308654> and
   <https://blog.sentry.security/abusing-exposed-sourcemaps>

9. **Debug actuator left open.** A management endpoint such as `/actuator/env`
   returns the environment property list without authentication. Signal: the
   documented property-source JSON shape, not merely a 200. Expected: database
   URLs, keys and internal hostnames. Source:
   <https://portswigger.net/web-security/information-disclosure>
