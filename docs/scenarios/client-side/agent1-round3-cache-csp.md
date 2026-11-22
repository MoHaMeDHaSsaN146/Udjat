# Client-side — round 3 (sourced)

> Every entry below was taken from a public source, not invented. The scenario
> text stays abstract (no product, company or domain); the source line names
> where the shape was documented. State-changing steps are marked **dossier**.

1. **Static suffix on a dynamic route.** `/account` renders the signed-in
   profile, but `/account/x.css` still routes to `/account` in the origin while
   the cache stores the response under the `.css` URL. Signal: the anonymous
   request for the suffixed URL returns the profile body and a cache status.
   Expected: private profile readable without a session. Source:
   <https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-path-mapping>

2. **Matrix-parameter delimiter.** The origin treats `;` as a path delimiter
   (`/account;x.css` -> `/account`) while the cache keeps the whole string.
   Signal: the authenticated response to the delimited URL matches the profile
   page, and the anonymous replay returns it. Expected: cache deception without
   a path segment. Source:
   <https://portswigger.net/web-security/web-cache-deception>

3. **Encoded delimiter.** The origin decodes `%3b` before routing but the cache
   does not, so `/account%3bx.css` is stored as a static file and served from
   `/account`. Signal: the encoded variant is cacheable and the decoded origin
   answer is the profile. Expected: the same disclosure through a different
   parser. Source:
   <https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-origin-server-normalization>

4. **Normalization by the cache.** The cache resolves `..%2f`, the origin does
   not, so `/assets/..%2faccount` is stored under the static prefix and routed
   to the profile. Signal: the response under the traversal form carries the
   account marker. Expected: a private page stored inside a public directory
   rule. Source:
   <https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-cache-server-normalization>

5. **Exact file-name rule.** A cache rule matches `index.html` by name; a
   request like `/account%2f%2e%2e%2findex.html` is normalized to the profile by
   the cache. Signal: the cache stores the response although the URL ends in a
   file name. Expected: the profile becomes a cached "static" object. Source:
   <https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-exact-match-cache-rules>

6. **Wildcard share-prefix cache rule.** Everything under `/share/` is cached;
   a percent-encoded traversal under that prefix reaches a session endpoint
   that returns a token. Signal: the anonymous fetch of the crafted share URL
   returns the JSON session object. Expected: account takeover from one click.
   Source: <https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html> and
   <https://portswigger.net/research/top-10-web-hacking-techniques-of-2024>

7. **CSP allowlist plus JSONP.** `script-src` trusts a host that offers a JSONP
   callback, so an injected `<script src="//trusted/jsonp?cb=alert">` executes
   under the policy. Signal: the policy lists a host with a callback endpoint
   and the injected script tag is not blocked. Expected: script execution with
   a "strict" allowlist. Source:
   <https://portswigger.net/web-security/cross-site-scripting/content-security-policy>

8. **Dangling markup under a strict CSP.** External script is blocked but image
   requests are allowed, so an unclosed attribute exfiltrates the form body to
   an image URL. Signal: the injected `<img src='//…` swallows the following
   markup and the browser requests the truncated URL. Expected: CSRF token
   theft without script execution (needs a click in the strict variant).
   Source:
   <https://portswigger.net/web-security/cross-site-scripting/content-security-policy/lab-very-strict-csp-with-dangling-markup-attack>

9. **Missing `base-uri` under a nonce policy.** Scripts require a nonce, but
   the policy omits `base-uri`, so an injected `<base href>` repoints every
   relative script URL. Signal: the CSP has a nonce and no `base-uri`
   directive. Expected: a nonce-protected page loads an attacker script.
   Source:
   <https://portswigger.net/research/evading-csp-with-dom-based-dangling-markup>

10. **DOM clobbering as a CSP bypass.** HTML injection creates a named element
    that shadows a global the page's own script reads as a script URL. Signal:
    the page reads `window.someName.src` and the injected element controls it.
    Expected: script execution even though inline script is forbidden. Source:
    <https://portswigger.net/research/bypassing-csp-via-dom-clobbering>
