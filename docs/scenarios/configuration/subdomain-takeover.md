# Subdomain takeover

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Dangling CNAME to a deprovisioned host.** The DNS record points at a service name nobody owns. Signal: the target answers a "no such app" page. Expected: anyone registers the name and serves content on the subdomain.
2. **Dangling A record to a released IP.** Signal: the IP answers with a default page of a cloud provider. Expected: claim the IP, serve content.
3. **Cloud bucket alias.** `bucket.s3.example` CNAME where the bucket was deleted. Signal: `NoSuchBucket` in the response. Expected: create the bucket with the same name.
4. **Static-site host CNAME.** The repo was deleted but the CNAME remains. Signal: a 404 from Pages with the repo name. Expected: create a repo with that name.
5. **Heroku app name.** Signal: "No such app" page. Expected: register the name.
6. **Netlify/ Vercel site.** Signal: "Not found" with the provider's branding. Expected: claim the site name.
7. **Cloud storage website endpoint.** Signal: an error page naming the storage account. Expected: recreate the account.
8. **Hosted storefront domain.** Signal: "Sorry, this shop is currently unavailable". Expected: create a store with that handle.
9. **Fastly/CloudFront alias.** Signal: an error from the edge naming the distribution. Expected: claim the distribution name.
10. **Dangling NS delegation.** The zone delegates to nameservers that no longer exist. Signal: `NS` records pointing at unregistered hosts. Expected: take the whole zone.
11. **Dangling MX.** Mail goes to a released host. Signal: MX pointing at an unowned domain. Expected: intercept password resets by email.
12. **Dangling TXT for verification.** A verification TXT remains after the service was removed. Signal: the TXT value references an unowned service. Expected: re-verify a new account for the same domain.
13. **Wildcard CNAME.** `*.app.example` points at a shared service. Signal: random subdomains resolve to the provider's error page. Expected: any name can be claimed.
14. **Takeover with cookies.** The parent domain sets cookies for `*.example`. Signal: the subdomain is in the cookie scope. Expected: session fixation across subdomains.
15. **Takeover with CORS trust.** The API trusts `*.example` origins. Signal: the dangling subdomain is in the allowlist. Expected: cross-origin reads from attacker content.
16. **Takeover with OAuth redirect.** The redirect URI allowlist includes the subdomain. Signal: a wildcard or exact match on the dangling host. Expected: code interception.
17. **Takeover with email SPF.** SPF includes the dangling host. Signal: `include:` pointing at an unowned domain. Expected: spoofed mail that passes SPF.
18. **Takeover with a CDN origin.** The CDN pulls from the dangling host. Signal: the origin hostname. Expected: serve content through the trusted CDN.
19. **Takeover after a migration.** Old hosting CNAME left behind. Signal: the old provider's placeholder page. Expected: claim and impersonate.
20. **Takeover of a status page.** `status.example` on a third-party service that was cancelled. Signal: the provider's "page not found". Expected: fake incident notices.
21. **Takeover of a docs subdomain.** `docs.example` on a wiki service. Signal: the service's 404. Expected: phishing with a trusted host.
22. **Takeover of a marketing landing page.** Signal: the builder's placeholder. Expected: brand abuse.
23. **Takeover of an API subdomain.** Signal: the provider's default JSON error. Expected: intercept API traffic if clients still point there.
24. **Takeover with TLS.** The certificate covers the wildcard. Signal: a valid cert still served by the provider. Expected: a trusted HTTPS page on the subdomain.
25. **Negative control.** Every CNAME resolves to a live, owned service, and unknown subdomains return NXDOMAIN. Signal: no placeholder pages. Expected: no finding.
