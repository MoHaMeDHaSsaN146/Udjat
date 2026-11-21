# Cloud metadata (IMDS) exploitation

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. الخطوة الأولى
> (SSRF) هي المفحوصة آليًا؛ ما بعدها dossier — ممنوع استخدام أي credential.

1. **SSRF reaches `169.254.169.254`.** The fetch returns instance metadata. Signal: a metadata document in the response. Expected: the first step of a credential path.
2. **Metadata reachable with no token (v1).** Signal: a 200 on `/latest/meta-data/`. Expected: host identity and role name.
3. **Metadata requires a token (v2).** `PUT /latest/api/token` with a TTL header returns a token. Signal: a token body. Expected: the same data with one more step.
4. **Token TTL too long.** The token lasts hours. Signal: `X-<provider>-metadata-token-ttl-seconds: 21600` accepted. Expected: a longer window for the attacker.
5. **IMDSv2 not enforced.** v1 still answers. Signal: a plain GET returns data. Expected: the weaker path stays open.
6. **`/latest/meta-data/iam/info`.** Signal: the instance profile ARN. Expected: the role name for the next request.
7. **`/latest/meta-data/iam/security-credentials/<role>`.** Signal: temporary credentials. Expected: cloud API access. **Dossier — never executed.**
8. **`/latest/user-data`.** Signal: bootstrap scripts with secrets. Expected: credentials in plaintext.
9. **`/latest/meta-data/identity-credentials/`.** Signal: an identity document. Expected: the same.
10. **Cloud metadata that demands a flavour header (`Metadata-Flavor: <flavour>`).** Signal: a project id. Expected: service account tokens via `/token`.
11. **the provider's legacy path without the flavour header.** Signal: a 200 without the header. Expected: the weaker path.
12. **Metadata that demands `Metadata: true`.** Signal: instance info. Expected: managed identity tokens.
13. **the provider's identity-token endpoint.** Signal: an access token. Expected: resource access. **Dossier.**
14. **A smaller provider's metadata service.** Signal: `user-data` and droplet id. Expected: the same.
15. **A regional provider's metadata service.** Signal: instance info. Expected: the same.
16. **Kubernetes service account token.** `/var/run/secrets/kubernetes.io/serviceaccount/token`. Signal: a JWT. Expected: API access. **Dossier.**
17. **Kubernetes API through SSRF.** `https://kubernetes.default.svc`. Signal: API versions. Expected: pod/secret access.
18. **Docker socket through SSRF.** A unix socket exposed via a proxy. Signal: a container list. Expected: host takeover.
19. **Metadata through a redirect.** The allowlisted host 302s to the metadata IP. Signal: the fetch follows. Expected: SSRF with an allowlist bypass.
20. **Metadata through DNS.** A hostname resolving to `169.254.169.254`. Signal: the fetch lands on metadata. Expected: the same.
21. **Metadata through decimal IP.** `http://2852039166/`. Signal: the fetch works. Expected: filter bypass.
22. **Metadata through IPv6.** `http://[fd00:ec2::254]/`. Signal: the fetch works. Expected: the same.
23. **Metadata in a PDF renderer.** A remote image URL pointing at metadata. Signal: the content appears. Expected: blind read.
24. **Metadata in an XSLT `document()`.** Signal: the document is read. Expected: blind read.
25. **Metadata in a webhook URL.** A configured webhook points at metadata. Signal: the request is made. Expected: the same.
26. **Metadata with a Host header trick.** The proxy routes by Host. Signal: the request reaches the metadata service. Expected: the same.
27. **Egress allowed to link-local.** Signal: a direct connection from the app host. Expected: reachable without SSRF.
28. **IMDS response cached.** A shared cache stores the metadata. Signal: a second request gets it from cache. Expected: broader exposure.
29. **Metadata reachable from a serverless function.** Signal: env vars with role credentials. Expected: the same via `/proc/self/environ`.
30. **Negative control.** Egress to link-local blocked, IMDSv2 enforced with a 1-second TTL, hop limit 1. Signal: the fetch fails. Expected: no finding.
