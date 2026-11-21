# Cloud storage / bucket exposure

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Public list on a bucket root.** Signal: XML `ListBucketResult` with keys. Signal: object names. Expected: mass download.
2. **Public read, private list.** Objects readable if the name is known. Signal: a guessed key returns 200. Expected: exposure through name guessing.
3. **Public write.** `PUT` to an object succeeds. Signal: a 200 on upload. Expected: content injection and hosting.
4. **Public delete.** `DELETE` succeeds. Signal: 204. Expected: data loss.
5. **ACL public-read on uploads.** Every uploaded object is world-readable. Signal: a new object readable anonymously. Expected: user files exposed.
6. **Predictable object keys.** `uploads/<userid>/<timestamp>.jpg`. Signal: sequential keys. Expected: enumeration.
7. **Bucket name in the JS bundle.** Signal: the bucket URL in the source. Expected: a direct target.
8. **Bucket name in a DNS CNAME.** Signal: a CNAME to a storage host. Expected: the bucket behind a subdomain.
9. **Static site bucket with directory listing.** Signal: an index of the build. Expected: source maps and config.
10. **Backup bucket public.** Signal: `.sql`/`.zip` keys. Expected: full data.
11. **Log bucket public.** Signal: log objects. Expected: tokens and IPs.
12. **Bucket with versioning public.** Signal: old versions readable. Expected: deleted secrets.
13. **Bucket policy allows a wildcard principal.** Signal: `Principal: "*"`. Expected: anonymous access.
14. **Signed URL with a long expiry.** Signal: `X-Amz-Expires=604800`. Expected: a week of access.
15. **Signed URL not bound to an IP.** Signal: usable from anywhere. Expected: link sharing.
16. **Signed URL reusable after logout.** Signal: still valid. Expected: access after revocation.
17. **Signed URL with a weak secret.** Signal: a short signature. Expected: forgery (rare; verify).
18. **Bucket takeover.** The bucket name is free. Signal: `NoSuchBucket`. Expected: claim it and serve content.
19. **Cross-tenant bucket.** A shared bucket with per-tenant prefixes but no policy. Signal: another prefix readable. Expected: cross-tenant exposure.
20. **Bucket listing through a CDN.** The CDN passes `?list-type=2` to the origin. Signal: XML through the CDN. Expected: listing on a trusted host.
21. **Error message with the bucket name.** Signal: `NoSuchBucket: <name>`. Expected: target discovery.
22. **CORS on the bucket.** `AllowedOrigin: *` with credentials. Signal: the CORS config. Expected: cross-origin reads.
23. **Object metadata leak.** `x-amz-meta-*` with internal data. Signal: custom metadata in `HEAD`. Expected: internals.
24. **Public bucket used for uploads.** Users upload directly. Signal: anonymous `PUT`. Expected: malware hosting on a trusted domain.
25. **Negative control.** List denied, objects private, signed URLs short-lived and bound. Signal: 403 with no keys. Expected: no finding.
