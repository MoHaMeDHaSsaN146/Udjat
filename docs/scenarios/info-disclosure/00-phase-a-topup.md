# Phase A — info-disclosure top-ups

## cloud-storage (26-40)

26. **Public bucket with versioning.** Signal: old versions readable. Expected: deleted secrets.
27. **Bucket policy with a wildcard principal.** Signal: `Principal: "*"`. Expected: anonymous access.
28. **Signed URL with a week-long expiry.** Signal: `X-Amz-Expires=604800`. Expected: a week of access.
29. **Signed URL not bound to an IP.** Signal: usable anywhere. Expected: link sharing.
30. **Signed URL valid after logout.** Signal: still works. Expected: access after revocation.
31. **Bucket takeover (name free).** Signal: `NoSuchBucket`. Expected: claim and serve.
32. **Cross-tenant bucket with prefixes.** Signal: another prefix readable. Expected: cross-tenant exposure.
33. **Listing through a CDN with `?list-type=2`.** Signal: XML through the edge. Expected: listing on a trusted host.
34. **Error message naming the bucket.** Signal: `NoSuchBucket: <name>`. Expected: target discovery.
35. **Bucket CORS with `*` and credentials.** Signal: the CORS config. Expected: cross-origin reads.
36. **Object metadata leak (`x-amz-meta-*`).** Signal: custom metadata. Expected: internals.
37. **Public write to an uploads bucket.** Signal: anonymous PUT. Expected: malware hosting.
38. **Bucket with a static site and source maps.** Signal: `.map` files. Expected: front-end source.
39. **Log bucket public.** Signal: log objects. Expected: tokens and IPs.
40. **Negative control.** List denied, objects private, signed URLs short and bound. Signal: 403 with no keys. Expected: no finding.

## imds (31-40)

31. **Cloud metadata that demands a flavour header (`Metadata-Flavor: <flavour>`).** Signal: a project id. Expected: service-account token path — dossier.
32. **the provider's legacy path without the flavour header without the header.** Signal: a 200. Expected: the weaker path.
33. **Metadata that demands `Metadata: true`.** Signal: instance info. Expected: managed-identity tokens — dossier.
34. **A smaller provider's metadata service.** Signal: droplet id and user-data. Expected: the same.
35. **A regional provider's metadata service.** Signal: instance info. Expected: the same.
36. **Kubernetes service-account token file.** Signal: a JWT. Expected: API access — dossier.
37. **Kubernetes API through SSRF.** Signal: API versions. Expected: pod/secret access — dossier.
38. **Docker socket through SSRF.** Signal: a container list. Expected: host takeover — dossier.
39. **Metadata reachable from a serverless function.** Signal: role credentials in env. Expected: the same via `/proc/self/environ`.
40. **Negative control.** Link-local egress blocked, IMDSv2 with a 1s TTL, hop limit 1. Signal: the fetch fails. Expected: no finding.

## metadata-exif (26-40)

26. **PDF author and producer.** Signal: `/Author`, `/Producer`. Expected: identity and tooling.
27. **PDF internal paths.** Signal: `C:\Users\...`. Expected: usernames and structure.
28. **PDF embedded files.** Signal: `/EmbeddedFiles`. Expected: hidden attachments.
29. **PDF annotations.** Signal: comments not visible when printed. Expected: leaked notes.
30. **Office author and last-modified-by.** Signal: `dc:creator`. Expected: internal usernames.
31. **Office tracked changes.** Signal: revision history. Expected: removed content.
32. **Office template path (UNC).** Signal: a share name. Expected: internal topology.
33. **Office custom properties.** Signal: internal ids. Expected: workflow data.
34. **Image comment field.** Signal: a tool comment. Expected: a path or note.
35. **Video GPS.** Signal: coordinates. Expected: location.
36. **Audio recorder id.** Signal: device id. Expected: correlation across uploads.
37. **SVG `<metadata>`.** Signal: an editor name. Expected: the tool and author.
38. **Screenshot with a hostname in the title bar.** Signal: visible text. Expected: internal host disclosure.
39. **Appended data after the image end marker.** Signal: a second file header. Expected: hidden content.
40. **Negative control.** Re-encoded uploads with metadata stripped. Signal: no EXIF/XMP. Expected: no finding.

## source-code-disclosure (26-40)

26. **`.git/index` readable.** Signal: file names and hashes. Expected: the file list.
27. **`.svn/wc.db`.** Signal: an SQLite file. Expected: source paths and revisions.
28. **`.hg/store` reachable.** Signal: revlog files. Expected: history recovery.
29. **Editor swap file.** `index.php.swp`. Signal: a Vim swap header. Expected: partial source.
30. **`composer.lock` served.** Signal: dependency versions. Expected: CVE targeting.
31. **`package-lock.json` served.** Signal: the same.
32. **Source map with `sourcesContent`.** Signal: original sources. Expected: full front-end code.
33. **`web.config` / `appsettings.json`.** Signal: connection strings. Expected: DB/cloud access.
34. **`Dockerfile` served.** Signal: build steps and `ARG` secrets. Expected: registry or env access.
35. **`php://filter` source read.** Signal: base64 source. Expected: code review.
36. **Template source via traversal.** Signal: template content. Expected: logic and secrets.
37. **Parse error printing a code line.** Signal: the line in the message. Expected: partial source.
38. **`.DS_Store` / `Thumbs.db`.** Signal: file names. Expected: hidden paths.
39. **`CHANGELOG` naming a fixed vulnerability.** Signal: "fixed auth bypass in…". Expected: targeting an unpatched instance.
40. **Negative control.** VCS 404, backups blocked, maps absent. Signal: no source-like body. Expected: no finding.

## stack-trace-leakage (26-40)

26. **ORM error with bound parameters.** Signal: the values. Expected: data leakage.
27. **Template error with the path and line.** Signal: the template path. Expected: SSTI confirmation.
28. **Deserialization error with a class name.** Signal: a gadget hint. Expected: gadget selection.
29. **File-not-found with an absolute path.** Signal: `/var/www/...`. Expected: filesystem layout.
30. **Permission error with the user.** Signal: the privilege context. Expected: escalation planning.
31. **Timeout error with the SQL text.** Signal: the query. Expected: an injection oracle.
32. **Connection error with an internal host.** Signal: the hostname. Expected: internal topology.
33. **Dependency error with a version.** Signal: the library version. Expected: CVE lookup.
34. **Null-pointer error with a field name.** Signal: the model field. Expected: schema.
35. **Type error with the expected type.** Signal: the validation rule. Expected: bypass shaping.
36. **JSON parse error with a snippet.** Signal: the body fragment. Expected: parser behaviour.
37. **XML parse error with the entity.** Signal: entity state. Expected: XXE confirmation.
38. **CORS error listing allowed origins.** Signal: the allowlist. Expected: origin mapping.
39. **Trace in a header (`X-Debug-Trace`).** Signal: a stack in a header. Expected: internals.
40. **Negative control.** A correlation id and a generic message. Signal: no paths or versions. Expected: no finding.

## username-enumeration (26-40)

26. **Registration collision.** Signal: "username taken". Expected: existence.
27. **Reset message naming the address.** Signal: "we sent a link to …". Expected: existence.
28. **Reset timing gap.** Signal: mail sent only for valid addresses. Expected: timing enumeration.
29. **Avatar endpoint 200/404.** Signal: the code. Expected: enumeration.
30. **Profile URL 200/404.** Signal: the code. Expected: the same.
31. **Autocomplete suggestions.** Signal: partial-name matches. Expected: harvesting.
32. **Mention/typeahead.** Signal: the same.
33. **Invite flow "already a member".** Signal: the message. Expected: existence.
34. **Referral code returning the referrer's name.** Signal: the name. Expected: the same.
35. **Password strength meter after the user check.** Signal: a different message for invalid users. Expected: the same.
36. **Lockout message only for existing accounts.** Signal: "account locked". Expected: the same.
37. **2FA prompt shown only for valid users.** Signal: the next step differs. Expected: the same.
38. **SSO redirect for a valid domain.** Signal: a different `Location`. Expected: domain discovery.
39. **GraphQL error path differing by user.** Signal: the field path. Expected: the same.
40. **Negative control.** One generic message, constant time, identical codes. Signal: no differential. Expected: no finding.

## verbose-errors (21-40)

21. **Enum error listing allowed values.** Signal: the list. Expected: state discovery.
22. **Foreign-key error naming the constraint.** Signal: the constraint. Expected: schema.
23. **Unique-constraint error naming the column.** Signal: the column. Expected: schema.
24. **NoSQL error naming the operator.** Signal: `$where not allowed`. Expected: filter bypass.
25. **Multipart error naming the boundary.** Signal: the expected boundary. Expected: smuggling.
26. **JWT error naming the claim.** Signal: `aud` mismatch. Expected: claim structure.
27. **OAuth error naming the parameter.** Signal: `invalid_redirect_uri`. Expected: allowlist mapping.
28. **CORS error naming the origin.** Signal: "origin not allowed". Expected: allowlist mapping.
29. **File-type error listing allowed types.** Signal: the list. Expected: upload bypass.
30. **Size error with the exact limit.** Signal: the bytes. Expected: chunking.
31. **Rate-limit error with the window.** Signal: "try again in 42s". Expected: pacing.
32. **Auth error naming the realm.** Signal: the realm. Expected: internal naming.
33. **Method error with `Allow`.** Signal: the verbs. Expected: verb discovery.
34. **Validation error listing every rule.** Signal: the constraints. Expected: bypass shaping.
35. **Type error with the expected type.** Signal: "expected int". Expected: parser behaviour.
36. **Missing-field error with the schema.** Signal: required fields. Expected: request construction.
37. **Pagination error with the max page size.** Signal: the limit. Expected: batching.
38. **Encoding error naming the charset.** Signal: the charset. Expected: an encoding bypass.
39. **Version error naming supported versions.** Signal: the list. Expected: downgrade.
40. **Negative control.** A generic message with a correlation id. Signal: identical shape for every failure. Expected: no finding.
