# Phase B — file-handling complex scenarios

## unrestricted-file-upload (30)

1. [CHAINED] The upload needs an `.htaccess` written first to make `.jpg` executable. Expected: two writes, one shell.
2. [CHAINED] A path traversal in the filename writes into the web root. Expected: traversal plus upload.
3. [MULTI] Upload a benign file, then rename it through a second endpoint. Expected: a two-step extension change.
4. [MULTI] Upload in chunks; the final chunk sets the extension. Expected: a chunked assembly.
5. [BYPASS] The type check reads the first bytes; a polyglot passes. Expected: a magic-byte bypass.
6. [BYPASS] The extension check lowercases; a Unicode dot is normalised later. Expected: a normalisation bypass.
7. [TRAP] The file is stored outside the web root and served with `attachment`. Expected: no execution.
8. [TRAP] The image is re-encoded. Expected: the payload is destroyed — verify.
9. [COMBO] Upload plus SSRF: the "import from URL" field fetches an internal host. Expected: two surfaces.
10. [COMBO] Upload plus stored XSS: an SVG served inline. Expected: execution on the asset origin.
11. [CHAINED] A subdomain takeover serves the uploaded file from a trusted host. Expected: origin trust.
12. [MULTI] The upload requires a quota reset by deleting a file first. Expected: a state step.
13. [BYPASS] The WAF blocks `.php` but not `.pht`. Expected: an alternate handler.
14. [BYPASS] The filename is truncated at 255 chars; the extension is cut and reassembled by the handler. Expected: a length trick.
15. [TRAP] The upload is stored with a random name and no extension. Expected: negative.
16. [COMBO] Upload plus LFI: the uploaded file is included by a template. Expected: RCE.
17. [CHAINED] An IDOR reveals another user's upload path. Expected: discovery then overwrite.
18. [MULTI] The file must be processed by a job before it is served. Expected: a delay window.
19. [BYPASS] The content-type is checked but the multipart boundary hides a second part. Expected: a parser confusion.
20. [TRAP] The uploaded HTML is served with `Content-Disposition: attachment`. Expected: no XSS.
21. [COMBO] Upload plus cache poisoning: the uploaded file is cached as HTML. Expected: stored XSS at the edge.
22. [CHAINED] A source disclosure reveals the upload directory. Expected: targeted write.
23. [MULTI] Two uploads with the same name race; one overwrites the other. Expected: a race step.
24. [BYPASS] The extension blacklist misses the double extension with a trailing space. Expected: Windows normalisation.
25. [TRAP] The file is scanned and rejected. Expected: negative.
26. [COMBO] Upload plus zip slip: an archive is extracted on upload. Expected: write outside.
27. [CHAINED] An open redirect delivers the victim to a malicious upload form. Expected: the delivery step.
28. [MULTI] The exploit needs a second account to view the file. Expected: a victim step.
29. [BYPASS] The type is inferred from the filename; a null byte truncates it. Expected: an extension bypass.
30. [TRAP] The handler executes only in a directory with `php_admin_flag off`. Expected: verify the environment.

## path-traversal-lfi (30)

1. [CHAINED] The traversal needs a valid session from a login CSRF. Expected: auth first.
2. [CHAINED] A source disclosure reveals the absolute path needed. Expected: discovery then read.
3. [MULTI] The path is built from two parameters, each sanitised separately. Expected: a two-parameter assembly.
4. [MULTI] The traversal needs a cache warm-up before the file is served. Expected: a caching step.
5. [BYPASS] The filter strips `../` once; `....//` survives. Expected: a recursive strip bypass.
6. [BYPASS] The filter decodes once; the server decodes twice. Expected: a double-encoded path.
7. [TRAP] The path is resolved with `realpath` and checked. Expected: negative.
8. [TRAP] The file is read but the response is an error with no content. Expected: no disclosure.
9. [COMBO] LFI plus log poisoning: the log is included. Expected: RCE.
10. [COMBO] LFI plus upload: the uploaded file is included. Expected: RCE.
11. [CHAINED] A subdomain takeover hosts a file the include fetches. Expected: RFI via the takeover.
12. [MULTI] The traversal needs a specific depth discovered by trial. Expected: enumeration.
13. [BYPASS] The check is on the prefix; `/data/../../etc/passwd` passes. Expected: a prefix bypass.
14. [BYPASS] The check is on the suffix; a null byte truncates it. Expected: a suffix bypass.
15. [TRAP] The response contains the filename but not the content. Expected: no read.
16. [COMBO] Traversal plus directory listing: the parent link walks above the root. Expected: enumeration.
17. [CHAINED] An IDOR reveals a document id that maps to a path. Expected: discovery.
18. [MULTI] The traversal requires a URL-encoded slash to survive a proxy. Expected: a transport step.
19. [BYPASS] The filter blocks `..` but not the Unicode dot. Expected: a normalisation bypass.
20. [TRAP] The server runs in a container where `/etc/passwd` is unreadable. Expected: verify the read.
21. [COMBO] LFI plus SSRF: the include fetches a URL. Expected: internal access.
22. [CHAINED] A source disclosure reveals the template directory. Expected: targeted read.
23. [MULTI] The exploit needs two requests: one to write a session file, one to include it. Expected: a two-step.
24. [BYPASS] The check runs on the decoded value but the filesystem decodes again. Expected: a double decode.
25. [TRAP] The path is validated against an allowlist of directories. Expected: negative.
26. [COMBO] Traversal plus cache deception: the file is cached under a static path. Expected: unauthenticated read.
27. [CHAINED] An open redirect delivers a URL with the traversal parameter. Expected: the delivery step.
28. [MULTI] The traversal needs a specific locale template path. Expected: a locale step.
29. [BYPASS] The filter blocks `../` but not `..;/`. Expected: a servlet normalisation bypass.
30. [TRAP] The app serves the file from a database blob. Expected: no filesystem read.

## rfi (30)

1. [CHAINED] The RFI needs an outbound path from the target to the attacker host. Expected: egress is the enabler.
2. [CHAINED] A subdomain takeover hosts the included file on a trusted domain. Expected: allowlist plus takeover.
3. [MULTI] The include needs a redirect from an allowlisted host. Expected: a redirect step.
4. [MULTI] The payload must be served with a specific content type. Expected: a serving condition.
5. [BYPASS] The allowlist blocks the host but not the IP. Expected: an IP bypass.
6. [BYPASS] The scheme check blocks `http` but not `ftp`. Expected: an alternate scheme.
7. [TRAP] `allow_url_include` is off. Expected: negative.
8. [TRAP] The include only reads and never executes. Expected: limited impact — record.
9. [COMBO] RFI plus upload: the included file is uploaded first. Expected: a local hop then execution.
10. [COMBO] RFI plus SSRF: the include fetches an internal URL. Expected: internal access.
11. [CHAINED] An open redirect on an allowlisted host delivers the payload. Expected: the redirect is the bypass.
12. [MULTI] The include needs a DNS rebinding step. Expected: a timing dependency.
13. [BYPASS] The URL is checked before decoding; an encoded scheme passes. Expected: a decoder bypass.
14. [BYPASS] The host check is a substring; `trusted.evil` passes. Expected: a substring bypass.
15. [TRAP] The included content is escaped before execution. Expected: no code execution.
16. [COMBO] RFI plus XSS: the included HTML is rendered. Expected: client-side execution.
17. [CHAINED] A source disclosure reveals the include parameter. Expected: discovery.
18. [MULTI] The include requires a session that permits remote URLs. Expected: a state step.
19. [BYPASS] The check resolves DNS once; the second resolution differs. Expected: rebinding.
20. [TRAP] The server has no egress. Expected: negative.
21. [COMBO] RFI plus log injection: the log line is the payload. Expected: a local variant.
22. [CHAINED] An IDOR reveals a template path that accepts a URL. Expected: discovery.
23. [MULTI] The include needs a cache-busting parameter to fetch fresh. Expected: a caching step.
24. [BYPASS] The scheme is uppercase. Expected: a case bypass.
25. [TRAP] The include is restricted to a local directory. Expected: negative.
26. [COMBO] RFI plus zip slip: the fetched archive is extracted. Expected: write plus execution.
27. [CHAINED] An open redirect delivers the victim to a page with the RFI parameter. Expected: the delivery.
28. [MULTI] The exploit needs the target to resolve an attacker-controlled DNS name. Expected: a DNS step.
29. [BYPASS] The allowlist is by suffix and the attacker controls a subdomain of it. Expected: a takeover-style bypass.
30. [TRAP] The include is a template that only substitutes variables. Expected: no code execution.

## ssi-injection (30)

1. [CHAINED] The SSI needs an upload of a `.shtml` file first. Expected: upload plus SSI.
2. [CHAINED] A path traversal writes the `.shtml` into a processed directory. Expected: traversal plus SSI.
3. [MULTI] The directive is stored, then a page is rendered by the SSI engine. Expected: a two-step.
4. [MULTI] The directive needs a cache purge to be re-rendered. Expected: a caching step.
5. [BYPASS] The filter blocks `#exec` but not `#include`. Expected: the unblocked directive.
6. [BYPASS] The filter is case-sensitive; `#ECHO` passes. Expected: a case bypass.
7. [TRAP] `Options -Includes` is set. Expected: the directive is served literally.
8. [TRAP] The directive is inside an HTML comment that is never processed. Expected: no execution.
9. [COMBO] SSI plus LFI: `#include` reads a local file. Expected: read.
10. [COMBO] SSI plus XSS: `#echo` of a header value. Expected: reflected content.
11. [CHAINED] A subdomain takeover serves the included file. Expected: remote include.
12. [MULTI] The directive needs two renders: one to store, one to process. Expected: a render step.
13. [BYPASS] The filter strips `#` but the engine accepts the entity. Expected: an encoding bypass.
14. [BYPASS] The directive is split across two lines. Expected: a parser join.
15. [TRAP] The page is served by a static server without SSI. Expected: negative.
16. [COMBO] SSI plus log poisoning: the log is processed. Expected: execution on view.
17. [CHAINED] An IDOR places the directive in another user's page. Expected: cross-user execution.
18. [MULTI] The directive requires a specific extension mapped by the server. Expected: an extension step.
19. [BYPASS] The filter blocks `exec` but not `EXEC` after a case fold. Expected: a normalisation bypass.
20. [TRAP] The directive is escaped by the template. Expected: no execution.
21. [COMBO] SSI plus cache poisoning: the rendered output is cached. Expected: persistence.
22. [CHAINED] A source disclosure reveals the SSI-enabled directory. Expected: targeted write.
23. [MULTI] The exploit needs the file to be requested by an admin. Expected: a victim step.
24. [BYPASS] The directive uses a nested echo to bypass a string filter. Expected: a filter bypass.
25. [TRAP] The server processes SSI only for `.shtml` and the upload forbids it. Expected: negative.
26. [COMBO] SSI plus directory listing: the listing is SSI-processed. Expected: execution in the listing.
27. [CHAINED] An open redirect delivers a request to the SSI page. Expected: the delivery.
28. [MULTI] The exploit needs a warm cache to serve the processed page. Expected: a caching step.
29. [BYPASS] The filter blocks `<` but the engine accepts `<!--#` with a leading BOM. Expected: a BOM bypass.
30. [TRAP] The page is behind a WAF that strips comments. Expected: no execution.

## xslt-injection (30)

1. [CHAINED] The XSLT needs an XML input the app accepts. Expected: an XML endpoint is the enabler.
2. [CHAINED] A file upload provides the stylesheet. Expected: upload plus XSLT.
3. [MULTI] The transform runs on a report generated by a job. Expected: a delayed step.
4. [MULTI] The stylesheet is cached; a purge is needed. Expected: a caching step.
5. [BYPASS] The engine blocks `document()` but not `xsl:include`. Expected: the unblocked function.
6. [BYPASS] The check is on the string `file://`; an entity-encoded scheme passes. Expected: an encoding bypass.
7. [TRAP] `FEATURE_SECURE_PROCESSING` is on. Expected: negative.
8. [TRAP] The stylesheet is fixed server-side. Expected: no injection.
9. [COMBO] XSLT plus XXE: an external DTD is fetched. Expected: file read.
10. [COMBO] XSLT plus SSRF: `document('http://internal')`. Expected: internal access.
11. [CHAINED] A subdomain takeover hosts the included stylesheet. Expected: remote code in the transform.
12. [MULTI] The exploit needs two transforms: one to write, one to read. Expected: a two-step.
13. [BYPASS] The engine allows `msxsl:script` on .NET. Expected: RCE.
14. [BYPASS] PHP `registerPHPFunctions` is enabled. Expected: a function call.
15. [TRAP] The output is escaped and never rendered. Expected: no XSS.
16. [COMBO] XSLT plus stored XSS: `disable-output-escaping` emits a script. Expected: client execution.
17. [CHAINED] An IDOR reveals another tenant's stylesheet id. Expected: cross-tenant.
18. [MULTI] The transform needs a specific XML namespace. Expected: a schema step.
19. [BYPASS] The filter blocks `document` but not `xsl:import`. Expected: the alternate import.
20. [TRAP] The engine runs in a sandbox with no file access. Expected: negative.
21. [COMBO] XSLT plus cache poisoning: the transformed output is cached. Expected: persistence.
22. [CHAINED] A source disclosure reveals the transform endpoint. Expected: discovery.
23. [MULTI] The exploit needs a large XML to trigger the transform. Expected: a size step.
24. [BYPASS] The stylesheet is base64-decoded before compiling. Expected: a decode bypass.
25. [TRAP] The stylesheet is validated against a schema that forbids extensions. Expected: negative.
26. [COMBO] XSLT plus RFI: the include fetches a remote file. Expected: remote code.
27. [CHAINED] An open redirect delivers the XML with the payload. Expected: the delivery.
28. [MULTI] The transform needs a session with the import feature enabled. Expected: a state step.
29. [BYPASS] The engine accepts a processing instruction that loads a stylesheet. Expected: an alternate entry.
30. [TRAP] The transform runs on the client in a browser that blocks `document()`. Expected: negative.

## zip-slip (30)

1. [CHAINED] The slip needs an upload of the archive. Expected: upload is the enabler.
2. [CHAINED] The extracted file is included by a template. Expected: write plus LFI.
3. [MULTI] Upload, extract, then request the written file. Expected: a three-step.
4. [MULTI] The archive is extracted by a job after a delay. Expected: a timing step.
5. [BYPASS] The extractor strips `../` once; `....//` survives. Expected: a recursive strip.
6. [BYPASS] The entry name is Unicode-normalised after the check. Expected: a normalisation bypass.
7. [TRAP] The extractor resolves and refuses entries outside the root. Expected: negative.
8. [TRAP] The archive is extracted in a container with a read-only root. Expected: no write.
9. [COMBO] Zip slip plus upload: the written file is a shell. Expected: RCE.
10. [COMBO] Zip slip plus SSRF: the written file is a config for an internal service. Expected: a second stage.
11. [CHAINED] A subdomain takeover hosts the archive. Expected: the delivery.
12. [MULTI] The archive needs a password that is also supplied. Expected: a two-field step.
13. [BYPASS] The extractor blocks `..` but not an absolute path. Expected: the absolute entry.
14. [BYPASS] The symlink entry points outside; later entries write through it. Expected: a two-entry trick.
15. [TRAP] The extractor uses a library with the fix. Expected: negative.
16. [COMBO] Zip slip plus cron: the written file is a cron job. Expected: privilege escalation.
17. [CHAINED] An IDOR reveals the extraction directory. Expected: targeted write.
18. [MULTI] The exploit needs a second archive to overwrite the first. Expected: a two-archive step.
19. [BYPASS] The entry name uses backslashes on a Unix extractor that normalises them. Expected: a separator bypass.
20. [TRAP] The extraction runs as an unprivileged user with no write access. Expected: negative.
21. [COMBO] Zip slip plus cache poisoning: the written file is cached. Expected: persistence.
22. [CHAINED] A source disclosure reveals the upload path. Expected: discovery.
23. [MULTI] The archive is nested inside another archive. Expected: a two-layer extract.
24. [BYPASS] The quota check counts the archive size, not the extracted size. Expected: a quota bypass.
25. [TRAP] The extractor refuses symlinks. Expected: negative for the symlink variant.
26. [COMBO] Zip slip plus SSI: the written file is `.shtml`. Expected: execution.
27. [CHAINED] An open redirect delivers the archive upload. Expected: the delivery.
28. [MULTI] The exploit needs the extraction to happen twice. Expected: a repeat step.
29. [BYPASS] The entry name is `..%2f..%2fshell.php` and the extractor decodes. Expected: an encoding bypass.
30. [TRAP] The archive is scanned for traversal entries. Expected: negative.
