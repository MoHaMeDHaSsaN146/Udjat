# Phase A — file-handling top-ups

## rfi (26-40)

26. **Include via `phar://`.** A local phar with metadata triggers deserialisation. Signal: a gadget effect. Expected: object injection.
27. **Include via `zip://`.** A zip wrapper reads an entry. Signal: the entry content executes. Expected: RCE.
28. **Include via `expect://` with a command.** Signal: command output. Expected: RCE.
29. **Include with a null byte in the path.** Signal: truncation at NUL. Expected: bypass of an extension check.
30. **Include of a remote file over a redirect.** The allowlisted host redirects. Signal: the final fetch is remote. Expected: allowlist bypass.
31. **Include of a remote file with a query string.** Signal: the query is preserved. Expected: a parameterised payload.
32. **Include in a template engine's `include` directive.** Signal: the remote template renders. Expected: SSTI.
33. **Include in a language-pack loader.** `lang=//host/x`. Signal: the file is included. Expected: read or execution.
34. **Include in a font loader.** Signal: the parser fetches a remote font. Expected: SSRF via the font engine.
35. **Include in an XSLT `document()`.** Signal: the remote document is read. Expected: data exfiltration.
36. **Include in a PDF/HTML renderer's stylesheet.** Signal: the renderer fetches. Expected: blind exfiltration.
37. **Include via a protocol-relative URL.** `//host/x`. Signal: fetched with the page's scheme. Expected: the same.
38. **Include via an IPv6 literal.** `http://[::1]/x`. Signal: local access. Expected: SSRF-flavoured read.
39. **Include via a decimal IP.** `http://2130706433/x`. Signal: filter bypass. Expected: local access.
40. **Negative control.** Includes resolve from a fixed map; a URL is rejected. Signal: an error with no fetch. Expected: no finding.

## ssi-injection (26-40)

26. **`#printenv` in a reflected parameter.** Signal: environment variables. Expected: secret and path disclosure.
27. **`#config errmsg` changes the error text.** Signal: a different error message. Expected: confirms processing without reading anything.
28. **`#fsize` on a known path.** Signal: a number. Expected: an existence oracle.
29. **`#flastmod` on a known path.** Signal: a date. Expected: the same.
30. **SSI in a `.shtml` upload.** Signal: the directive runs. Expected: RCE on the upload host.
31. **SSI in a `.stm` upload.** Signal: the same. Expected: the same.
32. **SSI in an `.html` upload with an AddType rule.** Signal: the directive runs. Expected: the same.
33. **SSI in a profile rendered server-side.** Signal: the directive runs in the profile. Expected: stored SSI.
34. **SSI in a template variable.** Signal: the value is inserted before SSI parsing. Expected: template-level injection.
35. **SSI in a filename rendered in a listing.** Signal: the listing processes it. Expected: execution in the listing.
36. **SSI in a header echoed into an SSI page.** Signal: the header drives the directive. Expected: header-driven SSI.
37. **SSI in a log viewed through an SSI parser.** Signal: the log line executes. Expected: log poisoning → SSI.
38. **Nested directive to bypass a filter.** `<!--#echo var="<!--#echo var='DATE_LOCAL'-->" -->`. Signal: the inner runs first. Expected: filter bypass.
39. **SSI with mixed case and extra whitespace.** `<!--#ECHO  VAR="DATE_LOCAL"-->`. Signal: parsed anyway. Expected: a lowercase-only filter bypass.
40. **Negative control.** `Options -Includes`; the directive is served literally. Signal: literal text. Expected: no finding.

## xslt-injection (26-40)

26. **`system-property('xsl:vendor')`.** Signal: the engine name. Expected: engine-specific exploitation.
27. **`document('file:///etc/passwd')` in a value-of.** Signal: file content in the output. Expected: local read — dossier.
28. **`document('http://internal/')`.** Signal: an internal page reflected. Expected: SSRF — dossier.
29. **`xsl:include` with a remote href.** Signal: a remote stylesheet merged. Expected: remote code in the transform.
30. **`xsl:import` precedence abuse.** Signal: the imported template wins. Expected: output manipulation.
31. **`msxsl:script` block (.NET).** Signal: script executes. Expected: RCE — dossier.
32. **PHP `registerPHPFunctions`.** Signal: a PHP function call runs. Expected: RCE.
33. **`disable-output-escaping`.** Signal: raw markup in the output. Expected: XSS downstream.
34. **Extension function reading a file.** Signal: file content. Expected: read.
35. **Entity expansion in the stylesheet.** Signal: a billion-laughs effect. Expected: DoS.
36. **XSLT in an import/export report.** Signal: the uploaded stylesheet is used. Expected: stored XSLT injection.
37. **XSLT key collision.** Signal: a supplied key overrides a trusted one. Expected: a logic bypass.
38. **XSLT template priority abuse.** Signal: a supplied template matches a trusted node. Expected: output manipulation.
39. **XSLT with an external DTD.** Signal: the DTD is fetched. Expected: XXE through XSLT.
40. **Negative control.** Stylesheets are fixed server-side; user input is data only. Signal: a supplied stylesheet is ignored. Expected: no finding.

## zip-slip (26-40)

26. **Entry with a Unicode dot.** A fullwidth dot normalised on extract. Signal: the path escapes. Expected: arbitrary write.
27. **Entry with a trailing slash then a file.** Signal: the directory is created outside. Expected: write.
28. **Nested archive with traversal entries.** Signal: the inner extract runs. Expected: the same one layer deeper.
29. **Symlink entry to `/`.** Signal: later entries write through the link. Expected: arbitrary write.
30. **Hardlink entry overwriting a config.** Signal: the target changes. Expected: takeover.
31. **Overwrite an `authorized_keys`.** Signal: a new key appears. Expected: SSH access.
32. **Overwrite a `.htaccess`.** Signal: rewrite rules added. Expected: execution of other uploads.
33. **Overwrite a service worker.** Signal: the SW file replaced. Expected: persistent client control.
34. **Overwrite a template.** Signal: the template renders the payload. Expected: RCE or XSS.
35. **Case-insensitive overwrite.** `../../App/Shell.php` over `app/shell.php`. Signal: the target changes. Expected: code substitution.
36. **Tar variant with `../` entries.** Signal: the same. Expected: the same.
37. **7z/rar variant honouring `..`.** Signal: the same. Expected: the same.
38. **Quota bypass by writing outside the counted tree.** Signal: disk usage not attributed. Expected: exhaustion.
39. **Extract as root.** Signal: root-owned files. Expected: host compromise.
40. **Negative control.** Every entry resolved under the target; symlinks refused. Signal: the archive is rejected. Expected: no finding.
