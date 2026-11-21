# SSI injection

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. الاختبار الآمن
> يستخدم `#echo` فقط؛ `#include`/`#exec` dossier.

1. **`#echo` in a reflected parameter.** `<!--#echo var="DATE_LOCAL" -->` rendered. Signal: a date string replaces the directive. Expected: SSI processing confirmed.
2. **`#printenv`.** Signal: environment variables in the body. Expected: secret and path disclosure.
3. **`#include virtual`.** Reads a local file. Signal: file content. Expected: read — dossier (reads internal resources).
4. **`#include file`.** Relative include. Signal: the same. Expected: the same.
5. **`#exec cmd`.** Runs a command. Signal: command output. Expected: RCE — dossier, never executed.
6. **`#exec cgi`.** Runs a CGI script. Signal: output. Expected: RCE.
7. **`#config`.** Changes the error message and time format. Signal: a different error format. Expected: minor; confirms processing.
8. **`#fsize`.** File size of a local path. Signal: a number. Expected: existence oracle.
9. **`#flastmod`.** Modification time. Signal: a date. Expected: existence oracle.
10. **SSI in a `.shtml` upload.** The extension is processed. Signal: the directive runs. Expected: RCE on the upload host.
11. **SSI in an `.stm`/`.shtm` upload.** Signal: the same. Expected: the same.
12. **SSI in a `.html` upload with an AddType rule.** Signal: the same. Expected: the same.
13. **SSI in a user profile rendered by the server.** Signal: the directive runs in the profile page. Expected: stored SSI.
14. **SSI in a template variable.** The value is inserted before SSI processing. Signal: the directive executes. Expected: template-level injection.
15. **SSI in a filename.** The name is rendered in a listing that is SSI-processed. Signal: execution in the listing. Expected: the same.
16. **SSI in a header value.** The header is echoed into an SSI page. Signal: execution. Expected: header-driven SSI.
17. **SSI in a log viewer.** The log is SSI-processed. Signal: execution when the log is viewed. Expected: log poisoning → SSI.
18. **Nested directive.** `<!--#echo var="<!--#echo var='DATE_LOCAL'-->" -->`. Signal: the inner runs first. Expected: filter bypass.
19. **Case variation.** `<!--#ECHO VAR="DATE_LOCAL"-->`. Signal: case-insensitive. Expected: bypass of a lowercase filter.
20. **Whitespace variation.** Extra spaces/newlines inside the directive. Signal: still parsed. Expected: bypass.
21. **Directive split across lines.** Signal: the parser joins them. Expected: bypass.
22. **Encoding of `#`.** `%23echo`. Signal: decoded before processing. Expected: bypass.
23. **SSI in an error page.** The 404 body includes the path and is SSI-processed. Signal: execution via a crafted path. Expected: the same.
24. **SSI in a cached fragment.** The fragment is processed once and cached. Signal: the result is served to others. Expected: stored SSI at the edge.
25. **Negative control.** `Options -Includes` and the directive is served literally. Signal: the literal text in the body. Expected: no finding.
