# Path traversal / LFI

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. القراءة فقط هي
> الافتراض؛ أي كتابة/تنفيذ dossier.

1. **`../` in a file parameter.** `file=../../etc/passwd`. Signal: `root:x:0:0` in the body. Expected: arbitrary read.
2. **Encoded `..`.** `%2e%2e%2f`. Signal: the same content. Expected: filter bypass.
3. **Double encoded.** `%252e%252e%252f`. Signal: decoded twice in the chain. Expected: the same.
4. **Overlong UTF-8.** `%c0%ae%c0%ae%c0%af`. Signal: the decoder accepts it. Expected: the same on old stacks.
5. **Backslash separators.** `..\..\windows\win.ini`. Signal: the file is read on Windows. Expected: the same.
6. **Mixed separators.** `..\/..\/etc/passwd`. Signal: normalised. Expected: the same.
7. **Absolute path.** `file=/etc/passwd`. Signal: the absolute path is honoured. Expected: the same.
8. **Null byte suffix.** `file=../../etc/passwd%00.png`. Signal: truncation at NUL. Expected: bypass of an extension check.
9. **Prefix match bypass.** The code checks `startsWith("/data/")`; `file=/data/../../etc/passwd`. Signal: the check passes. Expected: the same.
10. **Suffix match bypass.** The code checks `endsWith(".png")`; `file=../../etc/passwd%00.png`. Signal: the check passes. Expected: the same.
11. **Repeated stripping.** The code removes `../` once; `....//` becomes `../`. Signal: the second pass. Expected: the same.
12. **Dot-segment with parameters.** `..;/..;/etc/passwd` (Tomcat). Signal: the servlet normalises later. Expected: the same.
13. **Trailing dots.** `....//....//etc/passwd`. Signal: the filter removes one pair. Expected: the same.
14. **Unicode dot.** A fullwidth dot normalised after the check. Signal: the path resolves. Expected: the same.
15. **Path parameter in the middle.** `/download;x=1/../../etc/passwd`. Signal: the matrix parameter is stripped late. Expected: the same.
16. **URL-encoded slash.** `..%2f..%2fetc/passwd`. Signal: the server decodes. Expected: the same.
17. **Archive path.** A zip entry `../../etc/passwd` written on extract. Signal: the file lands outside. Expected: write outside the root (zip slip).
18. **Log file read.** `file=../../var/log/app.log`. Signal: log lines with tokens. Expected: credential harvesting.
19. **Config read.** `file=../../app/config.yml`. Signal: DB credentials. Expected: database access.
20. **SSH key read.** `file=../../home/user/.ssh/id_rsa`. Signal: a key block. Expected: host access.
21. **Proc filesystem.** `file=/proc/self/environ`. Signal: environment variables. Expected: secrets.
22. **`/proc/self/cmdline`.** Signal: the command line with secrets in args. Expected: the same.
23. **PHP filter wrapper.** `php://filter/convert.base64-encode/resource=index.php`. Signal: base64 source. Expected: source disclosure.
24. **`data://` wrapper.** `data://text/plain,<?php ...?>`. Signal: included and executed. Expected: RCE (LFI→RCE).
25. **`expect://` wrapper.** Signal: command output. Expected: RCE where the extension is installed.
26. **Log poisoning to RCE.** Write PHP into the user agent, then include the log. Signal: the log contains the payload and the include executes. Expected: RCE.
27. **Session file inclusion.** Write into the session file, then include it. Signal: the session path is predictable. Expected: RCE.
28. **Upload then include.** Include an uploaded "image" containing PHP. Signal: execution. Expected: RCE.
29. **Template inclusion.** `file=../../templates/../../etc/passwd`. Signal: the template engine reads it. Expected: read.
30. **Path traversal in a download endpoint.** `GET /download?name=..%2f..%2fetc%2fpasswd`. Signal: the file body. Expected: read.
31. **Path traversal in an image resize.** `src=../../etc/passwd`. Signal: the resizer errors with file content. Expected: read via an error.
32. **Path traversal in a PDF generator.** `template=../../etc/passwd`. Signal: the PDF contains the file. Expected: read.
33. **Path traversal in a font loader.** Signal: a font parser reads a local file. Expected: read or crash.
34. **Path traversal in a language file.** `lang=../../etc/passwd`. Signal: the file is included as a language pack. Expected: read, sometimes execution.
35. **Windows short names.** `..\..\PROGRA~1\...`. Signal: the short path resolves. Expected: read where `..` is filtered.
36. **UNC path.** `\\host\share\file`. Signal: the server fetches from a remote share. Expected: credential leak (NTLM) or read.
37. **Directory traversal to list.** `dir=../../`. Signal: a listing. Expected: enumeration.
38. **Traversal in a cache key.** `?file=cache/../../etc/passwd`. Signal: the cache writes/reads outside. Expected: read or write.
39. **Traversal with a URL scheme.** `file=file:///etc/passwd`. Signal: the scheme is honoured. Expected: read.
40. **Negative control.** The path is resolved with `realpath` and must stay under the root; encoded forms are rejected. Signal: every variant returns 400/404. Expected: no finding.
