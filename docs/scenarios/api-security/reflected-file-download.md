# Reflected File Download (RFD)

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. الفكرة: رد
> بيرجّع مدخلات المستخدم كملف قابل للتنزيل باسم/محتوى يتحكم فيه المهاجم.

1. **`Content-Disposition` filename from the parameter.** `?name=x.bat` → `filename="x.bat"`. Signal: the header echoes the value. Expected: a downloaded executable with a trusted origin.
2. **Filename without quotes.** A space or `;` breaks the header. Signal: a second parameter injected. Expected: control of the filename and type.
3. **Extension from the parameter.** `?ext=bat`. Signal: the served name ends `.bat`. Expected: a runnable file.
4. **Path segment becomes the filename.** `/download/report.bat`. Signal: the last segment is used. Expected: the same.
5. **JSON body becomes the file content.** The response echoes the query in JSON and is downloaded. Signal: the content is attacker-shaped. Expected: a `.bat`/`.cmd` that runs on open.
6. **Leading `=` for CSV.** The response starts with `=` and is downloaded as `.csv`. Signal: a formula at the first cell. Expected: code execution in a spreadsheet.
7. **Leading `@` for DDE.** Signal: `@SUM(...)` in a cell. Expected: DDE in older Excel.
8. **`Content-Type: application/json` but downloaded as `.bat`.** Signal: the name says `.bat`. Expected: Windows runs it regardless of the declared type.
9. **`Content-Type: text/html` downloaded as `.html`.** Signal: the body is attacker-controlled HTML. Expected: a phishing page on the trusted origin.
10. **Shell script content.** A `.sh` download with `curl|sh` content. Signal: the body. Expected: execution if the user runs it.
11. **PowerShell content.** A `.ps1` with a download cradle. Signal: the body. Expected: execution.
12. **HTA file.** `.hta` opens with the HTML engine and full privileges. Signal: the extension. Expected: execution on Windows.
13. **`.svg` download.** Rendered as a document. Signal: the extension and inline disposition. Expected: XSS in the file's origin.
14. **`.pdf` with JS.** Signal: `/OpenAction`. Expected: execution in a permissive viewer.
15. **Filename with a double extension.** `report.pdf.exe`. Signal: Windows hides the middle extension. Expected: the user runs it.
16. **Unicode RTL override in the name.** `report\u202Eexe.pdf`. Signal: the displayed name looks reversed. Expected: a disguised executable.
17. **CRLF in the filename.** `%0d%0aContent-Type: application/octet-stream`. Signal: a second header. Expected: header injection, type override.
18. **Filename reflected in the page.** The download page prints the name raw. Signal: a tag executes. Expected: reflected XSS on the download page.
19. **Filename stored and listed.** Signal: stored XSS in the file list.
20. **Negative control.** The filename is generated server-side from a fixed pattern and the type is fixed. Signal: the parameter never reaches the header. Expected: no finding.
