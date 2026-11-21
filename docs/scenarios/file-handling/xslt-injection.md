# XSLT injection

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. `document()` و
> `xsl:include` بيقروا موارد — dossier. الآمن: `<xsl:value-of>` و`system-property`.

1. **User-controlled stylesheet.** The app compiles the XSLT supplied in the request. Signal: a template that outputs a marker renders it. Expected: full control of the transformation.
2. **`<xsl:value-of select="system-property('xsl:version')">`.** Signal: a version number in the output. Expected: confirms XSLT execution and the engine version.
3. **`system-property('xsl:vendor')`.** Signal: the engine name. Expected: engine-specific exploitation.
4. **`document('file:///etc/passwd')`.** Signal: file content in the output. Expected: local file read — dossier.
5. **`document('http://internal/')`.** Signal: an internal page reflected. Expected: SSRF — dossier.
6. **`xsl:include href`.** Signal: a remote stylesheet merged. Expected: remote code in the transformation.
7. **`xsl:import`.** Signal: the same with import precedence. Expected: the same.
8. **PHP `XSLTProcessor` with `registerPHPFunctions`.** Signal: a PHP function call in the stylesheet executes. Expected: RCE.
9. **Java `TransformerFactory` with `FEATURE_SECURE_PROCESSING` off.** Signal: `document()` works. Expected: read/SSRF.
10. **.NET `XslCompiledTransform` with `XsltSettings.TrustedXslt`.** Signal: `document()` and script blocks work. Expected: RCE via `msxsl:script`.
11. **`msxsl:script` block.** Signal: C#/JScript inside the stylesheet executes. Expected: RCE on .NET.
12. **`<xsl:output method="html">` with a script.** Signal: the output contains a script tag. Expected: XSS downstream.
13. **Extension function.** A vendor extension reads files. Signal: file content. Expected: read.
14. **Entity expansion in the stylesheet.** Signal: a billion-laughs effect. Expected: DoS.
15. **XSLT in an import/export feature.** The uploaded stylesheet is used for a report. Signal: the report contains the marker. Expected: stored XSLT injection.
16. **XSLT in a SOAP response transform.** Signal: the transformation applies to attacker-influenced XML. Expected: the same.
17. **XSLT in a PDF pipeline.** Signal: the rendered PDF contains the file content. Expected: read via PDF.
18. **XSLT in a mail template.** Signal: the mail body contains the marker. Expected: injection into outbound mail.
19. **XSLT with `disable-output-escaping`.** Signal: raw markup in the output. Expected: XSS.
20. **XSLT key collision.** A supplied key overrides a trusted one. Signal: the output changes. Expected: logic bypass.
21. **XSLT template priority abuse.** A supplied template matches a trusted node. Signal: the trusted template is ignored. Expected: output manipulation.
22. **XSLT in a multi-tenant report.** Signal: another tenant's stylesheet runs. Expected: cross-tenant read.
23. **XSLT with an external DTD.** Signal: the DTD is fetched. Expected: XXE through XSLT.
24. **XSLT in a browser-side transform.** Signal: the browser applies the stylesheet to the XML. Signal: `document()` is blocked in browsers, but `xsl:include` may not be. Expected: limited; verify per engine.
25. **Negative control.** Stylesheets are fixed server-side and user input is only data. Signal: a supplied stylesheet is ignored. Expected: no finding.
