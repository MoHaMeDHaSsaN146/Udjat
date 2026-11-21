# XSS — Stored

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Comment body.** A comment is stored raw and printed in the thread. Signal: the payload appears unescaped when the thread reloads, days later. Expected: every visitor executes it.
2. **Display name.** The profile name is escaped on the settings page but not in the header greeting. Signal: the header prints the raw value. Expected: execution on every page for that session.
3. **Support ticket.** The ticket body is rendered in the agent console with `innerHTML`. Signal: the console shows the tag as markup. Expected: execution inside the staff console, with staff privileges.
4. **Uploaded file name.** The listing prints `file.name` raw. Signal: the name `x<img src=x onerror=…>.png` survives. Expected: execution when the folder is opened.
5. **SVG avatar.** The avatar accepts SVG and serves it inline. Signal: `<script>` inside the SVG survives sanitisation. Expected: execution when the avatar renders as a document.
6. **HTML email template.** The name is injected into a notification email body. Signal: the received email source contains the tag. Expected: execution in webmail that renders HTML.
7. **Blind admin view.** A low-privilege user stores the payload in a field only staff see. Signal: the payload is returned by the staff search API. Expected: execution in the admin session — verify with a benign callback, never a real one.
8. **Review with Markdown.** Markdown is rendered with raw HTML enabled. Signal: `<img src=x onerror=…>` survives the renderer. Expected: execution on the product page.
9. **Username in the welcome banner.** Registration allows `<` in the username. Signal: the banner prints it raw. Expected: self-XSS that becomes stored when an admin views the user list.
10. **Address on the invoice.** The address prints into the invoice HTML/PDF. Signal: the tag appears in the invoice body. Expected: execution in the invoice viewer or the PDF engine.
11. **Product Q&A.** Answers are stored and rendered to all shoppers. Signal: the answer body is raw on reload. Expected: mass execution on a high-traffic page.
12. **Chat message.** The message is rendered with a linkifier that allows HTML. Signal: the payload is parsed, not shown as text. Expected: execution for everyone in the room.
13. **Wiki page.** The page body allows raw HTML by design. Signal: the tag is stored and rendered. Expected: execution for every reader, including staff.
14. **Forum signature.** The signature is rendered under every post. Signal: the payload repeats on all posts by that user. Expected: one write, many impressions.
15. **User-Agent in an analytics panel.** The UA string is stored and printed in a "recent visitors" table. Signal: the UA contains the tag in the panel HTML. Expected: execution in the analyst's session.
16. **Referer in a dashboard.** The referer is stored per visit and printed raw. Signal: the payload arrives via a crafted link. Expected: execution when the dashboard is opened.
17. **X-Forwarded-For in a log viewer.** The header is trusted and printed. Signal: the value appears raw in the log table. Expected: execution in the operator console.
18. **Cookie value in a preferences page.** A cookie is echoed into the page. Signal: the cookie is set from a request and printed later. Expected: execution on the next visit (also a session-fixation vector).
19. **Filename in Content-Disposition.** The uploaded name goes into the download header. Signal: a quote in the name breaks the header. Expected: header injection; some clients render the name.
20. **Stored in JSON, rendered by a SPA.** The API stores and returns the value; the client writes it with `innerHTML`. Signal: raw payload in the JSON plus a sink in the bundle. Expected: execution after render.
21. **Second-order through an export.** The value is stored escaped, then an export job writes it raw into an HTML report. Signal: the report contains the tag. Expected: execution when the report is opened.
22. **Truncated at the column limit.** The DB truncates at 255 chars mid-tag. Signal: a partial tag plus template text forms a valid one. Expected: execution after assembly.
23. **Escaped once, decoded twice.** The value is escaped on write and decoded by a legacy template on read. Signal: `&amp;lt;` in the DB, `<` in the DOM. Expected: execution — confirm in a browser.
24. **Stored then used in an attribute.** The value is safe as text but is later placed in `title="…"`. Signal: a quote in the stored value closes the attribute. Expected: handler injection.
25. **Meta description.** The value is written into `<meta name="description" content="…">`. Signal: the quote is raw. Expected: attribute breakout on every page that includes it.
26. **RSS/Atom feed.** The value is stored in a feed item. Signal: the feed serves raw markup. Expected: execution in feed readers that render HTML.
27. **Sitemap or robots generator.** The value is written into an XML file served as HTML. Signal: content type mismatch plus raw tag. Expected: execution when the file is opened directly.
28. **PDF report.** The value is rendered by an HTML-to-PDF engine with JS enabled. Signal: `/JavaScript` or an action in the output. Expected: execution when the PDF opens.
29. **Webhook payload shown in the UI.** A stored payload is pretty-printed with `innerHTML`. Signal: the tag survives the pretty-printer. Expected: execution in the integrator's console.
30. **Audit log diff view.** The before/after values are rendered as HTML. Signal: the changed value contains a tag. Expected: execution in the audit viewer.
31. **Calendar event title.** The title is rendered in a month grid. Signal: the title prints raw. Expected: execution for every viewer of the calendar.
32. **Kanban card title.** The card title is rendered with a template that allows HTML. Signal: the tag is in the card DOM. Expected: execution on the board.
33. **Notification email with HTML injection.** The subject or body accepts markup. Signal: the email source contains a link or image from the payload. Expected: phishing inside a trusted notification, or execution in webmail.
34. **Chat-ops webhook.** A message posted by the app to a chat room contains user input as markup. Signal: the room renders the tag. Expected: execution in the chat client's web view.
35. **API write, mobile webview read.** The value is stored via API and rendered by a webview with JS enabled. Signal: the webview prints it raw. Expected: execution with the app's bridge exposed.
36. **Persisted error message.** An error string that includes user input is stored and shown on the status page. Signal: the status page prints it raw. Expected: execution for anyone watching the status page.
37. **Note field in a modal.** The note is inserted with `insertAdjacentHTML`. Signal: the tag is parsed in the modal. Expected: execution when the note is opened.
38. **URL field rendered as a link.** The stored URL is placed in `href` without a scheme check. Signal: `javascript:` survives. Expected: execution on click.
39. **Color picker value in a style attribute.** The stored color is interpolated into `style="background:…"`. Signal: a quote or `;` in the value. Expected: CSS injection; JS in legacy engines.
40. **Imported CSV rendered in a preview.** The importer shows the parsed rows as HTML. Signal: a cell contains a tag and the preview parses it. Expected: execution in the importer's session, which usually has write access.
