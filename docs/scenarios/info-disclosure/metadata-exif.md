# Metadata / EXIF leakage

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **GPS in a photo.** EXIF keeps coordinates. Signal: a GPS tag in the uploaded file. Expected: a user's home location.
2. **Camera serial.** Signal: `SerialNumber`. Expected: device correlation across uploads.
3. **Author name.** Signal: `Artist`/`Copyright`. Expected: identity behind an anonymous account.
4. **Software and version.** Signal: `Software: Adobe …`. Expected: an unpatched client, and workflow inference.
5. **Original filename in EXIF.** Signal: `DocumentName`. Expected: a name the user meant to hide.
6. **Thumbnail of the original.** Signal: an embedded thumbnail different from the visible image. Expected: content the user cropped out.
7. **Edit history.** Signal: XMP history. Expected: what was removed.
8. **PDF author and producer.** Signal: `/Author`, `/Producer`. Expected: internal tooling and identity.
9. **PDF internal paths.** Signal: `/C:\Users\...`. Expected: usernames and structure.
10. **PDF embedded files.** Signal: `/EmbeddedFiles`. Expected: hidden attachments.
11. **PDF annotations.** Signal: comments not visible when printed. Expected: leaked notes.
12. **Office document author.** Signal: `dc:creator`, `cp:lastModifiedBy`. Expected: internal usernames.
13. **Office revision history.** Signal: tracked changes. Expected: removed content.
14. **Office template path.** Signal: a UNC path. Expected: internal share names.
15. **Office custom properties.** Signal: internal ids. Expected: workflow data.
16. **Image comment field.** Signal: a tool's comment. Expected: an internal path or note.
17. **Video metadata.** Signal: device and GPS. Expected: location.
18. **Audio metadata.** Signal: recorder id. Expected: device correlation.
19. **SVG metadata.** Signal: `<metadata>` with an editor. Expected: the tool and author.
20. **Screenshot with a hostname in the title bar.** Signal: the visible name in the image. Expected: internal host disclosure.
21. **QR code in an image.** Signal: a decoded URL. Expected: an internal link.
22. **Steganographic payload.** Signal: appended data after the image end marker. Expected: hidden content.
23. **Polyglot with a second file.** Signal: a ZIP header after the image. Expected: hidden documents.
24. **Document with a hidden layer.** Signal: invisible text in the PDF. Expected: a prompt-injection or watermark.
25. **Negative control.** Uploads are re-encoded and metadata is stripped. Signal: no EXIF/XMP in the served file. Expected: no finding.
