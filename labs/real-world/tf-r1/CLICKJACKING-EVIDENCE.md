# Clickjacking — دليل تنفيذ فعلي (Playwright)

**التاريخ:** 2026-10-29 · **الهدف:** `http://demo.testfire.net:8080/login.jsp`
**الوضع:** read-only — تحميل الصفحة داخل iframe فقط، صفر تفاعل وصفر إدخال بيانات.

## الإعداد

- Wrapper محلي على `127.0.0.1` (origin مختلف عن الهدف) فيه:
  `<iframe src="http://demo.testfire.net:8080/login.jsp" width="900" height="700">`
- **Control:** نفس الـwrapper بيحمّل صفحة محلية `control.html` — للتأكد إن أداة
  القياس نفسها بتشوف الإطار وتقرأ محتواه.
- Chromium headless (Playwright 1.64.1) بـ`--no-proxy-server`، انتظار 6 ثواني،
  بدون أي click/type.

## النتيجة

| القياس | القيمة |
|---|---|
| `GET /login.jsp` | **200** |
| `X-Frame-Options` | **غائب** (`null`) |
| `Content-Security-Policy` | **غائب** (`null`) |
| الإطار في الصفحة | `http://demo.testfire.net:8080/login.jsp` (name=`f`) |
| محتوى الإطار | اتحمّل بالكامل: `Sign In ... ONLINE BANKING LOGIN ... PERSONAL ...` |
| console | **صفر** رسالة رفض (`Refused to display ... in a frame`) |
| `window.top.location` | لم يتغير — مفيش frame-buster |
| Control المحلي | الإطار اتحمّل و`innerText` = `control frame` |

## الحكم

**Clickjacking مؤكد (CWE-1021).** صفحة تسجيل الدخول قابلة للتأطير من أي أصل،
ومفيش أي حماية (`XFO` أو `frame-ancestors` أو JS buster). الأثر: UI redressing
على فورم دخول بنكي — المهاجم يقدر يعرض الفورم الحقيقي داخل صفحته ويوجّه
إدخال المستخدم (من غير قراءة القيم، لكن النقر/الكتابة بيتم على الفورم الأصلي).

**الشدة:** متوسطة. **البيئة:** Windows (Chromium محلي)؛ الحماية غائبة على
السيرفر، فالنتيجة مستقلة عن بيئة المتصفح. نفس الاختبار ينفع يتكرر على Kali
بأمر واحد لو مطلوب.
