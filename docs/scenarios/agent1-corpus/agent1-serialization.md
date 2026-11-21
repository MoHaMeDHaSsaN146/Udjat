# Serialization — سيناريوهات مكتوبة (agent-1)

## 1) Insecure Deserialization

### S-01 — Java serialized في جسم
**الموقف:** endpoint بيقبل `application/x-java-serialized-object`.
**الإشارة:** جسم يبدأ بـ`rO0AB` (base64) بيرجّع خطأ `ClassNotFound` أو `StreamCorruptedException`.
**النتيجة:** سطح deserialization؛ dossier، بدون أي gadget.

### S-02 — Java serialized في cookie
**الموقف:** cookie بقيمة base64 تبدأ بـ`rO0`.
**الإشارة:** تعديل بايت واحد بيرجّع خطأ فك تسلسل.
**النتيجة:** سطح؛ dossier.

### S-03 — PHP object في cookie
**الموقف:** cookie بصيغة `O:8:"stdClass":...`.
**الإشارة:** السيرفر بيفكّها ويغيّر سلوك الصفحة.
**النتيجة:** object injection؛ dossier.

### S-04 — Python pickle
**الموقف:** API داخلي بيقبل pickle.
**الإشارة:** خطأ `pickle.UnpicklingError` عند جسم غير صالح.
**النتيجة:** سطح؛ dossier.

### S-05 — .NET ViewState
**الموقف:** صفحة ASP.NET.
**الإشارة:** `__VIEWSTATE` كبير، وتعديل بايت بيرجّع خطأ MAC مختلف عن خطأ عادي.
**النتيجة:** deserialization؛ dossier.

### S-06 — Ruby Marshal
**الموقف:** cookie يبدأ بـ`BAh` أو `\x04\x08`.
**الإشارة:** خطأ Marshal عند تعديل.
**النتيجة:** سطح؛ dossier.

### S-07 — Node serialize
**الموقف:** حقل بيحتوي JSON مع `__proto__`.
**الإشارة:** إضافة `__proto__` بتغيّر سلوك كائن في الرد.
**النتيجة:** prototype pollution (server-side)؛ dossier.

### S-08 — YAML unsafe load
**الموقف:** رفع ملف YAML للإعداد.
**الإشارة:** وسم `!!python/object` بيرجّع خطأ مختلفًا عن YAML عادي.
**النتيجة:** unsafe load؛ dossier.

### S-09 — Jackson default typing
**الموقف:** JSON فيه `@class`.
**الإشارة:** إضافة `@class` بيرجّع خطأ type مختلف عن خطأ schema.
**النتيجة:** polymorphic deserialization؛ dossier.

### S-10 — توقيع سطح بلا تنفيذ
**الموقف:** أي من الحالات السابقة.
**الإشارة:** مجرد وجود التوقيع في الاستجابة/المدخل.
**النتيجة:** يُسجّل كـsurface فقط، مش finding.

## 2) JSON/XML/YAML differential parsing

### S-11 — مفتاح JSON مكرر
**الموقف:** `{"role":"user","role":"admin"}`.
**الإشارة:** parser بياخد الأخير، والتحقق بيقرأ الأول؛ النتيجة تختلف.
**النتيجة:** parser differential؛ `candidate`، والتنفيذ dossier.

### S-12 — مفتاح بحالة مختلفة
**الموقف:** `{"Role":"user","role":"admin"}`.
**الإشارة:** التحقق بيفرّق حالة الأحرف والمنطق لا.
**النتيجة:** case confusion؛ `candidate`.

### S-13 — رقم بفاصلة عشرية كبيرة
**الموقف:** `{"amount":1.0000000000000001}`.
**الإشارة:** parser بيقرّب، والمقارنة بتختلف.
**النتيجة:** precision differential؛ `candidate`.

### S-14 — Unicode normalization
**الموقف:** اسم مستخدم فيه حرف مركّب.
**الإشارة:** مفتاح مطابق بعد التطبيع، لكن التحقق لا يطبّعه.
**النتيجة:** identity confusion؛ `candidate`.

### S-15 — نفس الطلب كـJSON وكـform
**الموقف:** endpoint بيقبل النوعين.
**الإشارة:** `role=admin` في form بيتقبل، بينما JSON بيرفضه.
**النتيجة:** parser mismatch؛ `candidate`.

### S-16 — XML مقابل JSON
**الموقف:** API بيقبل `application/xml`.
**الإشارة:** نفس الحقول بـXML بتتجاوز تحققًا خاصًا بـJSON.
**النتيجة:** content-type confusion؛ `candidate`.

### S-17 — YAML مقابل JSON
**الموقف:** محمّل إعداد بيقبل الاثنين.
**الإشارة:** YAML بيفسّر `on`/`yes` كـboolean، والتحقق بيفسّرها نصًا.
**النتيجة:** type confusion؛ `candidate`.

### S-18 — مسار مزدوج الترميز
**الموقف:** `/admin%252f..`.
**الإشارة:** التحقق بيفك مرة، والتوجيه مرتين.
**النتيجة:** path differential؛ `candidate`.

### S-19 — ترويسة مكررة
**الموقف:** `Content-Type` مرتين.
**الإشارة:** proxy بياخد الأولى والتطبيق التانية.
**النتيجة:** header differential؛ `candidate`.

### S-20 — فاصل query غير قياسي
**الموقف:** `;` بدل `&`.
**الإشارة:** parser بيعتبره فاصلًا والآخر لا.
**النتيجة:** parameter confusion؛ `candidate`.
