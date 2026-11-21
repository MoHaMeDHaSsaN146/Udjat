# Identity/Federation — تكملة (agent-1)

> أرقام تكمل من F-25.

## 1) SSO / SAML

### F-26 — assertion بلا توقيع
**الموقف:** SP. **الإشارة:** assertion بدون `<Signature>` بيتقبل. **النتيجة:** dossier.

### F-27 — signature wrapping
**الموقف:** assertion موقّع. **الإشارة:** assertion آخر غير موقّع بيغيّر الهوية. **النتيجة:** dossier.

### F-28 — audience
**الموقف:** assertion لخدمة أخرى. **الإشارة:** مقبول. **النتيجة:** dossier.

### F-29 — recipient
**الموقف:** ACS مختلف. **الإشارة:** مقبول. **النتيجة:** dossier.

### F-30 — NotOnOrAfter
**الموقف:** assertion منتهي. **الإشارة:** مقبول. **النتيجة:** dossier.

### F-31 — InResponseTo غائب
**الموقف:** unsolicited. **الإشارة:** مقبول. **النتيجة:** dossier.

### F-32 — metadata poisoning
**الموقف:** IdP metadata قابلة للتغيير. **الإشارة:** مفتاح المهاجم. **النتيجة:** dossier.

### F-33 — تعليق XML
**الموقف:** parser. **الإشارة:** تعليق بيقطع التحقق. **النتيجة:** dossier.

### F-34 — DTD entity
**الموقف:** SAML XML. **الإشارة:** كيان بيتوسّع. **النتيجة:** dossier.

### F-35 — SHA-1
**الموقف:** توقيع قديم. **الإشارة:** مقبول. **النتيجة:** `candidate`.

### F-36 — replay
**الموقف:** assertion صالح. **الإشارة:** إعادة استخدامه بتصدر جلسة. **النتيجة:** dossier.

## 2) OAuth

### F-37 — path traversal في redirect
**الموقف:** `/callback/../evil`. **الإشارة:** مقبول. **النتيجة:** dossier.

### F-38 — open redirect
**الموقف:** redirect_uri مسجل. **الإشارة:** `/callback?next=evil` بيوجّه. **النتيجة:** dossier.

### F-39 — state غائب
**الموقف:** authorize. **الإشارة:** مفيش state. **النتيجة:** `candidate`.

### F-40 — PKCE غائب
**الموقف:** public client. **الإشارة:** exchange بلا verifier. **النتيجة:** `candidate`.

### F-41 — code reuse
**الموقف:** exchange مرتين. **الإشارة:** token تانٍ. **النتيجة:** dossier.

### F-42 — code لعميل آخر
**الموقف:** كود A. **الإشارة:** exchange من B. **النتيجة:** dossier.

### F-43 — device polling
**الموقف:** device flow. **الإشارة:** polling بلا slow_down. **النتيجة:** dossier.

### F-44 — scope escalation
**الموقف:** scope قراءة. **الإشارة:** `admin` مقبول. **النتيجة:** dossier.

### F-45 — implicit fragment
**الموقف:** token في `#`. **الإشارة:** سكربت بيقرأه. **النتيجة:** `candidate`.

### F-46 — refresh بلا تدوير
**الموقف:** مرتين. **الإشارة:** الاثنان شغالان. **النتيجة:** dossier.

### F-47 — mix-up
**الموقف:** عميلان. **الإشارة:** كود IdP A يُقبل عند B. **النتيجة:** dossier.

### F-48 — token في Referer
**الموقف:** callback. **الإشارة:** token في Referer. **النتيجة:** `candidate`.

## 3) UUID predictability

### F-49 — v1
**الموقف:** معرّف كائن. **الإشارة:** طابع زمني. **النتيجة:** `candidate`.

### F-50 — v7
**الموقف:** معرّفات حديثة. **الإشارة:** بادئة زمنية. **النتيجة:** `candidate`.

### F-51 — v4 ضعيف
**الموقف:** عينة 100. **الإشارة:** بتّات ثابتة. **النتيجة:** `candidate`.

### F-52 — تسلسل مشفّر
**الموقف:** UUID مشوّش. **الإشارة:** فك بيرجّع رقمًا. **النتيجة:** `candidate`.

### F-53 — MAC في v1
**الموقف:** UUID v1. **الإشارة:** عقدة MAC ظاهرة. **النتيجة:** INFO.

### F-54 — UUID بعد الإلغاء
**الموقف:** مشاركة ملغاة. **الإشارة:** UUID لسه بيفتح. **النتيجة:** `candidate`.
