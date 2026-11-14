# جولة الإصلاح — الضوضاء، البصمة، والأدوات (2026-11-07)

الهدف: `http://192.168.8.58:3000` (Juice Shop) · الأداة: كالي `192.168.8.61:8000`
السكان المرجعي: `js-61-final` (الخطة الافتراضية، 28 collector، 6د 02ث)

## 1. الضوضاء — 48 → 7

| المرحلة | الاقتراحات | التغيير |
|---|---|---|
| قبل | **48** من 38 playbook | — |
| بوابة الهوية (قيمة + بنية) | **24** | الـdraft لازم يذكر شيئًا موجودًا فعلًا |
| دليل بنيوي فقط (path/kind/host) | **20** | حذف مطابقة النثر |
| مفردات المسارات (search/products/metadata/secret/material/rest…) | **3** من الmatcher | +4 من الجسور = **7** |

**السبب الجذري:** 40 من 48 كانت drafts بتطابق كلمات مثل `access`, `check`, `api`
داخل **نص** الـfinding. النتيجة: `cve-2023-23752-joomla` على
«Access log is downloadable»، و`ivanti-connect-secure` على
«Administrative application configuration is public».

**المتبقي (7) وكلها مبرَّرة:**
- `sqlmap-injection-probe` — جسر إشارة quote (HTTP 500 على `'`).
- `dalfox-xss-probe` — جسر معامل `q`.
- `cors-live-probe` — جسر سياسة CORS (`*`).
- `transport-hygiene-check` ×2 — ترويسات النقل.
- `opencode3-jwt-none-alg` — على `/encryptionkeys/jwt.pub` (المسار نفسه يسمّي المادة).
- `forged-feedback` — على `/api/Feedbacks`.

**التكلفة المعلنة:** الـdrafts فقدت استرجاعًا. `error-based-sql-syntax-disclosure`
لم يعد يُقترح على finding خطأ SQL — لكن الـfinding نفسه هو الدليل، فالاقتراح كان زائدًا.

## 2. البصمة — 0 → 1

`tech_fingerprint` لم يكن معطوبًا: الهدف لا يرسل `Server` ولا `X-Powered-By`
(helmet يشيلهم) ويخدم قشرة 238 بايت. أُضيفت بصمات المخرجات
(`polyfills.js`, `app-root`, `main-es2015`, `vue.min.js`, `svelte-`,
whitelabel, `__viewstate`).

النتيجة الحيّة: `Angular` بـ`source=body-sign`. Express غير قابل للكشف على هذا
الهدف لأن الترويسة مغطاة — لا أدّعي غير ذلك.

## 3. الأدوات — كلها مثبّتة، والرفض كان سياسة

جرد من `POST /projects/{name}/preview` على كالي + أحداث السكان.

| الأداة | مثبّتة | القبول | آخر تشغيل | الحكم |
|---|---|---|---|---|
| katana 0.85 | ✅ | profile `-proxy` | 5 مصادر | يعمل |
| hakrawler | ✅ | `proxy_env` | مصدران | يعمل |
| python-crawler | — | داخلي | 28 مصدرًا | يعمل |
| httpx | ✅ | profile `-http-proxy` | live_hosts=1 | يعمل |
| nmap 7.99 / naabu | ✅ | مسح connect | port_scan=1 | يعمل |
| wafw00f | ✅ | **profile جديد `-p`** | waf_detect=1 | **كان محجوبًا → يعمل** |
| dnsx / asnmap | ✅ | مرفوض (DNS لا يمر ببروكسي HTTP) | dnspython + حارس IP | بالتصميم |
| arjun | ✅ | مرفوض (لا proxy flag) | miner الداخلي | بالتصميم |
| sqlmap | ✅ | profile `--proxy` + gateway | اقتراح فقط | يعمل عند الموافقة |
| ffuf | ✅ | profile `-x` | لم يُشغّل الآن | يعمل (9 hits سابقًا) |
| dalfox | ✅ | يحتاج live acceptance | لم يُنفّذ | ⏸ قرار مشغّل |
| theHarvester 4.10.1 | ✅ | غير قابل للقياس | خارج الافتراضي | ⏸ opt-in |
| waybackurls / waymore | ✅ / ❌ | غير قابل للقياس | — | ⏸ opt-in |
| gowitness | ✅ | غير قابل للقياس | — | ⏸ opt-in |
| exiftool 13.50 | ✅ | محلي/سلبي | osint_metadata=6 | يعمل |
| git 2.53.0 | ✅ | محلي | github_recon=20 | يعمل |
| gitleaks / noseyparker | ❌ | — | — | غير مثبّتة (اختيارية) |
| gato | ❌ | يحتاج GITHUB_TOKEN | — | غير مثبّتة |
| hakoriginfinder | ❌ | اختيارية | — | غير مثبّتة |
| nuclei / commix / smuggler | لم تُختبر | opt-in / عبر فحص معتمد | — | لم تُشغّل هذه الجولة |

## 4. حالة السكان

| المقياس | قبل | بعد |
|---|---|---|
| حالة السكان | `partial` دائمًا | **`done`** |
| collectors غير منتهية | 6 | **0** |
| collectors في الخطة | 31 | 28 (3 غير قابلة للقياس → opt-in) |
| الاقتراحات | 48 | **7** |
| `tech` | 0 | **1** |
| findings | 103 | 104 |

`dns_recon` صار يقول «الهدف IP، لا سطح DNS» بدل أن يُسجّل فقدان تغطية،
و`runtime.mark_recovered` يسحب الرفض الذي غطّاه مسار dnspython فعلًا.
`cloud_storage_recon` يعتبر المرشّحات خارج نطاق المضيف الواحد **ملاحظة** لا فشلًا.

## 5. ما لم يُنفَّذ (بصراحة)

- **الـsuite الكامل على كالي**: لا يوجد shell على كالي في هذه الجلسة، فقط الداشبورد.
  شُغّلت 92 تستًا محليًا (matcher/transport/scan/active-web/noise) وكلها خضراء.
- **`scripts/update_docs.py`**: نفس السبب — الفهارس المولّدة لم تُحدَّث.
- `tech=1` فقط؛ Express غير قابل للكشف على هدف مُقشَّر الترويسات.
