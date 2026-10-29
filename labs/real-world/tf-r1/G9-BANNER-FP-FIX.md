# G-9 — فصل منتج الـbanner عن الـvendor (2026-10-30)

## المشكلة المقاسة

`tech_fingerprint` على `http://demo.testfire.net:8080/` سجّل:

```
kind=tech  value=Apache-Coyote/1.1  source=banner-grab
```

ده **Tomcat connector**، لكن الماتشر كان بيحوّل كل token في الـbanner إلى
`tech` Tier B — بما فيها الـvendor token `apache` — فخمسة drafts شافوا
`apache` كأنه منتجهم وسجّلوا اقتراحات عند **0.3538**:

| الاقتراح | المنتج الحقيقي | الحكم |
|---|---|---|
| `cve-2023-27524-apache-superset-default-secret-key-session-si` | Superset | ❌ منتج مختلف |
| `cve-2021-41773-apache-http-server-2-4-49-path-traversal` | Apache httpd 2.4.49 | ❌ منتج/إصدار مختلف |
| `cve-2017-5638-apache-struts-2-content-type-parser-expression` | Struts 2 | ❌ منتج مختلف |
| `opencode4-apache-server-status` | Apache httpd mod_status | ❌ منتج مختلف |
| `broad-server-banner-eol` | عام | ⚠️ الاقتراح الوحيد الآمن، لكن نصه كان بيدّعي EOL |

كلها كانت **suggestions مش findings**، ومفيش finding سيرفر اتغير. لكنها FP
risk حقيقي: كلمة vendor واحدة تفتح عائلة منتجات كاملة.

## السبب الجذري

`_tech_identity_tokens` كانت بترجّع كل tokens الـbanner، و`_score_with` كانت
ترفع أي token موجود في الـidentity إلى class `tech` (Tier B). يعني:

```
banner tokens: server, header, apache, coyote, 1, 1
identity     : {server, header, apache, coyote, 1}
              ^^^^^^ vendor token — elevated like a product token
```

أي draft في trigger/id بتاعه كلمة `apache` كان بياخد Tier B من غير ما يثبت
إن منتجه موجود في الـbanner.

## الإصلاح

### 1) طبقة منتج مش vendor

`_tech_products(text)` بتحوّل الـbanner/الـidentity إلى المنتجات اللي
بيسمّيها فعلاً:

| النص | المنتجات |
|---|---|
| `Apache-Coyote/1.1` | `{tomcat}` (Coyote = Tomcat connector) |
| `Apache/2.4.49` | `{httpd}` |
| `Apache HTTP Server 2.4.49` | `{httpd}` |
| `Apache Tomcat/9.0` | `{tomcat}` |
| `Apache Struts/2.5` | `{struts}` |
| `Apache Superset/2.0` | `{superset}` |
| `Apache` أو `Apache build` | `{}` — مفيش تخمين |

`httpd` كمان بتتعرّف من `mod_status`/`mod_info`/`server-status`/`server-info`،
و`superset`/`struts` محتاجين prefix `Apache` (كلمات إنجليزية عادية، فمش
عايزين "a superset of" يتحوّل لمنتج).

### 2) قاعدة scope للـtech findings

`_tech_product_conflict(playbook, kind, finding)`:

- تشتغل على `kind=tech` **بس**.
- لو الـdraft بيسمّي منتج Apache، لازم الـbanner يسمّي نفس المنتج.
- لو الـbanner سمّى vendor بس (مفيش منتج)، الـdraft المنتج-محدد يتوقف —
  مفيش تخمين.
- الـdraft اللي مبيسمّيش أي منتج (الاقتراح العام) بيفضل شغال.
- لو الـfinding فيه **CVE id مباشر**، القاعدة بتتخطاه: الـCVE دليل بنفسه،
  ومش عايزين نمنع `endpoint` finding فيه CVE بسبب غياب tech.

اتطبقت في `match_all` (production) و`match_score` (diagnostic)، وقبل أي
force-list/override — يعني مش ممكن حد يتخطاها.

### 3) المنتج يدخل في الـtokens

`_host_tech_names` و`_tech_identity_tokens` بقوا يضيفوا منتجات الـbanner
(`tomcat` من `Apache-Coyote`)، فdraft مستقبلي متخصص في Tomcat يقدر يشتغل
على البانر الصح من غير ما ياخد vendor token.

### 4) الاقتراح العام بقى صادق

`broad-server-banner-eol` كان:

```
Server header reports an end-of-life Apache build
keywords: [apache, eol]
```

`Apache-Coyote/1.1` لا يثبت EOL ولا إصدار Tomcat. بقى:

```
Outdated server banner — verify the product and version in the Server header
(Apache vendor token observed)
keywords: [apache]
```

هو الآن **verification lead** مش حكم EOL/CVE. عشان مبيسمّيش منتج، قاعدة
الـscope مابتوقفوش: على بانر Apache مفيهوش إصدار، الاقتراح الوحيد هو
"راجع البانر".

## ليه مش `applies_to` في الـYAML؟

جربنا الفكرة الأولى: `applies_to.tech: ["httpd"]` على الـdrafts الأربعة.
لكن `applies_to` بتفشل مغلقة لما مفيش tech data (`_applies` بترجّع False)،
وده كان هيكسر اكتشاف مباشر لـ`CVE-2021-41773` في finding نوعه `endpoint`
(اختبار `test_doc_copy_guard` بيعتمد على ده). الحل هنا أضيق وأدق: القاعدة
بتشتغل على **banner evidence** بس، مش على كل finding.

## الاختبارات

`tests/test_tech_product_scope.py` — **13/13 OK**:

- جدول المنتجات: Coyote→Tomcat، Apache/2.4.49→httpd، إلخ.
- `Apache-Coyote/1.1` → مفيش أي من الـ4 الغلط، و`broad-server-banner-eol`
  موجود.
- `Apache` وحده → الاقتراح العام فقط.
- `Apache/2.4.49` → يسمح بـhttpd CVE وserver-status، ويمنع Superset/Struts.
- `Apache Struts` → Struts فقط + العام.
- `Apache Superset` → Superset فقط + العام.
- الـguard مابتشتغلش على `endpoint` findings.
- CVE مباشر في tech finding مابيتحجبش.

Regressions: **190** اختبار على الملفات المتأثرة (فيها الـ13 الجديدة) +
**81** إضافية (`test_regressions`, `test_a23_engine`, `test_llm_verdict`,
`test_js_sink_inventory`) — صفر فشل.

## إعادة تشغيل الماتشر على r3

السكريبت: [replay_g9.py](replay_g9.py). بينسخ `projects/testfire-kali-r3`
إلى `projects/testfire-kali-r3-g9`، بيمسح **صفوف الماتشر بس** (اللي result
بيبدأ بـ`matched`)، بيسيب 14 صف الـform/coverage bridge زي ما هم، ويعيد
`match_and_record` على نفس الـfindings. صفر شبكة، صفر mutation على الأصل.

```
matcher rows removed : 6
before total         : 20
after total          : 16
removed              : 4 (Superset, httpd 2.4.49, Struts 2, server-status)
added                : 0
wrong still present  : []
tech finding after   : broad-server-banner-eol only
```

الـ14 صف بتوع الـbridge (dalfox ×9، sqlmap، open-redirect، login-throttle،
lfi، file-upload) ثابتين بالعدد والنوع. الاقتراح العام score بقى **0.4085**
بدل 0.3538 لأنه بقى يطابق كلمة `banner` في `raw_json` كمان — لسه suggestion
واحدة، مش finding.

## حدود الإصلاح (بصراحة)

- **الإصدار مش متحقق منه للـCVE drafts:** بانر `Apache/2.4.50` هيدخل
  `cve-2021-41773` (الخاص بـ2.4.49) لأن القاعدة الحالية منتج مش إصدار.
  ده تحسين منفصل: مقارنة إصدار في `applies_to.tech` أو شرط إصدار صريح.
- **الخريطة Apache-only:** المبدأ قابل للتوسعة لأي vendor، لكن Microsoft/
  Oracle/IBM محتاجين جداول منتجات خاصة بيهم قبل ما نفعّل نفس القاعدة عليهم.
- **الاقتراح العام لا يثبت EOL:** مجرد lead للمراجعة، وده مقصود.

## الخلاصة

- 4 اقتراحات منتج-غلط اختفت من r3، والـ14 صف bridge + الاقتراح العام
  والعام-الثاني (`opencode2-api-doc-exposure`) ثابتين.
- مفيش finding سيرفر جديد أو متغير.
- G-9 اتقفل.
