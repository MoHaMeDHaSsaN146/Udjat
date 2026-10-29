# تقرير — طبقة Headless Browser (Playwright)، 2026-10-29

## الحالة

**مبنية ومختبرة محليًا، وغير مقاسة على أي هدف حقيقي من جهة التأليف.**
التجربة الحيّة (DVWA + ginandjuice) متعمدة **ما اتنفّذتش** في التسليم ده؛
الأوامر والبوابات كلها في [KALI-SETUP.md](KALI-SETUP.md).

## المعمارية

المتصفح **verifier** مش crawler: بياخد candidate (URL + أسماء parameters)
من الـrecon، بيعمل observation معزولة، وما بيسجّلش finding غير لما الـcanary
الفريد يظهر عند sink مسمّى في **كل** تشغيلات التأكيد.

| الطبقة | الملف | المسؤولية |
|---|---|---|
| Config | `app/browser/config.py` | ملف YAML واحد، مفاتيح صارمة، allowlist إلزامي |
| Guard | `app/browser/guard.py` | `route()` يرفض خارج الـallowlist/الميثود، يسجّل، ويوقف على 429/403 |
| Manager | `app/browser/manager.py` | Chromium واحد، context جديد لكل probe، إغلاق في `finally`، منع downloads |
| Instrumentation | `app/browser/instrumentation.py` | canary + hooks (HTML sinks, eval/Function, timers, location, prototype, setAttribute, textContent, value, href) |
| Detectors | `app/browser/detectors/*.py` | DOM XSS, CSTI, prototype pollution, DOM redirect, link execution, DOM data manipulation, link manipulation, JS versions |
| Runner | `app/browser/runner.py` | N تشغيلات متتالية، صفحة/وقت، توقف، notes |
| Reporting | `app/browser/report.py` | JSON + Markdown، evidence، runs_ok/runs_total، guard blocks |
| CLI | `app/browser/cli.py` | `python -m app.browser`، overrides، session host-locked |

قاعدة الإثبات: finding = canary في sink + `runs_ok == runs_total == N`.
أي 1/3 أو 2/3 بيتسجل في `unconfirmed`، وأي canary في markup فقط بيتسجل
`note` — الاتنين مش findings.

## اللي اتغيّر

- 9 detectors قابلة للتفعيل/التعطيل من الـconfig، و13 sink hook.
- Network guard على مستوى `route()`: allowlist إلزامي، schemes غير http(s)
  مرفوضة، methods غير GET/HEAD محتاجة `--allow-method` لكل تشغيلة.
- `--session` بيعيد استخدام session مخزّنة ومقفولة على الـhost من
  `sessions.json`؛ الكوكيز ما بتتطبعش ولا بتتدفع في التقرير.
- FX3: قراءة إصدارات المكتبات من الـruntime (Angular/jQuery/Vue/lodash/...)
  مع تمييز `runtime` عن `source`، وقاعدة CVE محلية
  (`app/browser/cve-db.yaml`, ranges بصيغة PEP 440).
- Fixtures محلية لكل sink في `labs/browser-lab/server.py` + 11 اختبار live
  على `127.0.0.1` فقط.

## الاختبارات (المؤلف)

| الأمر | النتيجة |
|---|---|
| `UDJAT_NO_BROWSER=1 python -m unittest tests.test_browser_layer` | **26/26 OK** (بدون متصفح) |
| `python -m unittest tests.test_browser_live` | **11/11 OK** (صفحات محلية فقط، على جهاز التأليف قبل التسليم) |
| 10 تشغيلات متتالية على `/dom_xss` | 10/10 hits |

> الاختبارات الـlive اتعملت على Windows **قبل** تعليمات التسليم. في Kali
> لازم تتشغّل تاني — النتيجة المتوقعة نفسها.

## البوابات

| البوابة | الحالة |
|---|---|
| م0 — config/guard/manager | منفذة ومختبرة (26 اختبار) |
| م0 — DVWA 47/52 | **لسه**: تعتمد على الـDBات/المسح على Kali |
| م0 — صفر findings بدون detectors | منفذة على fixture محلي |
| م1 — instrumentation + 10 تشغيلات | منفذة (11 اختبار + 10/10) |
| م2 — كل detector بقياس منفصل | fixtures محلية ناجحة؛ قياس الهدف لسه في Kali |
| م3 — FX3 | منفذ: jQuery 1.12.4 + CVE-2019-11358 في fixture؛ قياس الهدف في Kali |

## الفجوات المعروفة

1. **CSTI / DOM XSS / DOM redirect على ginandjuice** لم تُثبت بعد. الطبقة
   جاهزة، لكن المدخل/السلسلة المحددة لكل خلية لسه محتاجة تجربة Kali. ممنوع
   تسجيلها كنجاح من غير canary.
2. **FX3 CVE DB صغيرة ومقصودة**: jQuery/lodash/Bootstrap/moment/AngularJS.
   React dev build وEOL ليسا CVE ranges؛ أي إضافة محتاجة reference.
3. **session DVWA**: أي session قديمة بترجع `login.php`. التجديد محتاج POST
   login — قرار مشغّل، وموثق في KALI-SETUP.
4. **لا OOB**: blind XXE/SSRF خارج نطاق الطبقة.
5. **POST ممنوع افتراضيًا**؛ أي verification محتاج mutation مش هيشتغل من غير
   `--allow-method` وقرار صريح.
6. **CSP**: لو منعت تنفيذ الـhandler، النتيجة note مش finding — بالتصميم.

## الملفات الجديدة

```
app/browser/{__init__,__main__,config,guard,manager,instrumentation,runner,report,cli}.py
app/browser/detectors/{__init__,base,dom_xss,csti,prototype_pollution,dom_redirect,
                       dom_manipulation,dom_data_manipulation,link_manipulation,js_versions}.py
app/browser/cve-db.yaml
config/browser-verify.yaml
labs/browser-lab/server.py
tests/test_browser_layer.py
tests/test_browser_live.py
docs/BROWSER-VERIFIER.md
labs/real-world/KALI-SETUP.md
```

## commits

مطلوبة منفصلة لكل مرحلة (م0/م1/م2/م3) بدون push. المستودع فيه تعديلات
قديمة متراكمة كتير؛ الـcommits بتضم ملفات الطبقة الجديدة + docs فقط، مش
`git add -A`.
