# vulnweb reachability — 2026-10-30

قبل أي scan كامل، الهدف كان التحقق من الثلاثة أهداف من بيئتين مختلفتين:
Windows (curl) وKali (dashboard HTTP API). أي رقم هنا **reachability probe**
مش نتيجة فحص أمني.

## النتيجة

| الهدف | Windows GET / | Kali probe | الحالة |
|---|---|---|---|
| `http://testphp.vulnweb.com/` | `curl (28)` TCP timeout بعد 21.2s | `live_hosts` 0 findings + `tech_fingerprint` 0 findings | ❌ **غير متاح** |
| `http://testaspnet.vulnweb.com/` | **200** · 14,110 bytes · title `acublog news` | **2 tech findings**: `Microsoft-IIS/8.5`, `ASP.NET` | ✅ **متاح** |
| `http://testhtml5.vulnweb.com/` | `curl (28)` TCP timeout بعد 21.2s | `tech_fingerprint` 0 findings | ❌ **غير متاح** |

DNS:

```
testphp.vulnweb.com     -> 44.228.249.3
testhtml5.vulnweb.com   -> 44.228.249.3   (نفس الـIP)
testaspnet.vulnweb.com  -> 44.238.29.244
```

`testphp` و`testhtml5` كمان فشلوا على HTTPS (20s timeout)، والفشل عند
TCP:80/443 مش redirect أو 4xx/5xx. يعني الهدف نفسه مش بيرد من المسارين
المتاحين، مش مشكلة parsing أو scope.

## مشاريع/فحوصات التحقق

| المشروع | Scan | Collector | النتيجة |
|---|---|---|---|
| `vw-php-r1` | 1 | `live_hosts` | partial · 0 findings · Python fallback after httpx budget block |
| `vw-php-r1` | 2 | `tech_fingerprint` | partial · 0 findings · `httpx -td` block only; banner probe timed out |
| `vw-aspnet-r1` | 1 | `tech_fingerprint` | partial · 2 findings · 4 suggestions |
| `vw-html5-r1` | 1 | `tech_fingerprint` | partial · 0 findings |

الـ`partial` في الأربعة سببه تحذير `httpx` المحجوب بالـbudget
(`adapter has no enforceable shared per-request transport`)، وده **مش**
سبب الـ0: `live_hosts` سقط للـPython probe وبرضه صفر، و`tech_fingerprint`
بيستخدم `_probe` المباشر (urllib) للـbanner. على ASP.NET نفس التحذير ظهر
وبرضه طلّع findings — يعني المسار شغال، والفرق هو استجابة الهدف.

## ASP.NET — ملاحظة أولية (مش finding)

الـ4 suggestions على `testaspnet`:

| Playbook | الدليل المطابق | ملاحظة |
|---|---|---|
| `iis-shortname-enum` | `microsoft`, `iis`, `banner` (Tier A) | منتج IIS صح، لكن لا دليل على shortname enum |
| `broad-web-config-served` | `iis` فقط (Tier A) | منتج IIS صح، لكن لا دليل على `/web.config` |
| `opencode4-x-aspnet-version-disclosure` | `net`, `banner` (Tier A) | البانر `ASP.NET` مش دليل على `X-AspNet-Version` |
| `opencode4-x-aspnetmvc-version-disclosure` | `net`, `banner` (Tier A) | نفس المشكلة، و`ASP.NET MVC` مش مثبت أصلًا |

دي **suggestions مش findings**. لكنها بتوسّع G-9: نفس فكرة vendor/product
موجودة عند Microsoft (IIS vs ASP.NET vs MVC)، وإصلاح G-9 الحالي Apache-only.
مش هتتصلح قبل ما أرجعلك، ومش هتتحسب كـfinding.

## أرشيف قديم (للمقارنة فقط)

`projects/indep-vulnweb` فيه scan بتاريخ **2026-10-23** لـ`testphp`:
514 findings / 500 endpoints. ده **تاريخي** ومش دليل على إن الهدف شغال
دلوقتي، ومش هيتستخدم كقياس حي.

## تحديث — 5 فحوصات أثناء الجولة الكاملة على ASP.NET

اتعملت فحوصات سريعة (مش scans) قبل المحاولات، وكلها رجعت نفس النتيجة:

| # | testphp | testhtml5 | testaspnet |
|---|---|---|---|
| 1 (قبل المحاولة 1) | timeout | timeout | 200 |
| 2 (recheck) | timeout | timeout | 200 |
| 3 (قبل المحاولة 3) | timeout 12s | timeout 12s | 200 · 0.66s |
| 4 (recheck) | timeout | timeout | 200 |
| 5 (قبل المحاولة 5) | timeout 12s | timeout 12s | 200 |

الهدفان الفاشلان فضلوا على نفس الـIP (`44.228.249.3`) والفشل عند TCP.
مفيش scan اتبدأ عليهم، وأرشيف `testphp` فضل مرجع تاريخي فقط.

## الحالة

- `testaspnet` اتاخد بالجولة الكاملة (5 محاولات) — التقرير:
  `labs/real-world/vw/REPORT-FINAL-ASPNET.md`.
- `testphp` و`testhtml5` لسه غير متاحين؛ صفر scans عليهم.
- مفيش mutation، مفيش OAST، مفيش تعديل في `app/` أو `playbooks/`.
- `budget-aspnet.sqlite3` محلي ومش هيتعمله commit.
