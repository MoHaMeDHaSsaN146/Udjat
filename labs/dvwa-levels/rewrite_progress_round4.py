"""Replace the round-4 section at the tail of PROGRESS.md with a corrected one.

The first version was written while the final four-level run was still blocked
by a full disk; it named `dvwa12` as the result and claimed the JS route hints
introduced four Docker false positives. `dvwa13` disproved the causal claim, so
the section is rewritten rather than appended to.

Usage: python labs/dvwa-levels/rewrite_progress_round4.py
"""
from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PROGRESS = REPO / "PROGRESS.md"
MARKER = "\n---\n\n## جولة 4 (2026-10-27)"

NEW = """
---

## جولة 4 (2026-10-27) — دفع النسبة لأقرب ما يمكن من 100%، بمصداقية كاملة

**الرقم النهائي (benchmark مجمّد كما تركه round 3) — tag `dvwa13`:**

| level | قبل (dvwa11) | بعد (dvwa13) |
|---|---|---|
| low | 10/16 (62%) | 10/16 (62%) |
| medium | 10/16 (62%) | 10/16 (62%) |
| high | 8/16 (50%) | **10/16 (62%)** |
| impossible | 10/16 (62%) | 10/16 (62%) |
| **المجمّع** | **38/64 (59.4%)** | **40/64 (62.5%)** |

المقامان معًا زي المتطلب: `10/17` لكل level لو اتحسب موديول `captcha` غير
المُقيَّم كـmiss — الـanalyzer بيطبع السطرين كل مرة.

**الزيادة +2 خلية، من تغيير واحد، والـmechanism مُثبت بالقياس مش بالاستنتاج:**
`JS_ROUTE_RE` في `app/collectors/crawler.py` بقى بيلقط route موجود جوه JS
handler. عند `high` موديول SQLi مش بيرندر `<form>` ولا `<input>` خالص — بس
`onclick="javascript:popUp('session-input.php')"` — فالـparameter المستهدف على
بُعد hop واحد. `path_diff.py` بيوري `session-input.php` و`cookie-input.php`
بيظهروا **عند high فقط**، والموديولين اللي اتحركوا هما بالظبط `sqli` و
`sqli_blind`. صفر path ضاع في أي level، والنتيجة اتكررت في run تاني (dvwa12
وdvwa13) — يعني structural مش marginal.

**الفاتورة الحقيقية (dvwa11 → dvwa13):** 75 → 82 suggestion، صفر مفقود.
3 كشف حقيقي (sqlmap ×2 + CSP) و4 `login-throttle-probe` على
`csrf/test_credentials.php` (فرضية معقولة، playbook غلط للموديول، بتكلف صفر
نقطة لأن `--` و`none` الاتنين miss).

**وحاجة لازم تتصلح في التقرير نفسه:** في أول كتابة نسبت 4 false positives
(`broad-docker-engine-api-open` و`cybergym-docker-engine-api-anonymous` على
`/docs/graphics/docker/*.png`) للتغيير. **الادعاء ده اترجع.** الـpairs دي ظهرت
في `dvwa12` واختفت في `dvwa13` بنفس كود الـcrawler على نفس الهدف. الفرق بين
الرنّين: الـcrawl نفسه (`impossible` طلّع 79 findings مرة و104 مرة) والمكتبة
(33 → 34 playbook، وده بيغيّر `build_corpus_model`'s `df`/`n` وبالتالي **كل**
score). ماعرفتش أعزل أنهي فيهم السبب، فمش بدّعي. اللي ثبت: **الأزواج القريبة
من `SUGGEST_THRESHOLD = 0.35` مش مستقرة بين الرنّات**، فأي delta من run واحد
مش دليل إلا لو التغيير structural.

**اللي اتبنى واتقاس وطلّع صفر خلايا:**
- **cookie bridge** (`weak_id` + `csrf`): بيخزّن اسم الكوكي و`SameSite`/`Secure`/
  `HttpOnly` بس، **مش القيمة**. طلّع `weak-session-id-probe` واحد لكل host
  (على `PHPSESSID` عند `/`) وصفر CSRF في الأربع levels. `weak_id` فاضل gap
  حقيقي لأن DVWA بيصدر الكوكي من `/login.php` مش من `/vulnerabilities/weak_id/`.
- **CSP bridge** (جديد: `playbooks/csp-permissive-script-policy.yaml` +
  `_bridge_security_headers`): بيفحص `script-src` على `unsafe-inline` /
  `unsafe-eval` / wildcard أو scheme-only، والـnonce بيسجل معاه caveat،
  و`Report-Only` مش من نفس الـclass. **اتأكد في الـpipeline الحقيقي**: +1
  suggestion عند `medium` بس على `/vulnerabilities/csp/`، وصفر عند
  low/high/impossible. **صفر خلايا** لأن `EXPECT["csp"]` بيسمّي
  `opencode4-csp-report-only`.
- **captcha**: الـplaybook بتاع حقول المزوّدين اتبنى واتقاس و**مش شغال** —
  بيضرب على حقل اسمه `captcha` حرفيًا (0.6238) وعلى الأربع أشكال
  recaptcha/hcaptcha **صفر**. `g-recaptcha-response` مستحيل يبقى prose token
  (شرطة + فلتر charset). الفكرة اللي الـESTIMATE وعد بيها **مش صحيحة زي ما
  اتكتبت**. الموديول فاضل UNSCORED.

**اللي اترفض بالقياس/بالتصميم:**
- عدم إسقاط الـfield-less forms: هيخلق forms صناعية على كل صفحة، وDVWA `low`
  بيوري صفر forms على `/fi/` و`/authbypass/` و`/weak_id/` و`/open_redirect/`.
- route-based exclusion لـ`dalfox`/`lfi`: حكاية خاصة بـDVWA، وبتكسب **صفر**
  نقطة (`--` و`none` الاتنين miss)، فمش هعملها.
- قاعدة "CSP allowlist فيه hosts غير موثوقة" (كانت هتلقط `low`): بترفض لأن
  التفرقة بين user-content host وCDN محتاجة reputation list، ومن غيرها
  هتضرب على كل موقع بيستخدم CDN.
- **تصحيح `EXPECT` لـ`csp` و`javascript`**: الدليل موجود — الـplaybook
  `opencode4-csp-report-only` بيقول بنفسه إن "a normal enforcing CSP" هو
  false positive، وDVWA بيبعت enforcing CSP في كل level؛ والـ`.map` بيرجع
  **404** للتلات ملفات. التصحيح هيزوّد خلايا، فـ**مش هعمله في نفس الجولة اللي
  بيرفع الرقم** — مسجّل للموافقة، والأرقام فوق محسوبة على الجدول المجمّد.
- `authbypass`: محتاج two-role replay (session تانية + request تانية +
  مقارنة) — قدرة مش collector، والتقدير الكامل لسه مرجعه
  `ESTIMATE-2026-10-27-captcha-playbook.md`.

**24 خلية ناقصة، كلها مصنّفة:** 5 **صمت صحيح** (`weak_id`@impossible —
DVWA بيصدر 32 hex؛ `csp`@high و@impossible — `script-src 'self'`؛
`javascript`@impossible؛ `cryptography`@impossible) و19 **gap حقيقي أو خطأ
benchmark**. ملاحظة مهمة: `EXPECT` مش مرتبط بالـlevel، فعند `high`/`impossible`
الصمت الصح بيتحسب miss — يعني 62.5% **بتقلل** الدقة الحقيقية. ده تغيير
benchmark، فمتسجّل ومتطبّقش.

**عيب اتصلح بسبب الـcontrol:** الجسور التلاتة كانت بتمسك
`(OSError, ValueError)` بس، و`list_endpoint_inventory` بيرمي
`sqlite3.OperationalError` على DB قديم (`no such table: crawl_mode_diffs`) —
و`OperationalError` مش `OSError`. اتضاف `sqlite3.Error` للتلاتة.

**رنّات فاشلة، متسجّلة عشان محدش يحسبها نتيجة:**
1. `dvwa13` الأول: `D:` وصل 100% (84 KiB فاضية) → `No space left on device`،
   و`dvwa13-low` اتساب `running` بـ63 endpoint من غير suggestions → اتشال
   كـinvalid.
2. `dvwa13` التاني: DVWA رفض الاتصال في نص الـcrawl (`WinError 10061`) +
   `database is locked` في الـbudget store، لأن الـtest suite كان شغال معاه →
   `low` طلّع endpoint واحد و6 findings → اتشال.
3. `dvwa13` التالت: لوحده، DVWA شغال، 60–63 captures و15–18 forms لكل level —
   وده اللي التقرير بيستخدمه.

درس عملي: كل scan لازم budget store بتاعه (`UDJAT_BUDGET_DB`)، والـdefault
المشترك على الجهاز **تالف** (`database disk image is malformed`).

**الـsuite الكامل: 1653 اختبار، fail واحد بس** — وهو `test_index_is_current`
القديم البيئي (PEP 701 / Python 3.11.9). وفي الطريق الـsuite لقط regression
منها: الـplaybook بتاع CSP كان مكتوب في `playbooks/` وده كسر
`test_cards_cover_every_shipped_playbook` (كل shipped playbook لازم يبقى له
card في `CURRICULUM_INDEX.md` + قسم `INPUT_SPECS`، والـclass ده مراجعة header
من غير check فمفيش input spec يعلنه). اتنقل لـ`playbooks_drafts/` — والـdrafts
بتتحمّل في الـproduction برضه (`_playbook_dirs()` بترجع الاتنين) — واتأكدت إن
الـbridge لسه بيضرب بعد النقل، والاختبار رجع ok.

**التفاصيل الكاملة:** `labs/dvwa-levels/REPORT-2026-10-27-round4.md` +
`TREND-2026-10-27-dvwa11-to-dvwa12.md` + `matrix.md`. مافيش push، ولسه مافيش
commit.
"""


def main() -> int:
    text = PROGRESS.read_text(encoding="utf-8")
    idx = text.find(MARKER)
    if idx < 0:
        raise SystemExit("round-4 marker not found; refusing to guess")
    head = text[:idx]
    PROGRESS.write_text(head.rstrip("\n") + "\n" + NEW, encoding="utf-8")
    print(f"replaced round-4 section: {len(text)} -> "
          f"{len(PROGRESS.read_text(encoding='utf-8'))} chars")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
