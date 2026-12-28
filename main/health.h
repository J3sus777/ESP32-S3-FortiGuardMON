#pragma once

#include <cstddef>

// Стан джерел даних: чи вдається плато отримувати стрічки Fortinet. Якщо джерело недоступне тиждень —
// сповіщення власнику і в групу; коли дані знову надходять — сповіщення про відновлення.
// Окремо — «змінився формат»: сторінка завантажилась (HTTP 200), але розібрати її не вдалося. Мережа тут ні до чого,
// тож чекати тиждень немає сенсу: сповіщення після kHealthFmtAlertCount таких збоїв поспіль.
enum HealthSrc {
    kSrcFirmware = 0,   // support.fortinet.com/rss/firmware.xml — нові прошивки
    kSrcPsirt,          // FortiGuard PSIRT (ir.xml) — нові вразливості
    kSrcLifecycle,      // support.fortinet.com/rss/Software.xml — Product Lifecycle
    kSrcDocs,           // docs.fortinet.com — гілки продуктів, Release Notes, FortiLink Compatibility
    kSrcPsirtList,      // fortiguard.fortinet.com/psirt?product=… — списки оголошень (звіт, «Останні 5 …»)
    kSrcCsaf,           // filestore.fortinet.com/…/csaf_*.json — подробиці оголошення (продукти, CVSS, CVE)
    kSrcKev,            // raw.githubusercontent.com/cisagov/kev-data — каталог CISA KEV (експлуатовані вразливості)
    kSrcCount
};

void health_init();                                   // після storage_init
// fmt — HTTP 200, але вміст не розпізнано (схоже, Fortinet змінив формат сторінки)
void health_report(HealthSrc src, bool ok, const char *err, bool fmt = false);
void health_mem_tick();                               // перевірка пам'яті (раз на kMemCheckMs)
// {"src":[{"id":"…","n":"…","url":"…","site":"…","ok":true,"last_ok":"…","since":"…","err":"…"},…],"rss_ok":true,
//  "mem":{"ok":true,"why":"…","free":…,"total":…,"min":…,"blk":…,"ps":…,"ps_total":…},"ok":true}
void health_json(char *buf, size_t size);
// «В нормі» або «Спостерігаються проблеми з отриманням даних: …» (HTML-безпечний текст) — для /status
void health_rss_text(char *buf, size_t size);
// Підсумок як на вкладці «Стан» (HTML Telegram): «✅ Проблем не виявлено», пояснення і стан кожного джерела — для /system
void health_summary_text(char *buf, size_t size);

// «Перевірка синхронізації» у веб-інтерфейсі: завантажити стрічки групи у фоні й повідомити результат.
// grp: 0 — support.fortinet.com (прошивки + Product Lifecycle + docs.fortinet.com), 1 — FortiGuard PSIRT
bool health_test_start(int grp);                     // false — уже триває
int health_test_result(int grp, char *text, size_t size);   // 0 — не запускали, 1 — триває, 2 — успіх, 3 — помилка
// «Надіслати тестове повідомлення»: стан синхронізації групи — власнику і в групу. false — Telegram не налаштовано
bool health_send_test(int grp);

// ---------------------------------------------------------------------------
// Нагляд за задачами: задача, що не відзначалася довше за свій поріг, вважається завислою — плата
// перезапускається, а причину (назву задачі) повідомлення про запуск покаже вже після перезапуску.
// ---------------------------------------------------------------------------
enum HealthTask {
    kTaskFortios = 0,   // перевірки релізів і вразливостей (постійна)
    kTaskTelegram,      // надсилання й обробка команд (постійна)
    kTaskTgPoll,        // long polling getUpdates (постійна)
    kTaskReport,        // звіт вразливостей (на час звіту)
    kTaskCveSev,        // «Останні 5 Critical / High / …» (на час запиту)
    kTaskOta,           // оновлення прошивки (на час оновлення)
    kTaskCount
};
void health_task_beat(HealthTask t);   // «жива»; перша відмітка вмикає нагляд
void health_task_done(HealthTask t);   // тимчасова задача завершилась — нагляд вимкнено
void health_task_tick();               // з головного циклу: перевірити відмітки (перезапуск, якщо задача зависла)
// Чому плату перезапущено наглядом за задачами ("" — не наглядом); читається один раз після запуску
const char *health_watchdog_note();
