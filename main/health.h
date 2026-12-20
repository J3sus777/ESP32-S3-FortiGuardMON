#pragma once

#include <cstddef>

// Стан джерел даних: чи вдається плато отримувати стрічки Fortinet. Якщо джерело недоступне тиждень —
// сповіщення власнику і в групу; коли дані знову надходять — сповіщення про відновлення.
enum HealthSrc {
    kSrcFirmware = 0,   // support.fortinet.com/rss/firmware.xml — нові прошивки
    kSrcPsirt,          // FortiGuard PSIRT (ir.xml) — нові вразливості
    kSrcLifecycle,      // support.fortinet.com/rss/Software.xml — Product Lifecycle
    kSrcCount
};

void health_init();                                   // після storage_init
void health_report(HealthSrc src, bool ok, const char *err);
void health_mem_tick();                               // перевірка пам'яті (раз на kMemCheckMs)
// {"src":[{"n":"…","url":"…","ok":true,"last_ok":"…","since":"…","err":"…"},…],"rss_ok":true,
//  "mem":{"ok":true,"why":"…","free":…,"total":…,"min":…,"blk":…,"ps":…,"ps_total":…},"ok":true}
void health_json(char *buf, size_t size);
// «В нормі» або «Спостерігаються проблеми з отриманням даних: …» (HTML-безпечний текст) — для /status
void health_rss_text(char *buf, size_t size);
// Підсумок як на вкладці «Стан» (HTML Telegram): «✅ Проблем не виявлено», пояснення і стан кожного джерела — для /system
void health_summary_text(char *buf, size_t size);

// «Перевірка синхронізації» у веб-інтерфейсі: завантажити стрічки групи у фоні й повідомити результат.
// grp: 0 — support.fortinet.com (прошивки + Product Lifecycle), 1 — FortiGuard PSIRT
bool health_test_start(int grp);                     // false — уже триває
int health_test_result(int grp, char *text, size_t size);   // 0 — не запускали, 1 — триває, 2 — успіх, 3 — помилка
// «Надіслати тестове повідомлення»: стан синхронізації групи — власнику і в групу. false — Telegram не налаштовано
bool health_send_test(int grp);
