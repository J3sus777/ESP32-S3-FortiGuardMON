// Вразливості FortiOS, FortiSwitchOS, FortiClient, FortiAuthenticator, FortiNAC-F, FortiWeb, FortiManager, FortiAnalyzer, FortiSIEM, FortiPAM і FortiSOAR: стрічка FortiGuard PSIRT (ir.xml) + CSAF кожного оголошення -> Telegram
#pragma once

#include <cstddef>
#include <cstdint>

#include "products.h"
#include "sdkconfig.h"

struct PsirtSettings {
    uint16_t notify;      // біти Product: сповіщати про нові вразливості продукту (NVS "ps_notify"; FortiClient — вибрані платформи)
    uint8_t min_cvss10;   // мінімальний CVSS × 10 (0 — усі)
    uint32_t interval_min;   // як часто перевіряти стрічку PSIRT (окремо від релізів)
};

void psirt_init();
#if CONFIG_FG_TEST_HOOKS
// Тестова пачка: n (1–kPsirtMaxItems) фіктивних сповіщень у чергу Telegram (окрема задача). false — уже триває
bool psirt_test_burst(int n);
// Забути n найновіших відомих оголошень — наступна перевірка надішле їх справжнім шляхом. Повертає, скільки забуто
int psirt_test_forget(int n);
// Зменшити збережену дату перегляду n оголошень — наступна перевірка вважатиме їх оновленими. Повертає, скільки змінено
int psirt_test_rev(int n);
#endif

void psirt_get_settings(PsirtSettings *out);
bool psirt_save_settings(const PsirtSettings &in, char *err, size_t err_size);

// Перевірка (викликає задача fortios разом із релізами).
// -1 — помилка, 0 — вимкнено, 1 — успіх; summary — підсумок одним рядком
int psirt_run(char *summary, size_t size);
// Звірити каталог CISA KEV з версіями обладнання (вкладка «Звіт») і сповістити про нові збіги. Після psirt_run(), задача
// fortios; сама вирішує, чи час: раз на добу або коли змінилися каталог, версії чи вмикачі продуктів
void psirt_kev_check();
void psirt_reset_history();   // виконується під час наступної перевірки
// Надіслати найновішу вразливість продукту у Telegram (тест формату); false — даних ще немає
bool psirt_request_test(int prod);
void psirt_poll_test();       // виконує запит тесту (викликає задача перевірки)

void psirt_recent_text(int prod, char *buf, size_t size);   // для кнопок продуктів під /CVE
bool psirt_json(char *buf, size_t size);                    // для веб-інтерфейсу
void psirt_status_text(char *buf, size_t size);             // для /CVE (останні 5 за продуктами)
void psirt_check_lines(char *buf, size_t size);             // стан перевірки PSIRT — для /System
void psirt_filter_text(char *buf, size_t size);             // кнопка «CVE фільтр» під /System

// ---- Загальний звіт вразливостей за версіями обладнання ----
enum RepFreq : uint8_t { kRepOff = 0, kRepDaily = 1, kRepWeekly = 2, kRepMonthly = 3 };
struct ReportSettings {
    uint8_t freq;                  // RepFreq
    char ver[kProductCount][40];        // версії обладнання через кому ("7.4.8, 7.2.11"); "" — не звітувати
    // Коли надсилати (місцевий час); поля після ver — сумісність зі збереженими раніше налаштуваннями
    uint8_t hour, minute;          // 0–23, 0–59
    uint8_t wday;                  // раз на тиждень: 1 — понеділок … 7 — неділя
    uint8_t mday;                  // раз на місяць: 1–31 (якщо днів у місяці менше — останній день)
};
void report_get_settings(ReportSettings *out);
// Версії продукту з налаштувань ("7.4.8, 7.2.11"), до cfg::kRepMaxVersions; повертає кількість, -1 — помилка формату
int report_split(const char *in, char out[][16], int max);
// Версії звіту, ввімкнені на вкладці «Звіт». Плановий звіт складається лише з них. Повний за запитом надсилає повну
// версію завжди, а коротку після неї — якщо вона ввімкнена
constexpr uint8_t kRepPartFull = 1;    // повна: Critical/High та Medium/Low
constexpr uint8_t kRepPartBrief = 2;   // коротка: «Потребує оновлення»
constexpr uint8_t kRepPartAll = kRepPartFull | kRepPartBrief;
// clear — автоочищення звіту, хвилин, як його ввели ("0" — вимкнено); nullptr — не змінювати. parts — ввімкнені версії
// (kRepPart…), -1 — не змінювати. Помилка в будь-якому полі — не зберігається нічого
bool report_save_settings(const ReportSettings &in, char *err, size_t err_size, const char *clear = nullptr,
                          int parts = -1);
// Результат report_request
enum RepReq {
    kRepReqOk,             // формування запущено
    kRepReqBusy,           // звіт уже формується
    kRepReqSchedPending,   // плановий звіт сформовано, його частини ще доставляються — ручний перервав би відстеження
    kRepReqVerBusy,        // виконується запит вразливостей версії (psirt_ver_request) або звірка з CISA KEV
    kRepReqNoPw,           // не задано пароль звіту (auth_has_reppw: без нього звіт не надсилається нікому)
};
enum RepKind : uint8_t {
    kRepFull,   // Critical/High, потім Medium/Low, наприкінці — короткий; що саме з цього — kRepPart…
    kRepHigh,   // Critical та High
    kRepLow,    // Medium та Low
    kRepUpdate, // короткий («Need Update»): лише версії, про які є що сказати, без рядків вразливостей
};
// Сформувати звіт: приходить власнику і в групу, звідки б його не замовили
RepReq report_request(RepKind kind);
// Вразливості версії продукту («FortiOS 6.0.12») — у фоні, відповідь у chat. plat — біт платформи FortiClient (0 —
// вибрані в налаштуваннях). false — виконується звіт або попередній такий запит
bool psirt_ver_request(const char *chat, int prod, uint8_t plat, const char *ver);
// Формується звіт, виконується запит версії або звірка з CISA KEV: psirt_ver_request() поверне false
bool psirt_busy();
// Останні cfg::kSevListMax вразливостей продукту одного рівня (lvl: 4 Critical, 3 High, 2 Medium, 1 Low) з
// fortiguard.fortinet.com — у фоні, відповідь у chat. false — попередній такий запит ще виконується
bool psirt_sev_request(const char *chat, int prod, int lvl);
// Веб: «Останні 5 <рівень>» продукту (lvl 1 Low … 4 Critical) у JSON: state ready (items як у /api/psirt) / loading / error
bool psirt_sev_web(int prod, int lvl, char *buf, size_t size);
void report_tick();                                          // розклад (викликати раз на кілька секунд)
bool report_json(char *buf, size_t size);
// /reportstatus (brief = false) і рядки для /status (brief = true)
// brief — стан і розклад для /System; інакше — версії обладнання для /Report
void report_status_text(char *buf, size_t size, bool brief);
// Кнопка «Report фільтр» під /System: версії обладнання, задані для звіту
void report_filter_text(char *buf, size_t size);
