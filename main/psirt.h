// Вразливості FortiOS, FortiSwitchOS, FortiClient, FortiAuthenticator, FortiNAC-F, FortiWeb, FortiManager, FortiAnalyzer, FortiSIEM, FortiPAM і FortiSOAR: стрічка FortiGuard PSIRT (ir.xml) + CSAF кожного оголошення -> Telegram
#pragma once

#include <cstddef>
#include <cstdint>

enum PsProduct : uint8_t {
    kPsFortiOS = 0,
    kPsFortiSwitch = 1,
    kPsFortiClient = 2,
    kPsFortiAuth = 3,
    kPsFortiMgr = 4,
    kPsFortiNac = 5,
    kPsFortiWeb = 6,
    kPsFortiAnalyzer = 7,
    kPsFortiSiem = 8,
    kPsFortiPam = 9,
    kPsFortiSoar = 10,
    kPsCount = 11,   // біти продуктів — uint8_t
};

struct PsirtSettings {
    bool enabled;         // сповіщати про нові вразливості FortiOS
    bool fsw;             // сповіщати про нові вразливості FortiSwitchOS
    bool fct;             // сповіщати про нові вразливості FortiClient (вибрані платформи)
    bool fac;             // сповіщати про нові вразливості FortiAuthenticator
    bool fmg;             // сповіщати про нові вразливості FortiManager
    bool nac;             // сповіщати про нові вразливості FortiNAC-F
    bool fwb;             // сповіщати про нові вразливості FortiWeb
    bool faz;             // сповіщати про нові вразливості FortiAnalyzer
    bool siem;            // сповіщати про нові вразливості FortiSIEM
    bool pam;             // сповіщати про нові вразливості FortiPAM
    bool soar;            // сповіщати про нові вразливості FortiSOAR
    uint8_t min_cvss10;   // мінімальний CVSS × 10 (0 — усі)
    uint32_t interval_min;   // як часто перевіряти стрічку PSIRT (окремо від релізів)
};

void psirt_init();

void psirt_get_settings(PsirtSettings *out);
bool psirt_save_settings(const PsirtSettings &in, char *err, size_t err_size);

// Перевірка (викликає задача fortios разом із релізами).
// -1 — помилка, 0 — вимкнено, 1 — успіх; summary — підсумок одним рядком
int psirt_run(char *summary, size_t size);
void psirt_reset_history();   // виконується під час наступної перевірки
// Надіслати найновішу вразливість продукту у Telegram (тест формату); false — даних ще немає
bool psirt_request_test(int prod);
void psirt_poll_test();       // виконує запит тесту (викликає задача перевірки)

void psirt_recent_text(int prod, char *buf, size_t size);   // для /cvefortios, /cvefortiswitchos, /cveforticlient, /cvefortiauthenticator, /cvefortimanager, /cvefortinac, /cvefortiweb, /cvefortianalyzer, /cvefortisiem, /cvefortipam, /cvefortisoar
bool psirt_json(char *buf, size_t size);                    // для веб-інтерфейсу
void psirt_status_text(char *buf, size_t size);             // для /CVE (останні 5 за продуктами)
void psirt_check_lines(char *buf, size_t size);             // стан перевірки PSIRT — для /System
void psirt_filter_text(char *buf, size_t size);             // кнопка «CVE фільтр» під /System

// ---- Загальний звіт вразливостей за версіями обладнання ----
enum RepFreq : uint8_t { kRepOff = 0, kRepDaily = 1, kRepWeekly = 2, kRepMonthly = 3 };
struct ReportSettings {
    uint8_t freq;                  // RepFreq
    char ver[kPsCount][40];        // версії обладнання через кому ("7.4.8, 7.2.11"); "" — не звітувати
    // Коли надсилати (місцевий час); поля після ver — сумісність зі збереженими раніше налаштуваннями
    uint8_t hour, minute;          // 0–23, 0–59
    uint8_t wday;                  // раз на тиждень: 1 — понеділок … 7 — неділя
    uint8_t mday;                  // раз на місяць: 1–31 (якщо днів у місяці менше — останній день)
};
void report_get_settings(ReportSettings *out);
bool report_save_settings(const ReportSettings &in, char *err, size_t err_size);
// Сформувати звіт: minor=false — Critical і High, true — Medium і Low. chat == nullptr — власнику і в групу.
// false — звіт уже формується
// false — звіт уже формується або не задано пароль звіту (auth_has_reppw: без нього звіт не надсилається нікому)
bool report_request(const char *chat, bool minor);
// Останні cfg::kSevListMax вразливостей продукту одного рівня (lvl: 4 Critical, 3 High, 2 Medium, 1 Low) з
// fortiguard.fortinet.com — у фоні, відповідь у chat. false — попередній такий запит ще виконується
bool psirt_sev_request(const char *chat, int prod, int lvl);
void report_tick();                                          // розклад (викликати раз на кілька секунд)
bool report_json(char *buf, size_t size);
// /reportstatus (brief = false) і рядки для /status (brief = true)
// brief — стан і розклад для /System; інакше — версії обладнання для /Report
void report_status_text(char *buf, size_t size, bool brief);
// Кнопка «Report фільтр» під /System: версії обладнання, задані для звіту
void report_filter_text(char *buf, size_t size);
