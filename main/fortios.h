// Моніторинг релізів FortiOS, FortiSwitchOS, FortiClient, FortiAuthenticator, FortiNAC-F, FortiWeb, FortiManager, FortiAnalyzer, FortiSIEM, FortiPAM і FortiSOAR: стрічка Fortinet «Firmware Updates» -> нові версії -> Telegram
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "config.h"
#include "products.h"

struct FosSettings {
    uint32_t interval_min;   // як часто перевіряти стрічку
    uint8_t stale_months;    // гілка застаріла, якщо немає релізів понад стільки місяців (0 — не перевіряти)
    bool fips;               // сповіщати також про FIPS-CC збірки FortiOS
    uint16_t notify;         // біти Product: сповіщати про нові релізи продукту (NVS "fw_notify")
    uint8_t fct_plat;        // платформи FortiClient (kFctPlatAll — усі)
};

void fortios_init();
void fortios_start();

void fortios_get_settings(FosSettings *out);
// false + err — невалідні значення (нічого не збережено)
bool fortios_save_settings(const FosSettings &in, char *err, size_t err_size);

// Перевірити зараз. reply_chat — куди надіслати результат (nullptr — лише веб-інтерфейс).
// false — перевірка вже триває.
// Найновіша відома версія гілки maj.min продукту (FwProduct) — для звіту вразливостей. note — «гілка застаріла: …»
// або «підтримка до …». false — даних про гілку немає
bool fortios_branch_newest(int prod, int maj, int min, char *ver, size_t vsize, char *note, size_t nsize);

// scope: 0 — релізи і вразливості (/check), 1 — лише релізи, 2 — лише вразливості
bool fortios_request_check(const char *reply_chat, int scope = 0);
// 0 — не було, 1 — триває, 2 — успіх, 3 — помилка; text — підсумок
int fortios_check_result(char *text, size_t size);
// Надіслати найновіший реліз групи (Product) у Telegram (перевірка формату сповіщення); false — даних ще немає
bool fortios_request_resend(int grp);
// Забути відомі релізи: наступна перевірка запам'ятає поточні без сповіщень
void fortios_reset_history();

void fortios_status_text(char *buf, size_t size);              // для /Firmware (над кнопками продуктів)
void fortios_check_lines(char *buf, size_t size);              // стан перевірки релізів — для /System
void fortios_filter_text(char *buf, size_t size);              // кнопка «Firmware фільтр» під /System
void fortios_fct_plat_text(char *buf, size_t size);            // "Windows, macOS, Linux, EMS" — вибрані платформи
int64_t fortios_ps_next_sec();                                 // до наступної перевірки PSIRT, с (-1 — невідомо)
void fortios_latest_text(int grp, char *buf, size_t size);     // для /fortios, /fortiswitchos, /forticlient, /fortiauthenticator, /fortimanager, /fortinac, /fortiweb, /fortianalyzer, /fortisiem, /fortipam, /fortisoar
bool fortios_json(char *buf, size_t size);                     // для веб-інтерфейсу

// Вибрані платформи FortiClient (біти kFctPlat…) — для релізів і вразливостей
uint8_t fortios_fct_platforms();
