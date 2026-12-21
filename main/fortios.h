// Моніторинг релізів FortiOS, FortiSwitchOS, FortiClient, FortiAuthenticator, FortiNAC-F, FortiWeb, FortiManager, FortiAnalyzer, FortiSIEM, FortiPAM і FortiSOAR: стрічка Fortinet «Firmware Updates» -> нові версії -> Telegram
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "config.h"

// Продукти в стрічці (FortiClient — чотири окремі продукти-платформи)
enum FwProduct : uint8_t {
    kProdFortiOS = 0,
    kProdFortiSwitch = 1,
    kProdFctWindows = 2,
    kProdFctMac = 3,
    kProdFctLinux = 4,
    kProdFctEms = 5,
    kProdFortiAuth = 6,
    kProdFortiMgr = 7,
    kProdFortiNac = 8,
    kProdFortiWeb = 9,
    kProdFortiAnalyzer = 10,
    kProdFortiSiem = 11,
    kProdFortiPam = 12,
    kProdFortiSoar = 13,
    kProdCount = 14,   // біти продуктів — uint16_t
};

// Групи для команд, сповіщень і веб-інтерфейсу
enum FwGroup : uint8_t {
    kGrpFortiOS = 0,
    kGrpFortiSwitch = 1,
    kGrpFortiClient = 2,
    kGrpFortiAuth = 3,
    kGrpFortiMgr = 4,
    kGrpFortiNac = 5,
    kGrpFortiWeb = 6,
    kGrpFortiAnalyzer = 7,
    kGrpFortiSiem = 8,
    kGrpFortiPam = 9,
    kGrpFortiSoar = 10,
    kGrpCount = 11,
};

// Платформи FortiClient: біти FosSettings::fct_plat (біт i — продукт kProdFctWindows + i)
constexpr int kFctPlatCount = 4;
constexpr uint8_t kFctPlatAll = 0x0F;

struct FosSettings {
    uint32_t interval_min;
    uint8_t stale_months;   // гілка застаріла, якщо немає релізів понад стільки місяців (0 — не перевіряти)                         // як часто перевіряти стрічку
    char branches[cfg::kFosBranchesMaxLen + 1];    // гілки FortiOS: "7.4, 7.6, 8.0"; "" — усі
    bool fips;                                     // сповіщати також про FIPS-CC збірки
    bool fos;                                      // сповіщати про релізи FortiOS
    bool fsw;                                      // сповіщати про релізи FortiSwitchOS
    char fsw_branches[cfg::kFosBranchesMaxLen + 1];   // гілки FortiSwitchOS; "" — усі
    bool fct;                                      // сповіщати про релізи FortiClient
    char fct_branches[cfg::kFosBranchesMaxLen + 1];   // гілки FortiClient; "" — найновіші (kFctDocsBranches)
    uint8_t fct_plat;                              // платформи FortiClient (kFctPlatAll — усі)
    bool fac;                                      // сповіщати про релізи FortiAuthenticator
    char fac_branches[cfg::kFosBranchesMaxLen + 1];   // гілки FortiAuthenticator; "" — усі
    bool fmg;                                      // сповіщати про релізи FortiManager
    char fmg_branches[cfg::kFosBranchesMaxLen + 1];   // гілки FortiManager; "" — усі
    bool nac;                                      // сповіщати про релізи FortiNAC-F
    char nac_branches[cfg::kFosBranchesMaxLen + 1];   // гілки FortiNAC-F; "" — усі з docs.fortinet.com
    bool fwb;                                      // сповіщати про релізи FortiWeb
    char fwb_branches[cfg::kFosBranchesMaxLen + 1];   // гілки FortiWeb; "" — усі
    bool faz;                                      // сповіщати про релізи FortiAnalyzer
    char faz_branches[cfg::kFosBranchesMaxLen + 1];   // гілки FortiAnalyzer; "" — усі
    bool siem;                                     // сповіщати про релізи FortiSIEM
    char siem_branches[cfg::kFosBranchesMaxLen + 1];   // гілки FortiSIEM; "" — kSiemDocsBranches найновіших
    bool pam;                                      // сповіщати про релізи FortiPAM
    char pam_branches[cfg::kFosBranchesMaxLen + 1];   // гілки FortiPAM; "" — усі
    bool soar;                                     // сповіщати про релізи FortiSOAR (усі гілки)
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
// Надіслати найновіший реліз групи (FwGroup) у Telegram (перевірка формату сповіщення); false — даних ще немає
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

// Чи проходить гілка FortiOS X.Y фільтр гілок з налаштувань (фільтр порожній — так)
bool fortios_branch_allowed(int maj, int min);
// Те саме для FortiSwitchOS: фільтр гілок FortiSwitchOS, а якщо він порожній — фільтр FortiOS
bool fortios_fsw_branch_allowed(int maj, int min);
// FortiClient: фільтр гілок FortiClient (порожній — так)
bool fortios_fct_branch_allowed(int maj, int min);
// FortiAuthenticator: фільтр гілок FortiAuthenticator (порожній — так)
bool fortios_fac_branch_allowed(int maj, int min);
// FortiManager: фільтр гілок FortiManager (порожній — так)
bool fortios_fmg_branch_allowed(int maj, int min);
// FortiNAC-F: фільтр гілок FortiNAC-F (порожній — так)
bool fortios_nac_branch_allowed(int maj, int min);
// FortiWeb: фільтр гілок FortiWeb (порожній — так)
bool fortios_fwb_branch_allowed(int maj, int min);
// FortiAnalyzer: фільтр гілок FortiAnalyzer (порожній — так)
bool fortios_faz_branch_allowed(int maj, int min);
// FortiSIEM / FortiPAM: фільтр гілок (порожній — так)
bool fortios_siem_branch_allowed(int maj, int min);
bool fortios_pam_branch_allowed(int maj, int min);
// Вибрані платформи FortiClient (біти kFctPlat…) — для релізів і вразливостей
uint8_t fortios_fct_platforms();
