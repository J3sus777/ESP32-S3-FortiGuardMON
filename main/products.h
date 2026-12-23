// Реєстр продуктів: усе, що відрізняє один продукт від іншого, — в одному місці (products.cpp).
// Новий продукт: рядок у kProducts, рядок(и) у kPlatforms, значення в enum Product / FwProduct (у кінець).
#pragma once

#include <cstddef>
#include <cstdint>

// Продукти (групи) — для налаштувань, команд Telegram, сповіщень і веб-інтерфейсу.
// Номери зберігаються в NVS (звіт вразливостей, маски) і в кнопках Telegram ("f:N", "c:N", "v:N:…"):
// не змінювати порядок, нові — лише в кінець.
enum Product : uint8_t {
    kFortiOS = 0,
    kFortiSwitch = 1,
    kFortiClient = 2,
    kFortiAuth = 3,
    kFortiMgr = 4,
    kFortiNac = 5,
    kFortiWeb = 6,
    kFortiAnalyzer = 7,
    kFortiSiem = 8,
    kFortiPam = 9,
    kFortiSoar = 10,
    kProductCount = 11,
};

// Записи стрічки прошивок (FortiClient — чотири окремі продукти-платформи). Номери зберігаються в NVS
// (актуальні релізи, дати Product Lifecycle, очікувані Release Notes): нові — лише в кінець.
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
    kProdCount = 14,
};
static_assert(kProductCount <= 16 && kProdCount <= 16, "маски продуктів — uint16_t");

// Платформи FortiClient: біти FosSettings::fct_plat (біт i — продукт kProdFctWindows + i)
constexpr int kFctPlatCount = 4;
constexpr uint8_t kFctPlatAll = 0x0F;

// Звідки брати версії гілок, яких немає у стрічці прошивок
enum BranchSrc : uint8_t {
    kBrFeed = 0,      // лише стрічка (у ній усі гілки)
    kBrFollowFos,     // гілки FortiOS зі стрічки; версії — зі сторінок гілок docs.fortinet.com (FortiSwitchOS)
    kBrFctDocs,       // найновіші гілки й версії всіх платформ зі сторінок docs.fortinet.com (FortiClient)
    kBrDocs,          // гілки й версії зі сторінок продукту на docs.fortinet.com (FortiNAC-F, FortiSIEM)
};

// Посилання наприкінці повідомлень про релізи продукту
enum ProdLink : uint8_t {
    kLinkUpgradePath = 1 << 0,   // Upgrade Path Tool + сумісність з FortiManager / FortiAnalyzer
    kLinkFortiLink = 1 << 1,     // FortiLink Compatibility
    kLinkFmgCompat = 1 << 2,     // сумісність FortiManager з FortiGate
    kLinkFazCompat = 1 << 3,     // сумісність FortiAnalyzer з FortiGate
};

struct ProductInfo {
    const char *name;          // у повідомленнях, меню і на кнопках: "FortiSwitchOS"
    const char *web;           // ключ форми й JSON релізів: "fsw", "fsw_latest" (FortiOS — "fos" і "latest")
    const char *web_ps;        // ключ форми й JSON вразливостей ("enabled" у FortiOS — історично)
    const char *recent_json;   // ключ останніх вразливостей у JSON: "recent_sw"
    // CSAF / текст оголошення: назва продукту окремим словом, без хмарних і суміжних продуктів (csaf_skip — суфікси
    // одразу після назви, nullptr у кінці)
    const char *csaf;
    const char *const *csaf_skip;
    const char *fgd[kFctPlatCount];   // назви у списку fortiguard.fortinet.com/psirt?product=… (за платформами)
    const char *note;          // уточнення у фільтрі вразливостей: " (без FortiManager Cloud)"
    // NVS: колишні окремі прапорці (лише для міграції в маски) і «останні» вразливості
    const char *nvs_fw_on;
    const char *nvs_ps_on;
    const char *nvs_recent;
    const char *nvs_recent_seed;
    uint8_t first;             // перший FwProduct продукту
    uint8_t nplat;             // скільки FwProduct (платформ) у продукту
    uint8_t branches;          // BranchSrc
    const char *docs_url;      // kBrDocs / kBrFollowFos / kBrFctDocs: сторінка продукту (+ "X.Y" — сторінка гілки)
    const char *docs_doc;      // "/document/fortinac-f/" — посилання на документи продукту
    const char *docs_product;  // "/product/fortinac-f/" — посилання на гілки продукту
    int8_t docs_newest;        // kBrDocs: скільки найновіших гілок (0 — усі)
    uint8_t links;             // ProdLink
};

struct PlatformInfo {
    const char *feed_prefix;   // початок назви в стрічці: "FortiOS 7.6.9", "FortiClientMac 7.4.9"
    const char *name;          // для повідомлень: "FortiClient macOS"
    const char *plat;          // платформа FortiClient ("" — немає)
    const char *rn_prefix;     // Release Notes: rn_prefix + версія + rn_suffix
    const char *rn_suffix;
    const char *rn_suffix_old; // для гілок до rn_old_below (major*100+minor); nullptr — немає
    int rn_old_below;
    const char *rn_title;      // у <title> сторінки Release Notes: "… | FortiOS 7.6.9 | …"
    const char *lc_name;       // назва в Product Lifecycle (Software.xml)
    const char *seed_key;      // NVS: перший запуск уже був
    const char *docs_seed_key; // NVS: версії з docs.fortinet.com уже запам'ятовано (nullptr — docs не використовуємо)
    uint8_t group;             // Product
};

extern const ProductInfo kProducts[kProductCount];
extern const PlatformInfo kPlatforms[kProdCount];
// Порядок показу продуктів (меню й кнопки Telegram, довідка) — як у веб-інтерфейсі
extern const uint8_t kProductOrder[kProductCount];

inline uint16_t product_bit(int p) { return static_cast<uint16_t>(1u << p); }
constexpr uint16_t kAllProducts = static_cast<uint16_t>((1u << kProductCount) - 1);

// Маска FwProduct продукту
uint16_t product_platforms_mask(int p);
// Продукт за назвою з CSAF ("FortiOS 7.4", "FortiClientMac", "FortiManager Cloud" — ні). -1 — не відстежуємо.
// plat — біти платформ FortiClient (kFctPlatAll — назва без платформи)
int product_of_csaf_name(const char *s, uint8_t *plat = nullptr);
// Назва s починається з name окремим словом: "FortiOS", "FortiOS 7.2 …", "FortiOS/…", "FortiOS-6K7K …"
bool product_name_is(const char *s, const char *name);
// Повідомлення «продукт версія» («FortiOS 6.0.12», «fortigate v7.4.8», «FortiClient EMS 7.4.3»): нічого зайвого, версія —
// рівно три числа; регістр, пробіли й дефіси в назві не важливі. plat — біт платформи FortiClient (0 — не вказано).
// false — не такий текст або продукт не відстежуємо
bool product_version_parse(const char *text, int *prod, uint8_t *plat, char *ver, size_t size);
// Таблиці узгоджені (configASSERT під час запуску)
bool products_valid();
// Маска «сповіщати» (біти Product) з NVS key. Ключа ще немає — збирається з колишніх окремих прапорців продуктів
// (psirt: nvs_ps_on, інакше nvs_fw_on; немає прапорця — увімкнено), зберігається, а старі ключі стираються
uint16_t products_load_notify(const char *key, bool psirt);
