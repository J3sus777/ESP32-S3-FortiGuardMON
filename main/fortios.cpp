#include "fortios.h"

#include <atomic>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "health.h"
#include "https.h"
#include "net.h"
#include "psirt.h"
#include "storage.h"
#include "telegram.h"
#include "time_sync.h"
#include "util.h"

static const char *TAG = "fortios";

// ---------------------------------------------------------------------------
// Продукти
// ---------------------------------------------------------------------------
static int grp_first_prod(int grp) { return grp >= 0 && grp < kProductCount ? kProducts[grp].first : static_cast<int>(kProdFortiOS); }
static uint16_t grp_mask(int grp) { return product_platforms_mask(grp); }

// ---------------------------------------------------------------------------
// Дані
// ---------------------------------------------------------------------------
constexpr size_t kVerLen = 16;     // "7.4.14"
constexpr size_t kTitleLen = 72;   // "FortiOS 7.4.4-FIPS-CC b9563-FIPS-CC-74-16"
constexpr size_t kBuildLen = 12;   // "B0253"
constexpr size_t kLatestMax = 72;   // гілки всіх продуктів (FortiOS ~6, FortiSwitchOS ~5, FortiClient 4 × ~4)

struct FosItem {
    char title[kTitleLen];
    char ver[kVerLen];
    char build[kBuildLen];
    int maj, min, pat;
    bool fips;
    bool docs;      // знайдено на docs.fortinet.com (Release Notes уже є; дати і збірки немає)
    uint8_t prod;
    int64_t ts;
    int64_t rn_ts;  // дата першої публікації Release Notes (Change log); 0 — невідома
    uint32_t hash;
};

struct Latest {   // найновіший звичайний (не FIPS) реліз гілки продукту
    char ver[kVerLen];
    char build[kBuildLen];
    uint8_t prod;
    int32_t maj, min, pat;
    int64_t ts;
    // Дата Release Notes: > 0 — з Change log (точна, показуємо); < 0 — мінус приблизна дата (час UUID v1 у посиланні
    // на PDF; лише для перевірки застарілості); 0 — невідома
    int64_t rn_ts;
};

struct Pending {   // реліз, чиї Release Notes ще не опубліковано
    char ver[kVerLen];
    uint8_t prod;
    int64_t since;
};

struct Branch {
    int maj, min;
};

static SemaphoreHandle_t s_mtx;
static FosSettings s_set;
static Latest s_latest[kLatestMax];   // зберігається в NVS: продукт може випасти зі стрічки (~100 останніх записів)
static size_t s_latest_n = 0;
static uint32_t *s_known;             // кільцевий список хешів назв (PSRAM), спільний для продуктів
static uint32_t s_known_n = 0;
static bool s_seeded[kProdCount];
static bool s_docs_seeded[kProdCount];   // версії продукту з docs.fortinet.com уже запам'ятовано
static char s_flc_url[128];              // актуальна адреса FortiLink Compatibility (NVS "fsw_flc")
static int64_t s_flc_checked_ms = 0;     // коли востаннє шукали на docs.fortinet.com (0 — ще ні)
// Product Lifecycle Fortinet (Software.xml): support — кінець розробки (End of Engineering Support; далі — лише
// критичні виправлення), eol — кінець підтримки (End of Support). 0 — невідомо (N/A)
struct FosEol {
    uint8_t prod;
    int16_t maj, min;
    int64_t support, eol;
};
constexpr size_t kEolMax = 96;   // гілки відстежуваних продуктів, підтримка яких не скінчилась понад 2 роки тому
static FosEol s_eol[kEolMax];
static size_t s_eol_n = 0;
static int64_t s_eol_ms = 0;   // коли востаннє оновлено (0 — ще ні)
// Коли востаннє дивилися гілки продукту на docs.fortinet.com (kBrFctDocs, kBrDocs; 0 — ще ні, перевірити наступного разу)
static int64_t s_docs_ms[kProductCount];
static Pending s_pend[cfg::kRnPendingMax];
static size_t s_pend_n = 0;
static int64_t s_last_check_ts = 0;
static int64_t s_last_ok_ts = 0;
static int64_t s_next_check_ms = 0;
static bool s_docs_retry = false;     // найближча перевірка релізів — повтор після збою docs.fortinet.com (під Guard)
static bool s_docs_fail = false;      // у поточній перевірці docs.fortinet.com відповів не на все (лише задача fortios)
static int s_docs_fails = 0;          // таких перевірок поспіль (лише задача fortios)
static int64_t s_ps_last_ms = 0;      // остання перевірка вразливостей (0 — ще не було)
static bool s_ps_failed = false;      // остання перевірка вразливостей не вдалася — повтор за kFosRetryMin
static int s_feed_items = 0;
static char s_last_err[96];
static char *s_result_text;   // підсумок останньої перевірки (PSRAM, kFosSumLen; під Guard)

static TaskHandle_t s_task;
static std::atomic<bool> s_check_req{false};
static std::atomic<int> s_check_scope{0};   // 0 — усе, 1 — лише релізи, 2 — лише вразливості
static std::atomic<uint16_t> s_resend_mask{0};   // біти груп (Product) для тестового надсилання
static std::atomic<bool> s_reset_req{false};
static std::atomic<bool> s_checking{false};
static std::atomic<int> s_result{0};
static char s_reply_chat[cfg::kChatIdMaxLen + 1];   // під s_mtx

namespace {
class Guard {
public:
    Guard() { xSemaphoreTake(s_mtx, portMAX_DELAY); }
    ~Guard() { xSemaphoreGive(s_mtx); }
    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
};
} // namespace

static int64_t mono_ms() { return esp_timer_get_time() / 1000; }

static void *ps_alloc(size_t n)
{
    void *p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : malloc(n);
}

static void rn_url(int prod, const char *ver, char *buf, size_t size)
{
    const PlatformInfo &pi = kPlatforms[prod];
    const char *suffix = pi.rn_suffix;
    int a = 0, b = 0;
    if (pi.rn_suffix_old && sscanf(ver, "%d.%d", &a, &b) == 2 && a * 100 + b < pi.rn_old_below) {
        suffix = pi.rn_suffix_old;   // старі гілки — інша адреса Release Notes
    }
    snprintf(buf, size, "%s%s%s", pi.rn_prefix, ver, suffix);
}

static void append_update_path(char *buf, size_t size);

// Посилання наприкінці повідомлень про нові й актуальні версії групи
static void append_group_links(int grp, char *buf, size_t size)
{
    const uint8_t links = grp >= 0 && grp < kProductCount ? kProducts[grp].links : 0;
    if (links & kLinkUpgradePath) {
        append_update_path(buf, size);
    }
    if (links & kLinkFmgCompat) {
        util_append(buf, size, "\n🔗 <a href=\"%s\">Посилання на перевірку сумісності FortiManager з FortiGate</a>",
                    cfg::kCompatToolUrl);
    }
    if (links & kLinkFazCompat) {
        util_append(buf, size, "\n🔗 <a href=\"%s\">Посилання на перевірку сумісності FortiAnalyzer з FortiGate</a>",
                    cfg::kFazCompatUrl);
    }
    if (links & kLinkFortiLink) {
        char url[sizeof(s_flc_url)];
        {
            Guard g;
            util_copy(url, sizeof(url), s_flc_url);
        }
        util_append(buf, size, "\n🔗 <a href=\"%s\">Посилання на FortiLink Compatibility</a>", url);
    }
}

static void append_update_path(char *buf, size_t size)
{
    util_append(buf, size, "\n🧭 <a href=\"%s\">Посилання на Update path</a>", cfg::kUpgradeToolUrl);
    util_append(buf, size, "\n🔗 <a href=\"%s\">Посилання на перевірку сумісності з FortiManager та FortiAnalyzer</a>",
                cfg::kCompatToolUrl);
}

// ---------------------------------------------------------------------------
// Версії
// ---------------------------------------------------------------------------
static int ver_cmp(int a1, int a2, int a3, int b1, int b2, int b3)
{
    if (a1 != b1) return a1 < b1 ? -1 : 1;
    if (a2 != b2) return a2 < b2 ? -1 : 1;
    if (a3 != b3) return a3 < b3 ? -1 : 1;
    return 0;
}

// Сповіщення про релізи продукту ввімкнено (продукт з платформами — якщо вибрано хоча б одну)
static bool grp_enabled(const FosSettings &s, int grp)
{
    if (grp < 0 || grp >= kProductCount || !(s.notify & product_bit(grp))) {
        return false;
    }
    return kProducts[grp].nplat <= 1 || (s.fct_plat & kFctPlatAll);
}

static bool prod_enabled(const FosSettings &s, int prod)
{
    const int grp = kPlatforms[prod].group;
    if (!grp_enabled(s, grp)) {
        return false;
    }
    return kProducts[grp].nplat <= 1 || (s.fct_plat & (1u << (prod - kProducts[grp].first)));
}

// "Windows, macOS, Linux, EMS" — вибрані платформи FortiClient
static void fct_plat_list(uint8_t mask, char *buf, size_t size)
{
    buf[0] = '\0';
    for (int i = 0; i < kFctPlatCount; i++) {
        if (mask & (1u << i)) {
            util_append(buf, size, "%s%s", buf[0] ? ", " : "", kPlatforms[kProdFctWindows + i].plat);
        }
    }
    if (!buf[0]) {
        util_copy(buf, size, "жодної");
    }
}

// ---------------------------------------------------------------------------
// Налаштування і стан у NVS
// ---------------------------------------------------------------------------
static void load_state()
{
    uint32_t v = 0;
    s_set.interval_min = cfg::kFosIntervalDefaultMin;
    if (storage_get_u32("fos_int", &v) == ESP_OK && v >= cfg::kFosIntervalMinMin && v <= cfg::kFosIntervalMaxMin) {
        s_set.interval_min = v;
    }
    // Релізи перевіряються окремо від вразливостей: колишній спільний інтервал за замовчуванням (60 хв) — на добу
    if (storage_get_u32("fos_int2", &v) != ESP_OK) {
        if (s_set.interval_min == 60) {
            s_set.interval_min = cfg::kFosIntervalDefaultMin;
            storage_set_u32("fos_int", s_set.interval_min);
        }
        storage_set_u32("fos_int2", 1);
    }
    s_set.stale_months = cfg::kStaleMonthsDefault;
    if (storage_get_u32("stale_mo", &v) == ESP_OK && v <= cfg::kStaleMonthsMax) {
        s_set.stale_months = static_cast<uint8_t>(v);
    }
    {
        size_t el = sizeof(s_eol);
        storage_erase("fos_eol");   // колишній формат (endoflife.date, лише FortiOS)
        if (storage_get_blob("lc_eol", s_eol, &el) == ESP_OK && el % sizeof(FosEol) == 0) {
            s_eol_n = el / sizeof(FosEol);
        }
    }
    s_set.fips = storage_get_u32("fos_fips", &v) == ESP_OK && v;
    s_set.notify = products_load_notify("fw_notify", false);
    s_set.fct_plat = storage_get_u32("fct_plat", &v) == ESP_OK ? static_cast<uint8_t>(v & kFctPlatAll) : kFctPlatAll;
    for (int p = 0; p < kProdCount; p++) {
        s_seeded[p] = storage_get_u32(kPlatforms[p].seed_key, &v) == ESP_OK && v;
        s_docs_seeded[p] = kPlatforms[p].docs_seed_key && storage_get_u32(kPlatforms[p].docs_seed_key, &v) == ESP_OK && v;
    }
    if (storage_get_str("fsw_flc", s_flc_url, sizeof(s_flc_url)) != ESP_OK ||
        strncmp(s_flc_url, cfg::kDocsBaseUrl, strlen(cfg::kDocsBaseUrl)) != 0 || s_flc_url[strlen(cfg::kDocsBaseUrl)] != '/') {
        util_copy(s_flc_url, sizeof(s_flc_url), cfg::kFortiLinkCompatUrl);
    }
    size_t len = cfg::kFosKnownMax * sizeof(uint32_t);
    if (storage_get_blob("fos_known", s_known, &len) == ESP_OK) {
        s_known_n = static_cast<uint32_t>(len / sizeof(uint32_t));
    }
    if (!s_known_n) {
        for (int p = 0; p < kProdCount; p++) {
            s_seeded[p] = false;
            s_docs_seeded[p] = false;
        }
    }
    storage_erase("fos_pend");   // старий формат (без продукту)
    len = sizeof(s_pend);
    if (storage_get_blob("fos_pend2", s_pend, &len) == ESP_OK && len % sizeof(Pending) == 0) {
        s_pend_n = len / sizeof(Pending);
    }
    storage_erase("fos_latest");   // старий формат (без дати Release Notes)
    len = sizeof(s_latest);
    if (storage_get_blob("fos_latest2", s_latest, &len) == ESP_OK && len % sizeof(Latest) == 0) {
        s_latest_n = len / sizeof(Latest);
    }
    int64_t ts = 0;
    if (storage_get_i64("fos_ok", &ts) == ESP_OK) {
        s_last_ok_ts = ts;
    }
}

static void save_known()
{
    storage_set_blob("fos_known", s_known, s_known_n * sizeof(uint32_t));
    for (int p = 0; p < kProdCount; p++) {
        storage_set_u32(kPlatforms[p].seed_key, s_seeded[p] ? 1 : 0);
        if (kPlatforms[p].docs_seed_key) {
            storage_set_u32(kPlatforms[p].docs_seed_key, s_docs_seeded[p] ? 1 : 0);
        }
    }
}

static void save_pending()
{
    if (s_pend_n) {
        storage_set_blob("fos_pend2", s_pend, s_pend_n * sizeof(Pending));
    } else {
        storage_erase("fos_pend2");
    }
}

static bool known_has(uint32_t h)
{
    for (uint32_t i = 0; i < s_known_n; i++) {
        if (s_known[i] == h) {
            return true;
        }
    }
    return false;
}

static void known_add(uint32_t h)
{
    if (known_has(h)) {
        return;
    }
    if (s_known_n >= cfg::kFosKnownMax) {   // найстаріші — на початку
        memmove(s_known, s_known + 1, (cfg::kFosKnownMax - 1) * sizeof(uint32_t));
        s_known_n = cfg::kFosKnownMax - 1;
    }
    s_known[s_known_n++] = h;
}

// Запис знову у стрічці або на docs.fortinet.com — у кінець списку: витісняються ті, яких давно не видно (під Guard)
static void known_touch(uint32_t h)
{
    for (uint32_t i = 0; i < s_known_n; i++) {
        if (s_known[i] == h) {
            memmove(&s_known[i], &s_known[i + 1], (s_known_n - i - 1) * sizeof(uint32_t));
            s_known[s_known_n - 1] = h;
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Сповіщення «в дорозі»: поставлено в чергу Telegram, доставку ще не підтверджено (під Guard). Відомим запис стає
// лише в колбеку fos_tg_done; після перезапуску посеред доставки наступна перевірка знайде його у стрічці знову
// ---------------------------------------------------------------------------
static uint32_t s_fly[cfg::kFosMaxItems];        // релізи (хеші записів)
static size_t s_fly_n = 0;
static uint32_t s_rn_fly[cfg::kRnPendingMax];    // «Опубліковано Release Notes» (rn_hash)
static size_t s_rn_fly_n = 0;
// Повторний випуск: та сама версія з іншою збіркою (стан — збірка й дата в s_latest)
struct Reissue {
    uint32_t ref;      // хеш назви й нової збірки
    uint8_t prod;
    char ver[kVerLen];
    char old_build[kBuildLen];
    char build[kBuildLen];
    int64_t ts;
};
static Reissue s_re_fly[cfg::kReissueMax];       // у дорозі: колбек запише збірку в s_latest
static size_t s_re_fly_n = 0;
static Reissue s_re_new[cfg::kReissueMax];       // знайдені цією перевіркою (лише задача fortios)
static size_t s_re_new_n = 0;
// Перша перевірка цієї прошивки (ключа eol_sent ще немає): збірки релізів — мовчки
static bool s_first_run = false;

static bool set_has(const uint32_t *a, size_t n, uint32_t h)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i] == h) {
            return true;
        }
    }
    return false;
}

static void set_del(uint32_t *a, size_t *n, uint32_t h)
{
    for (size_t i = 0; i < *n; i++) {
        if (a[i] == h) {
            a[i] = a[--*n];
            return;
        }
    }
}

// Посилання на очікувані Release Notes: хеш продукту й версії
static uint32_t rn_hash(int prod, const char *ver)
{
    char k[40];
    snprintf(k, sizeof(k), "%d:%s", prod, ver);
    return util_fnv1a(k);
}

static void save_pending();

// Записати нову збірку й дату актуального релізу, якщо це досі та сама версія
static bool latest_set_build(const Reissue &r)
{
    for (size_t i = 0; i < s_latest_n; i++) {
        Latest &l = s_latest[i];
        if (l.prod == r.prod && !strcmp(l.ver, r.ver)) {
            util_copy(l.build, kBuildLen, r.build);
            l.ts = r.ts;
            return true;
        }
    }
    return false;
}

// Колбек Telegram: «Повторний випуск» оброблено — тепер ця збірка й актуальна
static void reissue_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered)
{
    (void)origin;
    Guard g;
    bool changed = false;
    for (size_t i = 0; i < n; i++) {
        for (size_t k = 0; k < s_re_fly_n; k++) {
            if (s_re_fly[k].ref == refs[i]) {
                changed = latest_set_build(s_re_fly[k]) || changed;
                memmove(&s_re_fly[k], &s_re_fly[k + 1], (s_re_fly_n - k - 1) * sizeof(Reissue));
                s_re_fly_n--;
                break;
            }
        }
    }
    if (changed) {
        storage_set_blob("fos_latest2", s_latest, s_latest_n * sizeof(Latest));
    }
    if (!delivered) {
        ESP_LOGW(TAG, "Сповіщення (повторний випуск, записів: %u) не доставлено — більше не надсилаю", (unsigned)n);
    }
}

// Колбек Telegram: сповіщення оброблено (доставлено або остаточна помилка)
static void fos_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered)
{
    Guard g;
    if (origin == kTgOrigRn) {
        // Release Notes — більше не чекаємо
        for (size_t i = 0; i < n; i++) {
            set_del(s_rn_fly, &s_rn_fly_n, refs[i]);
            for (size_t k = 0; k < s_pend_n; k++) {
                if (rn_hash(s_pend[k].prod, s_pend[k].ver) == refs[i]) {
                    memmove(&s_pend[k], &s_pend[k + 1], (s_pend_n - k - 1) * sizeof(Pending));
                    s_pend_n--;
                    break;
                }
            }
        }
        save_pending();
    } else {
        // Релізи — відомі в будь-якому разі (інакше повтори щоперевірки були б нескінченні)
        for (size_t i = 0; i < n; i++) {
            set_del(s_fly, &s_fly_n, refs[i]);
            known_add(refs[i]);
        }
        storage_set_blob("fos_known", s_known, s_known_n * sizeof(uint32_t));
    }
    if (!delivered) {
        ESP_LOGW(TAG, "Сповіщення (%s, записів: %u) не доставлено — більше не надсилаю",
                 origin == kTgOrigRn ? "Release Notes" : "релізи", (unsigned)n);
    }
}

// Поставити сповіщення в чергу Telegram (чекати місця до kTgEnqueueWaitMs); refs — «в дорозі» до колбека.
// false — черга (або множина «в дорозі») повна: нічого не позначено
static bool fos_enqueue(const char *text, const uint32_t *refs, size_t n, uint8_t origin)
{
    uint32_t *set = origin == kTgOrigRn ? s_rn_fly : s_fly;
    size_t *sn = origin == kTgOrigRn ? &s_rn_fly_n : &s_fly_n;
    const size_t cap = origin == kTgOrigRn ? cfg::kRnPendingMax : cfg::kFosMaxItems;
    {
        Guard g;
        if (*sn + n > cap) {
            return false;
        }
        for (size_t i = 0; i < n; i++) {   // до постановки: колбек може спрацювати раніше, ніж ми повернемося
            set[(*sn)++] = refs[i];
        }
    }
    TgSendOpts o;
    o.html = text;
    o.targets = kTgAll;
    o.wait_ms = cfg::kTgEnqueueWaitMs;
    o.origin = origin;
    o.refs = refs;
    o.nrefs = n;
    if (telegram_send_ex(o)) {
        return true;
    }
    Guard g;
    for (size_t i = 0; i < n; i++) {
        set_del(set, sn, refs[i]);
    }
    return false;
}

void fortios_get_settings(FosSettings *out)
{
    Guard g;
    *out = s_set;
}

bool fortios_save_settings(const FosSettings &in, char *err, size_t err_size)
{
    if (in.interval_min < cfg::kFosIntervalMinMin || in.interval_min > cfg::kFosIntervalMaxMin) {
        snprintf(err, err_size, "Періодичність — від %u до %u хв", (unsigned)cfg::kFosIntervalMinMin,
                 (unsigned)cfg::kFosIntervalMaxMin);
        return false;
    }
    if (in.stale_months > cfg::kStaleMonthsMax) {
        snprintf(err, err_size, "Застарілість — від 0 до %u місяців", (unsigned)cfg::kStaleMonthsMax);
        return false;
    }
    if ((in.notify & product_bit(kFortiClient)) && !(in.fct_plat & kFctPlatAll)) {
        snprintf(err, err_size, "Виберіть хоча б одну платформу FortiClient");
        return false;
    }
    if (storage_set_u32("fos_int", in.interval_min) != ESP_OK || storage_set_u32("stale_mo", in.stale_months) != ESP_OK ||
        storage_set_u32("fos_fips", in.fips ? 1 : 0) != ESP_OK ||
        storage_set_u32("fw_notify", in.notify & kAllProducts) != ESP_OK ||
        storage_set_u32("fct_plat", in.fct_plat & kFctPlatAll) != ESP_OK) {
        snprintf(err, err_size, "Не вдалося зберегти");
        return false;
    }
    bool interval_changed;
    {
        Guard g;
        interval_changed = s_set.interval_min != in.interval_min;
        // Щойно увімкнений продукт (чи нові платформи FortiClient) — docs.fortinet.com під час наступної перевірки
        const uint16_t added = in.notify & ~s_set.notify;
        for (int p = 0; p < kProductCount; p++) {
            if ((added & product_bit(p)) || (kProducts[p].nplat > 1 && s_set.fct_plat != in.fct_plat)) {
                s_docs_ms[p] = 0;
            }
        }
        s_set = in;
        s_set.notify &= kAllProducts;
        s_set.fct_plat &= kFctPlatAll;
        if (interval_changed && s_last_check_ts) {
            s_docs_retry = false;
            s_next_check_ms = mono_ms() + static_cast<int64_t>(in.interval_min) * 60000;
        }
    }
    char plat[48];
    fct_plat_list(in.fct_plat, plat, sizeof(plat));
    char on[200] = "";
    for (int p = 0; p < kProductCount; p++) {
        if (in.notify & product_bit(p)) {
            util_append(on, sizeof(on), "%s%s", on[0] ? ", " : "", kProducts[p].name);
        }
    }
    ESP_LOGI(TAG, "Налаштування: кожні %u хв, FIPS %s, платформи FortiClient: %s; сповіщення: %s",
             (unsigned)in.interval_min, in.fips ? "так" : "ні", plat, on[0] ? on : "вимкнено");
    return true;
}

// ---------------------------------------------------------------------------
// Розбір RSS
// ---------------------------------------------------------------------------
// "FortiOS 7.6.9" -> звичайний реліз; "FortiOS 7.4.4-FIPS-CC …" -> FIPS; те саме для "FortiSwitch …"
static bool parse_title(const char *title, FosItem *it)
{
    for (int prod = 0; prod < kProdCount; prod++) {
        const char *prefix = kPlatforms[prod].feed_prefix;
        size_t pl = strlen(prefix);
        if (strncmp(title, prefix, pl) != 0) {
            continue;
        }
        const char *p = title + pl;
        int a = 0, b = 0, c = 0, used = 0;
        if (sscanf(p, "%d.%d.%d%n", &a, &b, &c, &used) != 3 || used <= 0) {
            return false;
        }
        const char *rest = p + used;
        if (*rest == '\0') {
            it->fips = false;
        } else if (strncmp(rest, "-FIPS", 5) == 0 || strncmp(rest, " FIPS", 5) == 0) {
            it->fips = true;
        } else {
            return false;   // інші різновиди назв не відстежуємо
        }
        it->prod = static_cast<uint8_t>(prod);
        it->maj = a;
        it->min = b;
        it->pat = c;
        snprintf(it->ver, sizeof(it->ver), "%d.%d.%d", a, b, c);
        util_copy(it->title, sizeof(it->title), title);
        return true;
    }
    return false;
}

// Номер збірки з опису: "… B0253 and release notes …" -> "B0253"
static void parse_build(const char *desc, char *out, size_t size)
{
    out[0] = '\0';
    for (const char *p = desc; *p; p++) {
        if ((p != desc && isalnum(static_cast<unsigned char>(p[-1]))) || (*p != 'B' && *p != 'b')) {
            continue;
        }
        int d = 0;
        while (d < 6 && isdigit(static_cast<unsigned char>(p[1 + d]))) {
            d++;
        }
        // "B0253", у FortiSIEM — "B784"
        if (d >= 3 && d <= 5 && !isalnum(static_cast<unsigned char>(p[1 + d]))) {
            snprintf(out, size, "B%.*s", d, p + 1);
            return;
        }
    }
}

struct FeedBuf {
    char *data;
    size_t len;
    size_t cap;
    bool overflow;
};

static bool feed_chunk(const char *d, size_t n, void *ctx)
{
    FeedBuf *f = static_cast<FeedBuf *>(ctx);
    if (f->len + n + 1 > f->cap) {
        f->overflow = true;
        return false;
    }
    memcpy(f->data + f->len, d, n);
    f->len += n;
    f->data[f->len] = '\0';
    return true;
}

// Завантажити й розібрати стрічку; повертає кількість записів відстежуваних продуктів або -1 (мережа), -2 (формат)
static int fetch_feed(FosItem *items, size_t max, char *err, size_t err_size)
{
    FeedBuf f = {};
    f.cap = cfg::kFosFeedMaxBytes;
    f.data = static_cast<char *>(ps_alloc(f.cap));
    if (!f.data) {
        snprintf(err, err_size, "мало пам'яті для стрічки");
        return -1;
    }
    f.data[0] = '\0';
    int st = https_get(cfg::kFwFeedUrl, feed_chunk, &f, err, err_size);
    if (st != 200) {
        free(f.data);
        return -1;
    }
    if (f.overflow) {
        snprintf(err, err_size, "стрічка більша за %u КБ", (unsigned)(cfg::kFosFeedMaxBytes / 1024));
        free(f.data);
        return -1;
    }
    if (!strstr(f.data, "<rss") || !strstr(f.data, "<item>")) {
        snprintf(err, err_size, "відповідь не схожа на RSS (%u Б)", (unsigned)f.len);
        free(f.data);
        return -2;   // формат
    }
    size_t n = 0;
    int total = 0;
    int per[kProdCount] = {};
    char *title = static_cast<char *>(ps_alloc(256));
    char *desc = static_cast<char *>(ps_alloc(1024));
    char date[48];
    const char *p = f.data;
    while (title && desc && (p = strstr(p, "<item>")) != nullptr) {
        const char *e = strstr(p, "</item>");
        if (!e) {
            break;
        }
        total++;
        if (util_xml_tag(p, e, "title", title, 256) && n < max) {
            FosItem it = {};
            if (parse_title(title, &it)) {
                util_xml_tag(p, e, "pubDate", date, sizeof(date));
                it.ts = util_parse_rfc822(date);
                util_xml_tag(p, e, "description", desc, 1024);
                parse_build(desc, it.build, sizeof(it.build));
                it.hash = util_fnv1a(it.title);
                per[it.prod]++;
                items[n++] = it;
            }
        }
        p = e + 7;
    }
    free(title);
    free(desc);
    free(f.data);
    ESP_LOGI(TAG, "Стрічка: %d записів, з них FortiOS: %d, FortiSwitchOS: %d, FortiClient: %d/%d/%d/%d (Win/Mac/Linux/EMS), FortiAuthenticator: %d, FortiNAC-F: %d, FortiWeb: %d, FortiManager: %d, FortiAnalyzer: %d, FortiSIEM: %d, FortiPAM: %d, FortiSOAR: %d",
             total, per[kProdFortiOS], per[kProdFortiSwitch], per[kProdFctWindows], per[kProdFctMac], per[kProdFctLinux],
             per[kProdFctEms], per[kProdFortiAuth], per[kProdFortiNac], per[kProdFortiWeb], per[kProdFortiMgr],
             per[kProdFortiAnalyzer], per[kProdFortiSiem], per[kProdFortiPam], per[kProdFortiSoar]);
    if (per[kProdFortiOS] == 0) {
        // FortiOS у стрічці є завжди — інакше формат стрічки змінився
        snprintf(err, err_size, "у стрічці немає жодного запису FortiOS (%d записів)", total);
        return -2;   // формат
    }
    return static_cast<int>(n);
}

// ---------------------------------------------------------------------------
// docs.fortinet.com: сторінка гілки (/product/fortiswitch/X.Y, /product/forticlient/X.Y) містить посилання на
// документи кожної версії. Версія FortiSwitchOS — та, що має fortiswitchos-release-notes (7.2 і старші —
// release-notes); fortilink-release-notes мають номери версій FortiOS, їх пропускаємо. FortiClient: окремі
// Release Notes кожної платформи (windows-/macos-/linux-/ems-release-notes).
// Сторінки ~230–290 КБ — не зберігаємо, а шукаємо посилання в потоці.
// ---------------------------------------------------------------------------
constexpr int kDocMax = 48;
constexpr size_t kDocCarry = 128;   // «хвіст» між порціями, щоб не розрізати посилання

struct DocRn {
    const char *sfx;   // "/fortiswitchos-release-notes"
    int slot;          // FortiClient — платформа (0 — Windows …)
};

static const DocRn kRnOnly[] = {{"/release-notes", 0}, {nullptr, 0}};   // не "/agent-release-notes"
static const DocRn kFswRn[] = {{"/fortiswitchos-release-notes", 0}, {"/release-notes", 0}, {nullptr, 0}};
static const DocRn kFctRn[] = {{"/windows-release-notes", 0},
                               {"/macos-release-notes", 1},
                               {"/linux-release-notes", 2},
                               {"/ems-release-notes", 3},
                               {nullptr, 0}};

struct DocVer {
    int maj, min, pat;
    int slot;
};

struct DocScan {
    char work[2048 + kDocCarry + 1];
    size_t carry;
    const char *doc;        // "/document/fortiswitch/"
    const DocRn *rn;        // Release Notes, які шукаємо (nullptr — жодних)
    const char *prod;       // "/product/forticlient/" — шукати гілки продукту (nullptr — ні)
    DocVer flc;             // найновіша версія документа fortilink-compatibility (maj < 0 — немає)
    DocVer best[kDocMax];   // найновіша версія з Release Notes у кожній гілці (і платформі)
    int nbest;
    DocVer br[kDocMax];     // гілки продукту
    int nbr;
};

// Стан джерела docs.fortinet.com: st — HTTP-статус, parsed — на сторінці знайдено те, що на ній буває завжди
// (гілки продукту, Release Notes гілки, посилання FortiLink Compatibility). 200 без цього — змінився формат сторінки
static void docs_health(const char *what, int st, const char *err, bool parsed)
{
    char he[160];
    if (st == 200 && parsed) {
        health_report(kSrcDocs, true, nullptr);
    } else if (st == 200) {
        snprintf(he, sizeof(he), "%s: потрібних посилань на сторінці не знайдено", what);
        health_report(kSrcDocs, false, he, true);
    } else {
        snprintf(he, sizeof(he), "%s: HTTP %d %s", what, st, err ? err : "");
        health_report(kSrcDocs, false, he);
        s_docs_fail = true;
    }
}

static void doc_init(DocScan *s, const char *doc, const DocRn *rn, const char *prod)
{
    memset(s, 0, sizeof(*s));
    s->doc = doc;
    s->rn = rn;
    s->prod = prod;
    s->flc.maj = -1;
}

static void doc_note_ver(DocScan *s, int slot, int a, int b, int c)
{
    for (int i = 0; i < s->nbest; i++) {
        if (s->best[i].slot == slot && s->best[i].maj == a && s->best[i].min == b) {
            if (c > s->best[i].pat) {
                s->best[i].pat = c;
            }
            return;
        }
    }
    if (s->nbest < kDocMax) {
        s->best[s->nbest++] = {a, b, c, slot};
    }
}

static const DocVer *doc_best(const DocScan *s, int slot, int maj, int min)
{
    for (int i = 0; i < s->nbest; i++) {
        if (s->best[i].slot == slot && s->best[i].maj == maj && s->best[i].min == min) {
            return &s->best[i];
        }
    }
    return nullptr;
}

static void doc_scan_buf(DocScan *s, const char *p, size_t len)
{
    static const char kFlc[] = "/fortilink-compatibility";
    const size_t dl = strlen(s->doc);
    const size_t pl = s->prod ? strlen(s->prod) : 0;
    const char *end = p + len;
    for (const char *q = p; q + 80 <= end; q++) {
        if (*q != '/') {
            continue;
        }
        int a = 0, b = 0, c = 0, used = 0;
        if (pl && !memcmp(q, s->prod, pl)) {
            if (sscanf(q + pl, "%2d.%2d%n", &a, &b, &used) == 2 && used > 0 && q[pl + used] == '"') {
                bool have = false;
                for (int i = 0; i < s->nbr; i++) {
                    have = have || (s->br[i].maj == a && s->br[i].min == b);
                }
                if (!have && s->nbr < kDocMax) {
                    s->br[s->nbr++] = {a, b, 0, 0};
                }
            }
            continue;
        }
        if (memcmp(q, s->doc, dl) != 0) {
            continue;
        }
        const char *v = q + dl;
        if (sscanf(v, "%2d.%2d.%3d%n", &a, &b, &c, &used) != 3 || used <= 0) {
            continue;
        }
        const char *r = v + used;
        bool matched = false;
        for (const DocRn *d = s->rn; d && d->sfx; d++) {
            size_t rl = strlen(d->sfx);
            if (!memcmp(r, d->sfx, rl) && (r[rl] == '"' || r[rl] == '/')) {
                doc_note_ver(s, d->slot, a, b, c);
                matched = true;
                break;
            }
        }
        if (!matched && !memcmp(r, kFlc, sizeof(kFlc) - 1) &&
            (r[sizeof(kFlc) - 1] == '"' || r[sizeof(kFlc) - 1] == '/') &&
            (s->flc.maj < 0 || ver_cmp(a, b, c, s->flc.maj, s->flc.min, s->flc.pat) > 0)) {
            s->flc = {a, b, c, 0};
        }
    }
}

static bool doc_chunk(const char *d, size_t n, void *ctx)
{
    DocScan *s = static_cast<DocScan *>(ctx);
    while (n) {
        size_t room = sizeof(s->work) - 1 - s->carry;
        size_t take = n < room ? n : room;
        memcpy(s->work + s->carry, d, take);
        size_t len = s->carry + take;
        s->work[len] = '\0';
        doc_scan_buf(s, s->work, len);
        size_t keep = len < kDocCarry ? len : kDocCarry;
        memmove(s->work, s->work + len - keep, keep);
        s->carry = keep;
        d += take;
        n -= take;
    }
    return true;
}

// FortiLink Compatibility: актуальна редакція — посилання в Release Information на сторінці продукту
// (https://docs.fortinet.com/product/fortiswitch/). Шукаємо раз на 12 год і після запуску.
static void update_flc()
{
    constexpr int64_t kEveryMs = 12LL * 3600 * 1000;
    if (s_flc_checked_ms && mono_ms() - s_flc_checked_ms < kEveryMs) {
        return;
    }
    DocScan *s = static_cast<DocScan *>(ps_alloc(sizeof(DocScan)));
    if (!s) {
        return;
    }
    doc_init(s, "/document/fortiswitch/", nullptr, nullptr);
    char err[96] = "";
    int st = https_get(cfg::kFswDocsUrl, doc_chunk, s, err, sizeof(err));
    docs_health("FortiSwitch (FortiLink Compatibility)", st, err, s->flc.maj >= 0);
    if (st != 200) {
        ESP_LOGW(TAG, "FortiLink Compatibility: сторінка продукту недоступна: HTTP %d %s", st, err);
    } else if (s->flc.maj < 0) {
        ESP_LOGW(TAG, "FortiLink Compatibility: посилання на сторінці продукту не знайдено — лишаю попереднє");
        s_flc_checked_ms = mono_ms();
    } else {
        char url[sizeof(s_flc_url)];
        snprintf(url, sizeof(url), cfg::kFortiLinkCompatFmt,
                 s->flc.maj, s->flc.min, s->flc.pat);
        bool changed;
        {
            Guard g;
            changed = strcmp(url, s_flc_url) != 0;
            util_copy(s_flc_url, sizeof(s_flc_url), url);
        }
        if (changed) {
            storage_set_str("fsw_flc", url);
        }
        ESP_LOGI(TAG, "FortiLink Compatibility: %d.%d.%d%s", s->flc.maj, s->flc.min, s->flc.pat, changed ? " (оновлено)" : "");
        s_flc_checked_ms = mono_ms();
    }
    free(s);
}

// Гілки FortiSwitchOS збігаються з гілками FortiOS: відстежуємо гілки FortiOS зі стрічки. Для гілок, яких для FortiSwitch у стрічці немає, беремо
// найновішу версію з Release Notes на docs.fortinet.com. Повертає кількість доданих записів; err — остання помилка.
static int fetch_fsw_docs(FosItem *items, int n, size_t max, char *err, size_t err_size)
{
    err[0] = '\0';
    Branch want[cfg::kFosMaxBranches];
    int nw = 0;
    {
        for (int i = 0; i < n; i++) {
            const FosItem &it = items[i];
            if (it.prod != kProdFortiOS || it.fips) {
                continue;
            }
            bool have = false;
            for (int k = 0; k < nw; k++) {
                have = have || (want[k].maj == it.maj && want[k].min == it.min);
            }
            if (!have && nw < static_cast<int>(cfg::kFosMaxBranches)) {
                want[nw++] = {it.maj, it.min};
            }
        }
    }
    DocScan *s = nullptr;
    int added = 0;
    for (int w = 0; w < nw; w++) {
        bool in_feed = false;
        for (int i = 0; i < n; i++) {
            in_feed = in_feed || (items[i].prod == kProdFortiSwitch && !items[i].fips && items[i].maj == want[w].maj &&
                                  items[i].min == want[w].min);
        }
        if (in_feed) {
            ESP_LOGI(TAG, "FortiSwitchOS %d.%d: є у стрічці", want[w].maj, want[w].min);
            continue;
        }
        if (!s) {
            s = static_cast<DocScan *>(ps_alloc(sizeof(DocScan)));
            if (!s) {
                snprintf(err, err_size, "мало пам'яті");
                return added;
            }
        }
        doc_init(s, "/document/fortiswitch/", kFswRn, nullptr);
        char url[96];
        char e2[96] = "";
        snprintf(url, sizeof(url), "%s%d.%d", cfg::kFswDocsUrl, want[w].maj, want[w].min);
        int st = https_get(url, doc_chunk, s, e2, sizeof(e2));
        docs_health("FortiSwitchOS, сторінка гілки", st, e2, s->nbest > 0);
        if (st != 200) {
            ESP_LOGW(TAG, "FortiSwitchOS %d.%d: сторінка гілки недоступна: HTTP %d %s", want[w].maj, want[w].min, st, e2);
            snprintf(err, err_size, "%d.%d: %s", want[w].maj, want[w].min, e2[0] ? e2 : "помилка HTTP");
            continue;
        }
        const DocVer *bv = doc_best(s, 0, want[w].maj, want[w].min);
        if (!bv) {
            ESP_LOGW(TAG, "FortiSwitchOS %d.%d: Release Notes на docs.fortinet.com не знайдено", want[w].maj, want[w].min);
            continue;
        }
        FosItem it = {};
        it.prod = kProdFortiSwitch;
        it.maj = bv->maj;
        it.min = bv->min;
        it.pat = bv->pat;
        it.docs = true;
        snprintf(it.ver, sizeof(it.ver), "%d.%d.%d", it.maj, it.min, it.pat);
        snprintf(it.title, sizeof(it.title), "%s%s", kPlatforms[kProdFortiSwitch].feed_prefix, it.ver);
        it.hash = util_fnv1a(it.title);   // та сама назва, що й у стрічці — без дублювання сповіщень
        ESP_LOGI(TAG, "FortiSwitchOS %d.%d: з docs.fortinet.com — %s", it.maj, it.min, it.ver);
        if (static_cast<size_t>(n + added) < max) {
            items[n + added] = it;
            added++;
        }
    }
    free(s);
    return added;
}

// FortiClient: kFctDocsBranches найновіших гілок зі сторінки
// продукту (https://docs.fortinet.com/product/forticlient/). Для вибраних платформ, яких у гілці немає у стрічці,
// беремо найновішу версію з Release Notes на сторінці гілки (одна сторінка — усі платформи). Нові релізи завжди
// з'являються спершу у стрічці, тож docs.fortinet.com лише доповнює старіші гілки — раз на 12 год.
static int fetch_fct_docs(FosItem *items, int n, size_t max, const FosSettings &set, char *err, size_t err_size)
{
    err[0] = '\0';
    if (s_docs_ms[kFortiClient] && mono_ms() - s_docs_ms[kFortiClient] < static_cast<int64_t>(cfg::kFctDocsEveryMs)) {
        return 0;
    }
    s_docs_ms[kFortiClient] = mono_ms();
    DocScan *s = static_cast<DocScan *>(ps_alloc(sizeof(DocScan)));
    if (!s) {
        snprintf(err, err_size, "мало пам'яті");
        return 0;
    }
    Branch want[cfg::kFosMaxBranches];
    int nw = 0;
    {
        doc_init(s, "/document/forticlient/", nullptr, "/product/forticlient/");
        char e2[96] = "";
        int st = https_get(cfg::kFctDocsUrl, doc_chunk, s, e2, sizeof(e2));
        docs_health("FortiClient, сторінка продукту", st, e2, s->nbr > 0);
        if (st != 200) {
            ESP_LOGW(TAG, "FortiClient: сторінка продукту недоступна: HTTP %d %s", st, e2);
            snprintf(err, err_size, "%s", e2[0] ? e2 : "помилка HTTP");
            s_docs_ms[kFortiClient] = 0;   // повторити під час наступної перевірки
        }
        // kFctDocsBranches найновіших гілок
        while (nw < cfg::kFctDocsBranches) {
            int bi = -1;
            for (int i = 0; i < s->nbr; i++) {
                bool used = false;
                for (int k = 0; k < nw; k++) {
                    used = used || (want[k].maj == s->br[i].maj && want[k].min == s->br[i].min);
                }
                if (!used && (bi < 0 || ver_cmp(s->br[i].maj, s->br[i].min, 0, s->br[bi].maj, s->br[bi].min, 0) > 0)) {
                    bi = i;
                }
            }
            if (bi < 0) {
                break;
            }
            want[nw++] = {s->br[bi].maj, s->br[bi].min};
        }
        if (nw) {
            ESP_LOGI(TAG, "FortiClient: %d найновіших гілок на docs.fortinet.com, найстаріша — %d.%d", nw,
                     want[nw - 1].maj, want[nw - 1].min);
        }
    }
    int added = 0;
    for (int w = 0; w < nw; w++) {
        uint8_t missing = 0;
        for (int i = 0; i < kFctPlatCount; i++) {
            int prod = kProdFctWindows + i;
            if (!(set.fct_plat & (1u << i))) {
                continue;
            }
            bool in_feed = false;
            for (int k = 0; k < n; k++) {
                in_feed = in_feed || (items[k].prod == prod && !items[k].fips && items[k].maj == want[w].maj &&
                                      items[k].min == want[w].min);
            }
            if (!in_feed) {
                missing |= static_cast<uint8_t>(1u << i);
            }
        }
        if (!missing) {
            ESP_LOGI(TAG, "FortiClient %d.%d: є у стрічці", want[w].maj, want[w].min);
            continue;
        }
        doc_init(s, "/document/forticlient/", kFctRn, nullptr);
        char url[96];
        char e2[96] = "";
        snprintf(url, sizeof(url), "%s%d.%d", cfg::kFctDocsUrl, want[w].maj, want[w].min);
        int st = https_get(url, doc_chunk, s, e2, sizeof(e2));
        docs_health("FortiClient, сторінка гілки", st, e2, s->nbest > 0);
        if (st != 200) {
            ESP_LOGW(TAG, "FortiClient %d.%d: сторінка гілки недоступна: HTTP %d %s", want[w].maj, want[w].min, st, e2);
            snprintf(err, err_size, "%d.%d: %s", want[w].maj, want[w].min, e2[0] ? e2 : "помилка HTTP");
            s_docs_ms[kFortiClient] = 0;   // повторити під час наступної перевірки
            continue;
        }
        char found[96] = "";
        for (int i = 0; i < kFctPlatCount; i++) {
            if (!(missing & (1u << i))) {
                continue;
            }
            int prod = kProdFctWindows + i;
            const DocVer *bv = doc_best(s, i, want[w].maj, want[w].min);
            if (!bv) {
                continue;
            }
            FosItem it = {};
            it.prod = static_cast<uint8_t>(prod);
            it.maj = bv->maj;
            it.min = bv->min;
            it.pat = bv->pat;
            it.docs = true;
            snprintf(it.ver, sizeof(it.ver), "%d.%d.%d", it.maj, it.min, it.pat);
            snprintf(it.title, sizeof(it.title), "%s%s", kPlatforms[prod].feed_prefix, it.ver);
            it.hash = util_fnv1a(it.title);
            util_append(found, sizeof(found), "%s%s %s", found[0] ? ", " : "", kPlatforms[prod].plat, it.ver);
            if (static_cast<size_t>(n + added) < max) {
                items[n + added] = it;
                added++;
            }
        }
        ESP_LOGI(TAG, "FortiClient %d.%d: з docs.fortinet.com — %s", want[w].maj, want[w].min, found[0] ? found : "нічого");
    }
    free(s);
    return added;
}

// Продукт, у стрічці якого зазвичай лише найновіша гілка (kBrDocs: FortiNAC-F, FortiSIEM). Гілки — зі сторінки продукту на docs.fortinet.com (newest > 0 — стільки найновіших, 0 — усі). Для гілок,
// яких у стрічці немає, — найновіша версія з Release Notes на сторінці гілки. Раз на 12 год (знайдене зберігається
// серед актуальних релізів).
static int fetch_branch_docs(int grp, FosItem *items, int n, size_t max, char *err, size_t err_size)
{
    const ProductInfo &pi = kProducts[grp];
    const int prod = pi.first;
    int64_t &last_ms = s_docs_ms[grp];
    const char *name = pi.name;
    err[0] = '\0';
    if (last_ms && mono_ms() - last_ms < static_cast<int64_t>(cfg::kFctDocsEveryMs)) {
        return 0;
    }
    last_ms = mono_ms();
    DocScan *s = static_cast<DocScan *>(ps_alloc(sizeof(DocScan)));
    if (!s) {
        snprintf(err, err_size, "мало пам'яті");
        return 0;
    }
    Branch want[cfg::kFosMaxBranches];
    int nw = 0;
    {
        doc_init(s, pi.docs_doc, nullptr, pi.docs_product);
        char e2[96] = "";
        int st = https_get(pi.docs_url, doc_chunk, s, e2, sizeof(e2));
        {
            char what[64];
            snprintf(what, sizeof(what), "%s, сторінка продукту", name);
            docs_health(what, st, e2, s->nbr > 0);
        }
        if (st != 200) {
            ESP_LOGW(TAG, "%s: сторінка продукту недоступна: HTTP %d %s", name, st, e2);
            snprintf(err, err_size, "%s", e2[0] ? e2 : "помилка HTTP");
            last_ms = 0;   // повторити під час наступної перевірки
        }
        const int limit = pi.docs_newest > 0 ? pi.docs_newest : static_cast<int>(cfg::kFosMaxBranches);
        while (nw < limit) {   // від найновішої гілки
            int bi = -1;
            for (int i = 0; i < s->nbr; i++) {
                bool used = false;
                for (int k = 0; k < nw; k++) {
                    used = used || (want[k].maj == s->br[i].maj && want[k].min == s->br[i].min);
                }
                if (!used && (bi < 0 || ver_cmp(s->br[i].maj, s->br[i].min, 0, s->br[bi].maj, s->br[bi].min, 0) > 0)) {
                    bi = i;
                }
            }
            if (bi < 0) {
                break;
            }
            want[nw++] = {s->br[bi].maj, s->br[bi].min};
        }
        if (nw) {
            ESP_LOGI(TAG, "%s: гілок на docs.fortinet.com — %d, найстаріша — %d.%d", name, nw, want[nw - 1].maj,
                     want[nw - 1].min);
        }
    }
    int added = 0;
    for (int w = 0; w < nw; w++) {
        bool in_feed = false;
        for (int i = 0; i < n; i++) {
            in_feed = in_feed || (items[i].prod == prod && items[i].maj == want[w].maj && items[i].min == want[w].min);
        }
        if (in_feed) {
            ESP_LOGI(TAG, "%s %d.%d: є у стрічці", name, want[w].maj, want[w].min);
            continue;
        }
        doc_init(s, pi.docs_doc, kRnOnly, nullptr);
        char url[96];
        char e2[96] = "";
        snprintf(url, sizeof(url), "%s%d.%d", pi.docs_url, want[w].maj, want[w].min);
        int st = https_get(url, doc_chunk, s, e2, sizeof(e2));
        {
            char what[64];
            snprintf(what, sizeof(what), "%s, сторінка гілки", name);
            docs_health(what, st, e2, s->nbest > 0);
        }
        if (st != 200) {
            ESP_LOGW(TAG, "%s %d.%d: сторінка гілки недоступна: HTTP %d %s", name, want[w].maj, want[w].min, st, e2);
            snprintf(err, err_size, "%d.%d: %s", want[w].maj, want[w].min, e2[0] ? e2 : "помилка HTTP");
            last_ms = 0;
            continue;
        }
        const DocVer *bv = doc_best(s, 0, want[w].maj, want[w].min);
        if (!bv) {
            ESP_LOGW(TAG, "%s %d.%d: Release Notes на docs.fortinet.com не знайдено", name, want[w].maj, want[w].min);
            continue;
        }
        FosItem it = {};
        it.prod = static_cast<uint8_t>(prod);
        it.maj = bv->maj;
        it.min = bv->min;
        it.pat = bv->pat;
        it.docs = true;
        snprintf(it.ver, sizeof(it.ver), "%d.%d.%d", it.maj, it.min, it.pat);
        snprintf(it.title, sizeof(it.title), "%s%s", kPlatforms[prod].feed_prefix, it.ver);
        it.hash = util_fnv1a(it.title);   // та сама назва, що й у стрічці — без дублювання сповіщень
        ESP_LOGI(TAG, "%s %d.%d: з docs.fortinet.com — %s", name, it.maj, it.min, it.ver);
        if (static_cast<size_t>(n + added) < max) {
            items[n + added] = it;
            added++;
        }
    }
    free(s);
    return added;
}

// ---------------------------------------------------------------------------
// Дата першої публікації Release Notes FortiSwitchOS: сторінка Change log, перший рядок таблиці
// ("July 10, 2026 | Initial release for FortiSwitchOS 7.6.8"). Таблиця — наприкінці сторінки (~210 КБ).
// ---------------------------------------------------------------------------
struct ClScan {
    char work[2048 + kDocCarry + 1];
    size_t carry;
    char title[160];
    bool got_title;
    bool table;
    int64_t ts;
};

static int64_t parse_month_date(const char *q)
{
    static const char *const kMonths[] = {"January", "February", "March",     "April",   "May",      "June",
                                          "July",    "August",   "September", "October", "November", "December"};
    for (int m = 0; m < 12; m++) {
        size_t l = strlen(kMonths[m]);
        if (strncmp(q, kMonths[m], l) != 0 || q[l] != ' ') {
            continue;
        }
        int d = 0, y = 0;
        if (sscanf(q + l + 1, "%2d, %4d", &d, &y) != 2 || d < 1 || d > 31 || y < 2000) {
            return 0;
        }
        char rfc[40];
        snprintf(rfc, sizeof(rfc), "%d %.3s %d 12:00:00 GMT", d, kMonths[m], y);   // полудень UTC — той самий день у Києві
        return util_parse_rfc822(rfc);
    }
    return 0;
}

static int64_t parse_iso_date(const char *s);

static bool cl_chunk(const char *d, size_t n, void *ctx)
{
    ClScan *s = static_cast<ClScan *>(ctx);
    while (n) {
        size_t room = sizeof(s->work) - 1 - s->carry;
        size_t take = n < room ? n : room;
        memcpy(s->work + s->carry, d, take);
        size_t len = s->carry + take;
        s->work[len] = '\0';
        const char *end = s->work + len;
        for (const char *q = s->work; q + 40 <= end; q++) {
            if (!s->got_title && !memcmp(q, "<title>", 7)) {
                const char *a = q + 7;
                size_t l = 0;
                while (a + l < end && a[l] != '<' && l + 1 < sizeof(s->title)) {
                    l++;
                }
                memcpy(s->title, a, l);
                s->title[l] = '\0';
                s->got_title = true;
            } else if (!s->table && !memcmp(q, "<table", 6)) {
                s->table = true;
            } else if (s->table && isupper(static_cast<unsigned char>(*q))) {
                int64_t ts = parse_month_date(q);   // "July 10, 2026"
                if (ts > 0 && (!s->ts || ts < s->ts)) {
                    s->ts = ts;   // найраніша дата таблиці — першої публікації
                }
            } else if (s->table && q > s->work && q[-1] == '>' && q[0] == '2' && q[1] == '0' && q[4] == '-' &&
                       q[7] == '-' && q[10] == '<') {
                int64_t ts = parse_iso_date(q);   // "<p>2026-08-10</p>" (FortiClient)
                if (ts > 0 && (!s->ts || ts < s->ts)) {
                    s->ts = ts;
                }
            }
        }
        size_t keep = len < kDocCarry ? len : kDocCarry;
        memmove(s->work, s->work + len - keep, keep);
        s->carry = keep;
        d += take;
        n -= take;
    }
    return true;
}

// Дата з Change log за адресою url; 0 — не вдалося
static int64_t fetch_changelog(const char *url, int prod, const char *ver)
{
    ClScan *s = static_cast<ClScan *>(ps_alloc(sizeof(ClScan)));
    if (!s) {
        return 0;
    }
    memset(s, 0, sizeof(*s));
    char err[96] = "";
    int st = https_get(url, cl_chunk, s, err, sizeof(err));
    int64_t ts = 0;
    char want[48];
    snprintf(want, sizeof(want), "%s %s |", kPlatforms[prod].rn_title, ver);
    if (st != 200) {
        ESP_LOGW(TAG, "Change log %s %s: HTTP %d %s", kPlatforms[prod].name, ver, st, err);
        s_docs_fail = s_docs_fail || st != 404;
    } else if (!strstr(s->title, want)) {
        ESP_LOGW(TAG, "Change log %s %s: інша сторінка «%.80s»", kPlatforms[prod].name, ver, s->title);
    } else if (!s->ts) {
        ESP_LOGW(TAG, "Change log %s %s: дату не знайдено", kPlatforms[prod].name, ver);
    } else {
        ts = s->ts;
        char date[16];
        util_fmt_date(ts, date, sizeof(date));
        ESP_LOGI(TAG, "Release Notes %s %s опубліковано %s", kPlatforms[prod].name, ver, date);
    }
    free(s);
    return ts;
}

// Час створення UUID версії 1 ("fb746672-4c7d-11f0-…"): Unix-час; 0 — не UUID v1
static int64_t uuid1_time(const char *u)
{
    unsigned long long lo = 0, mid = 0, hi = 0;
    if (u[8] != '-' || u[13] != '-' || u[18] != '-' || sscanf(u, "%8llx-%4llx-%4llx", &lo, &mid, &hi) != 3 ||
        (hi >> 12) != 1) {
        return 0;
    }
    unsigned long long t = ((hi & 0xFFFULL) << 48) | (mid << 32) | lo;   // 100 нс від 15.10.1582
    int64_t unix_s = static_cast<int64_t>(t / 10000000ULL) - 12219292800LL;
    return unix_s > 1420070400 ? unix_s : 0;   // не раніше 2015 року
}

// Сторінка Release Notes: заголовок, посилання на Change log цієї версії і на PDF документа
struct RnScan {
    char work[2048 + 256 + 1];
    size_t carry;
    char title[160];
    bool got_title;
    char ver_seg[24];   // "/7.2.9/"
    char cl[200];       // шлях до Change log
    int64_t pdf_ts;     // час UUID v1 у посиланні на PDF
};

static bool rn_chunk(const char *d, size_t n, void *ctx)
{
    RnScan *s = static_cast<RnScan *>(ctx);
    static const char kHref[] = "href=\"/document/";
    static const char kAtt[] = "/v2/attachments/";
    static const char kCl[] = "/change-log";
    while (n) {
        size_t room = sizeof(s->work) - 1 - s->carry;
        size_t take = n < room ? n : room;
        memcpy(s->work + s->carry, d, take);
        size_t len = s->carry + take;
        s->work[len] = '\0';
        const char *end = s->work + len;
        for (const char *q = s->work; q + 240 <= end; q++) {
            if (!s->got_title && !memcmp(q, "<title>", 7)) {
                const char *a = q + 7;
                size_t l = 0;
                while (a + l < end && a[l] != '<' && l + 1 < sizeof(s->title)) {
                    l++;
                }
                memcpy(s->title, a, l);
                s->title[l] = '\0';
                s->got_title = true;
            } else if (!s->cl[0] && !memcmp(q, kHref, sizeof(kHref) - 1)) {
                const char *a = q + 6;   // "/document/…"
                size_t l = 0;
                while (a[l] != '"' && l + 1 < sizeof(s->cl)) {
                    l++;
                }
                if (a[l] == '"' && l > sizeof(kCl) && !memcmp(a + l - (sizeof(kCl) - 1), kCl, sizeof(kCl) - 1)) {
                    char path[sizeof(s->cl)];
                    memcpy(path, a, l);
                    path[l] = '\0';
                    if (strstr(path, s->ver_seg)) {
                        util_copy(s->cl, sizeof(s->cl), path);
                    }
                }
            } else if (!s->pdf_ts && !memcmp(q, kAtt, sizeof(kAtt) - 1)) {
                const char *u = q + sizeof(kAtt) - 1;
                if (u[36] == '/') {
                    const char *e = u + 37;
                    while (e < end && *e != '"' && e - u < 200) {
                        e++;
                    }
                    if (e - u >= 41 && !memcmp(e - 4, ".pdf", 4)) {
                        s->pdf_ts = uuid1_time(u);
                    }
                }
            }
        }
        size_t keep = len < 256 ? len : 256;
        memmove(s->work, s->work + len - keep, keep);
        s->carry = keep;
        d += take;
        n -= take;
    }
    return true;
}

// Дата Release Notes версії: > 0 — з Change log, < 0 — мінус приблизна дата (UUID у посиланні на PDF), 0 — не вдалося.
// FortiSwitchOS — Change log за відомою адресою; решта — посилання на Change log шукаємо на сторінці Release Notes.
static int64_t fetch_rn_date(int prod, const char *ver)
{
    char url[200];
    rn_url(prod, ver, url, sizeof(url));
    if (prod == kProdFortiSwitch) {
        util_append(url, sizeof(url), "%s", cfg::kFswChangeLogPath);
        return fetch_changelog(url, prod, ver);
    }
    RnScan *s = static_cast<RnScan *>(ps_alloc(sizeof(RnScan)));
    if (!s) {
        return 0;
    }
    memset(s, 0, sizeof(*s));
    snprintf(s->ver_seg, sizeof(s->ver_seg), "/%s/", ver);
    char err[96] = "";
    int st = https_get(url, rn_chunk, s, err, sizeof(err));
    char want[48];
    snprintf(want, sizeof(want), "%s %s |", kPlatforms[prod].rn_title, ver);
    int64_t ts = 0;
    if (st != 200) {
        ESP_LOGW(TAG, "Release Notes %s %s: HTTP %d %s", kPlatforms[prod].name, ver, st, err);
        s_docs_fail = s_docs_fail || st != 404;
    } else if (!strstr(s->title, want)) {
        ESP_LOGW(TAG, "Release Notes %s %s: інша сторінка «%.80s»", kPlatforms[prod].name, ver, s->title);
    } else {
        if (s->cl[0]) {
            char cu[240];
            snprintf(cu, sizeof(cu), "%s%s", cfg::kDocsBaseUrl, s->cl);
            ts = fetch_changelog(cu, prod, ver);
        }
        if (!ts && s->pdf_ts) {
            char date[16];
            util_fmt_date(s->pdf_ts, date, sizeof(date));
            ESP_LOGI(TAG, "Release Notes %s %s: Change log немає, дата документа ≈%s (PDF)", kPlatforms[prod].name, ver, date);
            ts = -s->pdf_ts;
        } else if (!ts) {
            ESP_LOGW(TAG, "Release Notes %s %s: дату не знайдено", kPlatforms[prod].name, ver);
        }
    }
    free(s);
    return ts;
}

// Дати Release Notes актуальних версій, яких ще не знаємо: FortiSwitchOS — усі (дату показуємо), решта — версії без
// дати зі стрічки (з docs.fortinet.com), щоб перевіряти застарілість гілок. Приблизну дату (PDF) уточнюємо раз за запуск.
static void update_rn_dates(const FosSettings &set)
{
    static uint32_t tried[32];   // дати на сторінці немає — у цьому запуску не повторювати
    static size_t tried_n = 0;
    static Latest list[kLatestMax];   // лише задача перевірки; не на стеку
    size_t n;
    {
        Guard g;
        n = s_latest_n;
        memcpy(list, s_latest, n * sizeof(Latest));
    }
    int fetched = 0;
    for (size_t i = 0; i < n && fetched < cfg::kRnDatePerCheck; i++) {
        const int prod = list[i].prod;
        if (prod >= kProdCount || list[i].rn_ts > 0 || (prod != kProdFortiSwitch && list[i].ts > 0) ||
            !grp_enabled(set, kPlatforms[prod].group)) {
            continue;
        }
        char key[48];
        snprintf(key, sizeof(key), "%s %s", kPlatforms[prod].name, list[i].ver);
        uint32_t h = util_fnv1a(key);
        bool skip = false;
        for (size_t k = 0; k < tried_n; k++) {
            skip = skip || tried[k] == h;
        }
        if (skip) {
            continue;
        }
        fetched++;
        const bool failed = s_docs_fail;
        s_docs_fail = false;
        int64_t ts = fetch_rn_date(prod, list[i].ver);
        const bool net = s_docs_fail;   // сторінка не завантажилась — дату ще можна отримати
        s_docs_fail = failed || net;
        if (ts <= 0 && !net && tried_n < sizeof(tried) / sizeof(tried[0])) {
            tried[tried_n++] = h;   // немає або лише приблизна дата — не повторювати до перезапуску
        }
        if (!ts || (ts < 0 && list[i].rn_ts < 0)) {
            continue;
        }
        Guard g;
        for (size_t k = 0; k < s_latest_n; k++) {   // FortiClient: та сама версія інших платформ
            if ((s_latest[k].rn_ts == 0 || (s_latest[k].rn_ts < 0 && ts > 0)) && s_latest[k].prod < kProdCount &&
                kPlatforms[s_latest[k].prod].group == kPlatforms[prod].group && !strcmp(s_latest[k].ver, list[i].ver)) {
                s_latest[k].rn_ts = ts;
            }
        }
        storage_set_blob("fos_latest2", s_latest, s_latest_n * sizeof(Latest));
    }
}

// ---------------------------------------------------------------------------
// Product Lifecycle Fortinet і застарілість гілок
// ---------------------------------------------------------------------------
static int64_t now_s() { return time_is_synced() ? static_cast<int64_t>(time(nullptr)) : 0; }

static int64_t parse_iso_date(const char *s)
{
    static const char *const kMon[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                       "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    int y = 0, m = 0, d = 0;
    if (sscanf(s, "%4d-%2d-%2d", &y, &m, &d) != 3 || m < 1 || m > 12 || d < 1 || d > 31) {
        return 0;
    }
    char rfc[40];
    snprintf(rfc, sizeof(rfc), "%d %s %d 12:00:00 GMT", d, kMon[m - 1], y);
    return util_parse_rfc822(rfc);
}

// Software.xml (~370 КБ, ~780 записів): <title>FortiOS 7.4</title>
// <description>Release: 2023-05-11, &lt;br/&gt;End of Engineering Support: 2027-05-11, &lt;br/&gt;End of Support: 2028-11-11
struct LcScan {
    char work[2048 + 512 + 1];
    size_t carry;
    char title[96];
    int items;
    int64_t min_eol;   // давніші гілки не зберігаємо
    size_t n;
    FosEol out[kEolMax];
};

static void lc_item(LcScan *s, const char *desc)
{
    char t[sizeof(s->title)];
    util_copy(t, sizeof(t), s->title);
    size_t l = strlen(t);
    while (l && t[l - 1] == ' ') {
        t[--l] = '\0';
    }
    char *sp = strrchr(t, ' ');
    int a = 0, b = 0;
    if (!sp || sscanf(sp + 1, "%d.%d", &a, &b) != 2) {
        return;
    }
    *sp = '\0';
    int prod = -1;
    for (int p = 0; p < kProdCount && prod < 0; p++) {
        if (!strcmp(t, kPlatforms[p].lc_name)) {
            prod = p;
        }
    }
    if (prod < 0) {
        return;
    }
    static const char kEoes[] = "End of Engineering Support: ";
    static const char kEos[] = "End of Support: ";
    const char *r = strstr(desc, kEoes);
    const char *e = strstr(desc, kEos);
    FosEol x = {static_cast<uint8_t>(prod), static_cast<int16_t>(a), static_cast<int16_t>(b),
                r ? parse_iso_date(r + sizeof(kEoes) - 1) : 0, e ? parse_iso_date(e + sizeof(kEos) - 1) : 0};
    if ((x.eol > 0 && x.eol < s->min_eol) || s->n >= kEolMax) {
        return;
    }
    s->out[s->n++] = x;
}

static bool lc_chunk(const char *d, size_t n, void *ctx)
{
    LcScan *s = static_cast<LcScan *>(ctx);
    while (n) {
        size_t room = sizeof(s->work) - 1 - s->carry;
        size_t take = n < room ? n : room;
        memcpy(s->work + s->carry, d, take);
        size_t len = s->carry + take;
        s->work[len] = '\0';
        const char *end = s->work + len;
        const char *q = s->work;
        for (; q + 400 <= end; q++) {
            if (*q != '<') {
                continue;
            }
            if (!memcmp(q, "<title>", 7)) {
                const char *a = q + 7;
                size_t l = 0;
                while (a[l] != '<' && l + 1 < sizeof(s->title)) {
                    l++;
                }
                memcpy(s->title, a, l);
                s->title[l] = '\0';
                q = a + l - 1;
            } else if (!memcmp(q, "<description>", 13)) {
                const char *a = q + 13;
                char desc[320];
                size_t l = 0;
                while (a[l] != '<' && l + 1 < sizeof(desc)) {
                    l++;
                }
                memcpy(desc, a, l);
                desc[l] = '\0';
                s->items++;
                lc_item(s, desc);
                s->title[0] = '\0';
                q = a + l - 1;
            }
        }
        // необроблений «хвіст» — на початок буфера (до 400 байтів)
        size_t keep = static_cast<size_t>(end - q);
        memmove(s->work, q, keep);
        s->carry = keep;
        d += take;
        n -= take;
    }
    return true;
}

static const FosEol *eol_of(const Latest &l);

// Product Lifecycle Fortinet — раз на добу (і повтор щогодини, якщо не вдалося)
static void update_eol()
{
    if (s_eol_ms && mono_ms() - s_eol_ms < static_cast<int64_t>(cfg::kEolEveryMs)) {
        return;
    }
    LcScan *s = static_cast<LcScan *>(ps_alloc(sizeof(LcScan)));
    if (!s) {
        return;
    }
    memset(s, 0, sizeof(*s));
    const int64_t now = now_s();
    s->min_eol = now > 0 ? now - 2LL * 365 * 86400 : 0;
    char err[96] = "";
    int st = https_get(cfg::kLifecycleUrl, lc_chunk, s, err, sizeof(err));
    if (st != 200) {
        ESP_LOGW(TAG, "Product Lifecycle: HTTP %d %s — повтор пізніше", st, err);
        char he[128];
        snprintf(he, sizeof(he), "HTTP %d %s", st, err);
        health_report(kSrcLifecycle, false, he);
        free(s);
        return;
    }
    s_eol_ms = mono_ms();
    if (!s->n) {
        ESP_LOGW(TAG, "Product Lifecycle: записів відстежуваних продуктів не знайдено (усього записів %d)", s->items);
        health_report(kSrcLifecycle, false, "у відповіді немає записів відстежуваних продуктів", true);
        free(s);
        return;
    }
    {
        Guard g;
        memcpy(s_eol, s->out, s->n * sizeof(FosEol));
        s_eol_n = s->n;
    }
    storage_set_blob("lc_eol", s->out, s->n * sizeof(FosEol));
    health_report(kSrcLifecycle, true, nullptr);
    ESP_LOGI(TAG, "Product Lifecycle: %u гілок відстежуваних продуктів (усього записів %d)", (unsigned)s->n, s->items);
    free(s);
}

// ---------------------------------------------------------------------------
// Нагадування про кінець підтримки (End of Support) гілок введених версій обладнання — власнику і в групу
// ---------------------------------------------------------------------------
struct EolSent {       // NVS "eol_sent"
    uint8_t prod;      // Product; kEolNoProd — порожній запис (ключ є, гілок немає)
    uint8_t last;      // останній надісланий поріг, днів; kEolNone — ще жодного
    int16_t maj, min;
    int16_t spare;
    int64_t eol;       // дата End of Support, для якої йде відлік
};
static_assert(sizeof(EolSent) == 16, "eol_sent");
constexpr uint8_t kEolNoProd = 0xFF;
constexpr uint8_t kEolNone = 0xFF;
constexpr size_t kEolSentMax = kProductCount * cfg::kRepMaxVersions;
static EolSent s_eol_sent[kEolSentMax];   // під Guard
static size_t s_eol_sent_n = 0;
struct EolFly {
    uint32_t ref;
    EolSent rec;       // запише колбек після доставки
};
static EolFly s_eol_fly[kEolSentMax];     // у дорозі (під Guard)
static size_t s_eol_fly_n = 0;

static EolSent *eol_sent_find(int prod, int maj, int min)
{
    for (size_t i = 0; i < s_eol_sent_n; i++) {
        if (s_eol_sent[i].prod == prod && s_eol_sent[i].maj == maj && s_eol_sent[i].min == min) {
            return &s_eol_sent[i];
        }
    }
    return nullptr;
}

static void eol_sent_save()
{
    static const EolSent kEmpty = {kEolNoProd, kEolNone, 0, 0, 0, 0};
    storage_set_blob("eol_sent", s_eol_sent_n ? s_eol_sent : &kEmpty, (s_eol_sent_n ? s_eol_sent_n : 1) * sizeof(EolSent));
}

static void eol_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered)
{
    (void)origin;
    Guard g;
    for (size_t i = 0; i < n; i++) {
        for (size_t k = 0; k < s_eol_fly_n; k++) {
            if (s_eol_fly[k].ref == refs[i]) {
                const EolSent &r = s_eol_fly[k].rec;
                EolSent *o = eol_sent_find(r.prod, r.maj, r.min);
                if (o) {   // версію могли вже прибрати з налаштувань
                    *o = r;
                }
                s_eol_fly[k] = s_eol_fly[--s_eol_fly_n];
                break;
            }
        }
    }
    eol_sent_save();
    if (!delivered) {
        ESP_LOGW(TAG, "Нагадування про кінець підтримки не доставлено (гілок: %u)", (unsigned)n);
    }
}

// Номер дня за місцевим календарем
static int64_t local_day(int64_t ts)
{
    const time_t t = static_cast<time_t>(ts);
    struct tm tm;
    localtime_r(&t, &tm);
    int y = tm.tm_year + 1900;
    const int m = tm.tm_mon + 1;
    y -= m <= 2;
    const int64_t era = y / 400;
    const int yoe = y - static_cast<int>(era) * 400;
    const int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + tm.tm_mday - 1;
    return era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy;
}

// Викликати раз на перевірку релізів, після update_eol()
static void eol_remind(char *text)
{
    ReportSettings *rs = static_cast<ReportSettings *>(ps_alloc(sizeof(ReportSettings)));
    if (!rs) {
        return;
    }
    report_get_settings(rs);
    const bool tg_ok = telegram_configured();
    const int64_t today = local_day(time_now());
    static EolSent keep[kEolSentMax];   // записи нинішніх гілок (лише задача fortios)
    static uint32_t refs[kEolSentMax];
    size_t nk = 0;
    size_t cnt = 0;
    snprintf(text, cfg::kTgMsgSize, "📅 <b>Кінець підтримки гілок вашого обладнання</b>\n");
    {
        Guard g;
        for (int p = 0; p < kProductCount; p++) {
            char vers[cfg::kRepMaxVersions][16];
            const int nv = report_split(rs->ver[p], vers, cfg::kRepMaxVersions);
            // FortiClient — за першою вибраною платформою
            int fw = kProducts[p].first;
            for (int i = kProducts[p].nplat - 1; kProducts[p].nplat > 1 && i >= 0; i--) {
                fw = (s_set.fct_plat & (1u << i)) ? kProducts[p].first + i : fw;
            }
            for (int v = 0; v < nv; v++) {
                Latest b = {};
                b.prod = static_cast<uint8_t>(fw);
                sscanf(vers[v], "%" SCNd32 ".%" SCNd32, &b.maj, &b.min);
                bool dup = false;
                for (size_t k = 0; k < nk; k++) {
                    dup = dup || (keep[k].prod == p && keep[k].maj == b.maj && keep[k].min == b.min);
                }
                if (dup) {
                    continue;   // дві версії однієї гілки
                }
                const EolSent *o = eol_sent_find(p, b.maj, b.min);
                const FosEol *e = eol_of(b);
                if (!e || e->eol <= 1) {   // дати (поки) немає
                    if (o) {
                        keep[nk++] = *o;
                    }
                    continue;
                }
                const int64_t days = local_day(e->eol) - today;
                if (!o && days < 0) {
                    continue;   // скінчилася ще до початку стеження — про це каже звіт
                }
                EolSent r = {static_cast<uint8_t>(p), kEolNone, static_cast<int16_t>(b.maj), static_cast<int16_t>(b.min), 0, e->eol};
                if (o && o->eol == e->eol) {
                    r.last = o->last;
                }
                keep[nk++] = r;
                uint8_t due = kEolNone;   // найближчий із порогів, що вже настали
                for (uint8_t d : cfg::kEolRemindDays) {
                    due = days <= d ? d : due;
                }
                if (due == kEolNone || due >= r.last || !tg_ok) {
                    continue;
                }
                char key[64];
                snprintf(key, sizeof(key), "%d:%d.%d:%lld:%u", p, (int)b.maj, (int)b.min, (long long)e->eol, (unsigned)due);
                const uint32_t ref = util_fnv1a(key);
                bool fly = s_eol_fly_n >= kEolSentMax;
                for (size_t k = 0; k < s_eol_fly_n; k++) {
                    fly = fly || s_eol_fly[k].ref == ref;
                }
                if (fly) {
                    continue;
                }
                char d[16];
                util_fmt_date(e->eol, d, sizeof(d));
                if (days > 0) {
                    util_append(text, cfg::kTgMsgSize, "• <b>%s %d.%d</b> — до %s, залишилось днів: %d\n", kProducts[p].name,
                                (int)b.maj, (int)b.min, d, (int)days);
                } else {
                    util_append(text, cfg::kTgMsgSize, "• <b>%s %d.%d</b> — підтримка завершилась %s\n", kProducts[p].name,
                                (int)b.maj, (int)b.min, d);
                }
                r.last = due;
                s_eol_fly[s_eol_fly_n++] = {ref, r};
                refs[cnt++] = ref;
            }
        }
        if (s_first_run || nk != s_eol_sent_n || memcmp(keep, s_eol_sent, nk * sizeof(EolSent)) != 0) {
            memcpy(s_eol_sent, keep, nk * sizeof(EolSent));
            s_eol_sent_n = nk;
            eol_sent_save();
        }
        s_first_run = false;
    }
    free(rs);
    if (!cnt) {
        return;
    }
    TgSendOpts o;
    o.html = text;
    o.targets = kTgAll;
    o.wait_ms = cfg::kTgEnqueueWaitMs;
    o.origin = kTgOrigEol;
    o.refs = refs;
    o.nrefs = cnt;
    if (!telegram_send_ex(o)) {
        Guard g;
        for (size_t i = 0; i < cnt; i++) {
            for (size_t k = 0; k < s_eol_fly_n; k++) {
                if (s_eol_fly[k].ref == refs[i]) {
                    s_eol_fly[k] = s_eol_fly[--s_eol_fly_n];
                    break;
                }
            }
        }
        return;
    }
    ESP_LOGI(TAG, "Кінець підтримки: нагадування про %u гілок", (unsigned)cnt);
}

// Далі — під Guard (s_set, s_eol)
static const FosEol *eol_of(const Latest &l)
{
    for (size_t i = 0; i < s_eol_n; i++) {
        if (s_eol[i].prod == l.prod && s_eol[i].maj == l.maj && s_eol[i].min == l.min) {
            return &s_eol[i];
        }
    }
    return nullptr;
}

// Підтримку гілки завершено (End of Support); why — «підтримку завершено 30.09.2026» (без дати, якщо вона невідома)
static bool eol_passed(const FosEol &e, int64_t now, char *why, size_t wsize)
{
    if (!e.eol || (e.eol != 1 && now <= e.eol)) {
        return false;
    }
    char d[16] = "";
    if (e.eol > 1) {
        util_fmt_date(e.eol, d, sizeof(d));
    }
    snprintf(why, wsize, "підтримку завершено%s%s", d[0] ? " " : "", d);
    return true;
}

// Те саме для гілки, якої немає серед відомих релізів. Гілок, підтримка яких закінчилася понад 2 роки тому, у s_eol
// немає (lc_item): їх видає новіша гілка того самого продукту, підтримку якої вже завершено
static bool old_branch_ended(int prod, int maj, int min, char *why, size_t wsize)
{
    const int64_t now = now_s();
    if (now <= 0) {
        return false;
    }
    Latest b = {};
    b.prod = static_cast<uint8_t>(prod);
    b.maj = maj;
    b.min = min;
    if (const FosEol *e = eol_of(b)) {
        return eol_passed(*e, now, why, wsize);
    }
    for (size_t i = 0; i < s_eol_n; i++) {
        const FosEol &e = s_eol[i];
        if (e.prod == prod && ver_cmp(e.maj, e.min, 0, maj, min, 0) > 0 && eol_passed(e, now, why, wsize)) {
            util_copy(why, wsize, "підтримку завершено");   // дата — іншої гілки
            return true;
        }
    }
    return false;
}

// Застаріла гілка (за її найновішою версією): за датою кінця підтримки з Product Lifecycle Fortinet, а якщо гілки там
// немає — немає релізів понад stale_months. why — пояснення («підтримку завершено 30.09.2026»).
static bool latest_stale(const Latest &l, char *why, size_t wsize)
{
    why[0] = '\0';
    const int64_t now = now_s();
    if (now <= 0) {
        return false;
    }
    const FosEol *e = eol_of(l);
    if (e && e->eol) {
        return eol_passed(*e, now, why, wsize);
    }
    const unsigned months = s_set.stale_months;
    const bool approx = l.ts <= 0 && l.rn_ts < 0;
    const int64_t d = l.ts > 0 ? l.ts : (l.rn_ts > 0 ? l.rn_ts : -l.rn_ts);
    if (!months || d <= 0 || now - d <= static_cast<int64_t>(months) * 2629746LL) {
        return false;
    }
    char ds[16];
    util_fmt_date(d, ds, sizeof(ds));
    snprintf(why, wsize, "немає релізів понад %u міс., останній — %s від %s%s", months, l.ver, approx ? "≈" : "", ds);
    return true;
}

// «підтримка до 11.11.2028» (+ «лише критичні виправлення» після кінця розробки); "" — немає даних
static void eol_note(const Latest &l, char *buf, size_t size)
{
    buf[0] = '\0';
    const FosEol *e = eol_of(l);
    if (!e || e->eol <= 1) {
        return;
    }
    char d[16];
    util_fmt_date(e->eol, d, sizeof(d));
    const int64_t now = now_s();
    snprintf(buf, size, "підтримка до %s%s", d,
             (e->support == 1 || (e->support > 1 && now > e->support)) ? " (лише критичні виправлення)" : "");
}

static int64_t latest_rn_ts(int prod, const char *ver)
{
    Guard g;
    for (size_t k = 0; k < s_latest_n; k++) {
        if (s_latest[k].prod == prod && !strcmp(s_latest[k].ver, ver)) {
            return s_latest[k].rn_ts;
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Release Notes: чи вже опубліковано сторінку саме цієї версії.
// docs.fortinet.com для невідомої версії віддає 200 (або перенаправляє) на іншу версію, тож дивимося на <title>.
// ---------------------------------------------------------------------------
struct TitleScan {
    char buf[1024];
    size_t len;
    size_t total;
    char title[200];
    bool found;
};

static bool title_chunk(const char *d, size_t n, void *ctx)
{
    TitleScan *t = static_cast<TitleScan *>(ctx);
    t->total += n;
    // Тримаємо «хвіст» попередніх даних, щоб не розрізати <title> між порціями
    for (size_t i = 0; i < n; i++) {
        if (t->len + 1 >= sizeof(t->buf)) {
            memmove(t->buf, t->buf + sizeof(t->buf) / 2, sizeof(t->buf) / 2);
            t->len -= sizeof(t->buf) / 2;
        }
        t->buf[t->len++] = d[i];
    }
    t->buf[t->len] = '\0';
    const char *a = strstr(t->buf, "<title");
    if (a) {
        a = strchr(a, '>');
        const char *b = a ? strstr(a, "</title>") : nullptr;
        if (a && b) {
            a++;
            size_t l = static_cast<size_t>(b - a);
            if (l >= sizeof(t->title)) {
                l = sizeof(t->title) - 1;
            }
            memcpy(t->title, a, l);
            t->title[l] = '\0';
            util_xml_decode(t->title);
            t->found = true;
            return false;
        }
    }
    return t->total < cfg::kRnTitleScanBytes;
}

// 1 — опубліковано, 0 — ще ні (сайт показує іншу версію), -1 — невідомо (помилка мережі тощо)
static int rn_check(int prod, const char *ver)
{
    char url[160];
    rn_url(prod, ver, url, sizeof(url));
    TitleScan *t = static_cast<TitleScan *>(ps_alloc(sizeof(TitleScan)));
    if (!t) {
        return -1;
    }
    memset(t, 0, sizeof(*t));
    int st = https_get(url, title_chunk, t);
    // 404 — сайт відповідає, Release Notes ще немає: для стану джерела це норма
    docs_health("Release Notes", st == 404 ? 200 : st, "", st == 404 || t->found);
    int res = -1;
    const char *name = kPlatforms[prod].name;
    if (st == 200 && t->found) {
        char pat[48];
        snprintf(pat, sizeof(pat), "%s %s ", kPlatforms[prod].rn_title, ver);
        char pat2[48];
        snprintf(pat2, sizeof(pat2), "%s %s|", kPlatforms[prod].rn_title, ver);
        res = (strstr(t->title, pat) || strstr(t->title, pat2)) ? 1 : 0;
        ESP_LOGI(TAG, "Release Notes %s %s: «%.120s» -> %s", name, ver, t->title, res ? "опубліковано" : "ще немає");
    } else if (st == 404) {
        res = 0;
    } else {
        ESP_LOGW(TAG, "Release Notes %s %s: HTTP %d, title %s", name, ver, st, t->found ? "є" : "немає");
    }
    free(t);
    return res;
}

static void pending_add(int prod, const char *ver)
{
    Guard g;
    for (size_t i = 0; i < s_pend_n; i++) {
        if (s_pend[i].prod == prod && !strcmp(s_pend[i].ver, ver)) {
            return;
        }
    }
    if (s_pend_n >= cfg::kRnPendingMax) {
        memmove(s_pend, s_pend + 1, (cfg::kRnPendingMax - 1) * sizeof(Pending));
        s_pend_n--;
    }
    Pending &p = s_pend[s_pend_n];
    memset(&p, 0, sizeof(p));
    util_copy(p.ver, kVerLen, ver);
    p.prod = static_cast<uint8_t>(prod);
    p.since = time_now();
    s_pend_n++;
    save_pending();
}

// ---------------------------------------------------------------------------
// Тексти повідомлень
// ---------------------------------------------------------------------------
static void build_release_text(const FosItem &it, int rn_state, bool test, char *buf, size_t size)
{
    const PlatformInfo &pd = kPlatforms[it.prod];
    char date[24];
    util_fmt_datetime(it.ts, date, sizeof(date));
    buf[0] = '\0';
    if (test) {
        util_append(buf, size, "🧪 <i>Тестове надсилання останнього релізу</i>\n\n");
    }
    if (it.fips) {
        char title[kTitleLen * 2];
        util_html_escape(title, sizeof(title), it.title);
        util_append(buf, size, "🆕 <b>Новий реліз %s</b>\n", title);
    } else {
        util_append(buf, size, "🆕 <b>Новий реліз %s %s</b>\n", pd.name, it.ver);
    }
    util_append(buf, size, "Гілка %s %d.%d%s%s\n", pd.name, it.maj, it.min, it.build[0] ? " · збірка " : "", it.build);
    if (it.fips) {
        util_append(buf, size, "Тип: FIPS-CC збірка\n");
    }
    if (it.ts > 0) {
        util_append(buf, size, "Опубліковано: %s\n", date);
    }
    util_append(buf, size, "\n");
    if (!it.fips) {
        char url[160];
        rn_url(it.prod, it.ver, url, sizeof(url));
        util_append(buf, size, "📄 <a href=\"%s\">%s %s Release Notes</a>\n", url, pd.name, it.ver);
        if (it.rn_ts > 0) {
            char rd[16];
            util_fmt_date(it.rn_ts, rd, sizeof(rd));
            util_append(buf, size, "Release Notes опубліковано: %s\n", rd);
        }
        if (rn_state == 0) {
            util_append(buf, size,
                        "⏳ <i>Release Notes ще не опубліковано на docs.fortinet.com — повідомлю, щойно з'являться</i>\n");
        }
    }
    util_append(buf, size, "⬇️ <a href=\"%s\">Завантажити (Fortinet Support)</a>\n", cfg::kFwDownloadUrl);
    append_group_links(pd.group, buf, size);
}

// FortiClient: одна версія на кількох платформах — одним повідомленням. rn[i]: 1 — Release Notes є, 0 — ще ні
static void build_fct_text(const FosItem *const *list, const int *rn, int cnt, bool test, char *buf, size_t size)
{
    const FosItem &f = *list[0];
    buf[0] = '\0';
    if (test) {
        util_append(buf, size, "🧪 <i>Тестове надсилання останнього релізу</i>\n\n");
    }
    char plats[64] = "";
    for (int i = 0; i < cnt; i++) {
        util_append(plats, sizeof(plats), "%s%s", plats[0] ? ", " : "", kPlatforms[list[i]->prod].plat);
    }
    util_append(buf, size, "🆕 <b>Новий реліз FortiClient %s</b>\n", f.ver);
    util_append(buf, size, "Гілка FortiClient %d.%d · %s: %s\n\n", f.maj, f.min, cnt > 1 ? "платформи" : "платформа", plats);
    bool waiting = false;
    for (int i = 0; i < cnt; i++) {
        const FosItem &it = *list[i];
        char url[160];
        rn_url(it.prod, it.ver, url, sizeof(url));
        util_append(buf, size, "• <b>%s</b>", kPlatforms[it.prod].plat);
        if (it.build[0]) {
            util_append(buf, size, " · збірка %s", it.build);
        }
        if (it.ts > 0) {
            char date[24];
            util_fmt_datetime(it.ts, date, sizeof(date));
            util_append(buf, size, " · %s", date);
        }
        util_append(buf, size, "\n   📄 <a href=\"%s\">%s %s Release Notes</a>%s\n", url, kPlatforms[it.prod].name, it.ver,
                    rn[i] == 0 ? " ⏳" : "");
        waiting = waiting || rn[i] == 0;
    }
    if (waiting) {
        util_append(buf, size, "\n⏳ <i>Release Notes ще не опубліковано на docs.fortinet.com — повідомлю, щойно з'являться</i>\n");
    }
    util_append(buf, size, "\n⬇️ <a href=\"%s\">Завантажити (Fortinet Support)</a>\n", cfg::kFwDownloadUrl);
}

// Актуальні релізи продукту за гілками (від новішої до старішої)
static void append_latest(int prod, char *buf, size_t size)
{
    Guard g;
    Latest sorted[cfg::kFosMaxBranches];
    size_t n = 0;
    char hidden[640] = "";   // застарілі гілки — одним рядком наприкінці
    for (size_t i = 0; i < s_latest_n && n < cfg::kFosMaxBranches; i++) {
        if (s_latest[i].prod == prod) {
            char why[160];
            if (latest_stale(s_latest[i], why, sizeof(why))) {
                util_append(hidden, sizeof(hidden), "• %d.%d — %s\n", (int)s_latest[i].maj, (int)s_latest[i].min, why);
                continue;
            }
            sorted[n++] = s_latest[i];
        }
    }
    for (size_t i = 0; i < n; i++) {
        for (size_t j = i + 1; j < n; j++) {
            if (ver_cmp(sorted[j].maj, sorted[j].min, 0, sorted[i].maj, sorted[i].min, 0) > 0) {
                Latest t = sorted[i];
                sorted[i] = sorted[j];
                sorted[j] = t;
            }
        }
    }
    if (!n && !hidden[0]) {
        bool any = false;
        for (size_t i = 0; i < s_latest_n; i++) {
            any = any || s_latest[i].prod == prod;
        }
        util_append(buf, size, any ? "У стрічці немає релізів вибраних гілок.\n" : "Даних ще немає — релізів у стрічці не було.\n");
        return;
    }
    for (size_t i = 0; i < n; i++) {
        char date[24];
        char url[160];
        util_fmt_datetime(sorted[i].ts, date, sizeof(date));
        rn_url(prod, sorted[i].ver, url, sizeof(url));
        char rd[24] = "";
        if (sorted[i].rn_ts > 0) {
            char d[16];
            util_fmt_date(sorted[i].rn_ts, d, sizeof(d));
            snprintf(rd, sizeof(rd), " від %s", d);
        }
        char note[128];   // «підтримка до … (лише критичні виправлення)» — ~85 байтів UTF-8
        eol_note(sorted[i], note, sizeof(note));
        util_append(buf, size, "• <b>%s</b>%s%s%s%s · <a href=\"%s\">Release Notes</a>%s%s%s\n", sorted[i].ver,
                    sorted[i].build[0] ? " " : "", sorted[i].build, sorted[i].ts > 0 ? " — " : "",
                    sorted[i].ts > 0 ? date : "", url, rd, note[0] ? " · " : "", note);
    }
    if (hidden[0]) {
        util_append(buf, size, "<i>Застарілі гілки:</i>\n%s", hidden);
    }
}

// Актуальні релізи групи: FortiClient — окремо для кожної вибраної платформи
static void append_group_latest(int grp, const FosSettings &set, char *buf, size_t size)
{
    if (grp != kFortiClient) {
        append_latest(grp_first_prod(grp), buf, size);
        return;
    }
    uint8_t plat = set.fct_plat & kFctPlatAll;
    if (!plat) {
        plat = kFctPlatAll;
    }
    bool first = true;
    for (int i = 0; i < kFctPlatCount; i++) {
        if (plat & (1u << i)) {
            util_append(buf, size, "%s<b>%s</b>\n", first ? "" : "\n", kPlatforms[kProdFctWindows + i].plat);
            append_latest(kProdFctWindows + i, buf, size);
            first = false;
        }
    }
}

void fortios_latest_text(int grp, char *buf, size_t size)
{
    if (grp < 0 || grp >= kProductCount) {
        grp = kFortiOS;
    }
    FosSettings s;
    fortios_get_settings(&s);
    snprintf(buf, size, "🛡 <b>Актуальні релізи %s</b>\n\n", kProducts[grp].name);
    if (!grp_enabled(s, grp)) {
        util_append(buf, size, "<i>Сповіщення про %s вимкнено у веб-інтерфейсі.</i>\n\n", kProducts[grp].name);
    }
    append_group_latest(grp, s, buf, size);
    append_group_links(grp, buf, size);
}

void fortios_fct_plat_text(char *buf, size_t size)
{
    Guard g;
    fct_plat_list(s_set.fct_plat, buf, size);
}

// /Firmware: стан перевірки й фільтр — у /System; тут лише кількість і кнопки продуктів
void fortios_status_text(char *buf, size_t size)
{
    Guard g;
    snprintf(buf, size, "🛡 <b>Релізи</b>\nВідомих релізів: %u", (unsigned)s_known_n);
}

void fortios_check_lines(char *buf, size_t size)
{
    Guard g;
    char last[24];
    char ok[24];
    util_fmt_datetime(s_last_check_ts, last, sizeof(last));
    util_fmt_datetime(s_last_ok_ts, ok, sizeof(ok));
    int64_t left = s_next_check_ms ? (s_next_check_ms - mono_ms()) / 1000 : -1;
    char next[48] = "—";
    if (left >= 0) {
        util_fmt_duration(left, next, sizeof(next));
    }
    char every[32];
    util_fmt_interval_min(s_set.interval_min, every, sizeof(every));
    char err[200] = "";
    if (s_last_err[0]) {
        char e[160];
        util_html_escape(e, sizeof(e), s_last_err);
        snprintf(err, sizeof(err), " ❌ %s", e);
    }
    snprintf(buf, size,
             "Остання перевірка: %s%s\nОстання успішна: %s\nПеревірка кожні: %s\nНаступна перевірка через: %s\n"
             "Відомих релізів: %u\n",
             last, err, ok, every, next, (unsigned)s_known_n);
}

void fortios_filter_text(char *buf, size_t size)
{
    Guard g;
    char plat[48];
    fct_plat_list(s_set.fct_plat, plat, sizeof(plat));
    snprintf(buf, size, "🛡 <b>Фільтр релізів</b>");
    for (int i = 0; i < kProductCount; i++) {
        const int p = kProductOrder[i];
        const bool on = s_set.notify & product_bit(p);
        util_append(buf, size, "\n%s — %s", kProducts[p].name, on ? "увімкнено" : "вимкнено");
        if (kProducts[p].nplat > 1) {
            util_append(buf, size, " (%s)", plat);
        }
    }
    if ((s_set.notify & product_bit(kFortiOS)) && s_set.fips) {
        util_append(buf, size, "\nFortiOS FIPS-CC — увімкнено");
    }
}

// ---------------------------------------------------------------------------
// Перевірка
// ---------------------------------------------------------------------------
// Актуальні релізи: оновлюємо збережений список (а не замінюємо), бо стрічка містить лише ~100 останніх записів
// усіх продуктів Fortinet і старіші гілки або FortiSwitchOS з неї випадають.
// Повторні випуски (та сама версія, інша збірка, новіша дата) — у s_re_new: їх запише колбек після доставки
static void update_latest(const FosItem *items, int n, const FosSettings &set)
{
    const bool tg_ok = telegram_configured();
    const int64_t now = time_now();
    s_re_new_n = 0;
    Guard g;
    bool changed = false;
    for (int i = 0; i < n; i++) {
        const FosItem &it = items[i];
        if (it.fips) {
            continue;
        }
        size_t k = 0;
        while (k < s_latest_n && !(s_latest[k].prod == it.prod && s_latest[k].maj == it.maj && s_latest[k].min == it.min)) {
            k++;
        }
        if (k == s_latest_n) {
            if (s_latest_n >= kLatestMax) {
                // Немає місця — витісняємо найстарішу гілку цього ж продукту, якщо нова гілка новіша
                int old = -1;
                for (size_t j = 0; j < s_latest_n; j++) {
                    if (s_latest[j].prod == it.prod &&
                        (old < 0 || ver_cmp(s_latest[j].maj, s_latest[j].min, 0, s_latest[old].maj, s_latest[old].min, 0) < 0)) {
                        old = static_cast<int>(j);
                    }
                }
                if (old < 0 || ver_cmp(it.maj, it.min, 0, s_latest[old].maj, s_latest[old].min, 0) <= 0) {
                    continue;
                }
                k = static_cast<size_t>(old);
            } else {
                s_latest_n++;
            }
        } else {
            int c = ver_cmp(it.maj, it.min, it.pat, s_latest[k].maj, s_latest[k].min, s_latest[k].pat);
            if (c < 0) {
                continue;
            }
            if (c == 0) {
                // Та сама версія: доповнюємо збірку і дату зі стрічки, якщо їх ще немає (джерело — docs.fortinet.com)
                Latest &l = s_latest[k];
                if ((!l.build[0] && it.build[0]) || (l.ts <= 0 && it.ts > 0)) {
                    if (!l.build[0]) {
                        util_copy(l.build, kBuildLen, it.build);
                    }
                    if (l.ts <= 0) {
                        l.ts = it.ts;
                    }
                    changed = true;
                    continue;
                }
                if (!l.build[0] || !it.build[0] || !strcmp(l.build, it.build) || it.ts <= l.ts ||
                    set_has(s_fly, s_fly_n, it.hash)) {   // про саму версію ще не доставлено — наступного разу
                    continue;
                }
                Reissue r = {};
                char key[kTitleLen + kBuildLen + 2];
                snprintf(key, sizeof(key), "%s|%s", it.title, it.build);
                r.ref = util_fnv1a(key);
                r.prod = it.prod;
                util_copy(r.ver, sizeof(r.ver), it.ver);
                util_copy(r.old_build, sizeof(r.old_build), l.build);
                util_copy(r.build, sizeof(r.build), it.build);
                r.ts = it.ts;
                // Версію бачимо вперше — «Новий реліз» і так піде за найновішим записом
                const bool quiet = !known_has(it.hash) || !prod_enabled(set, it.prod) || !tg_ok || s_first_run ||
                                   now - it.ts > cfg::kReissueMaxAgeSec;
                if (quiet) {
                    ESP_LOGI(TAG, "Повторний випуск %s: %s замість %s — без сповіщення", it.title, r.build, r.old_build);
                    changed = latest_set_build(r) || changed;
                    continue;
                }
                size_t x = 0;
                while (x < s_re_new_n && !(s_re_new[x].prod == r.prod && !strcmp(s_re_new[x].ver, r.ver))) {
                    x++;
                }
                if (x == s_re_new_n && s_re_new_n < cfg::kReissueMax) {
                    s_re_new[s_re_new_n++] = r;
                } else if (x < s_re_new_n && r.ts > s_re_new[x].ts) {
                    s_re_new[x] = r;   // випустили кілька разів — найновіший
                }
                continue;
            }
        }
        Latest &l = s_latest[k];
        memset(&l, 0, sizeof(l));
        util_copy(l.ver, kVerLen, it.ver);
        util_copy(l.build, kBuildLen, it.build);
        l.prod = it.prod;
        l.maj = it.maj;
        l.min = it.min;
        l.pat = it.pat;
        l.ts = it.ts;
        changed = true;
    }
    if (changed) {
        storage_set_blob("fos_latest2", s_latest, s_latest_n * sizeof(Latest));
    }
}

// Повідомлення про повторні випуски — одне на перевірку (не вміщується — ще одне)
static void notify_reissues(char *text)
{
    size_t n = 0;
    {
        Guard g;
        for (size_t i = 0; i < s_re_new_n; i++) {
            bool fly = false;
            for (size_t k = 0; k < s_re_fly_n; k++) {
                fly = fly || s_re_fly[k].ref == s_re_new[i].ref;
            }
            if (!fly) {
                s_re_new[n++] = s_re_new[i];
            }
        }
    }
    s_re_new_n = n;
    static const char kNote[] = "Якщо цю версію вже встановлено — звірте номер збірки на пристрої.\n";
    for (size_t i = 0; i < n;) {
        text[0] = '\0';
        if (n > 1) {
            util_append(text, cfg::kTgMsgSize, "🔁 <b>Повторні випуски (%u)</b>\n%s\n", (unsigned)n, kNote);
        }
        uint32_t refs[cfg::kReissueMax];
        size_t cnt = 0;
        for (; i + cnt < n; cnt++) {
            const Reissue &r = s_re_new[i + cnt];
            const char *name = kPlatforms[r.prod].name;
            char date[24];
            char url[160];
            char row[600];
            util_fmt_datetime(r.ts, date, sizeof(date));
            rn_url(r.prod, r.ver, url, sizeof(url));
            if (n == 1) {
                snprintf(row, sizeof(row),
                         "🔁 <b>Повторний випуск %s %s</b>\nЗбірка <b>%s</b> замість %s · %s\n%s\n"
                         "📄 <a href=\"%s\">%s %s Release Notes</a>\n",
                         name, r.ver, r.build, r.old_build, date, kNote, url, name, r.ver);
            } else {
                snprintf(row, sizeof(row), "• <b>%s %s</b> — збірка <b>%s</b> замість %s · %s · <a href=\"%s\">Release Notes</a>\n",
                         name, r.ver, r.build, r.old_build, date, url);
            }
            if (cnt && (util_tg_visible_len(text) + util_tg_visible_len(row) + 100 > cfg::kTgVisibleMax ||
                        strlen(text) + strlen(row) + 200 > cfg::kTgMsgSize)) {
                break;
            }
            util_append(text, cfg::kTgMsgSize, "%s", row);
            refs[cnt] = r.ref;
            ESP_LOGI(TAG, "Повторний випуск %s %s: %s замість %s — сповіщення", name, r.ver, r.build, r.old_build);
        }
        util_append(text, cfg::kTgMsgSize, "%s⬇️ <a href=\"%s\">Завантажити (Fortinet Support)</a>\n", n > 1 ? "\n" : "",
                    cfg::kFwDownloadUrl);
        const size_t base = i;
        {
            Guard g;   // до постановки: колбек може спрацювати раніше, ніж ми повернемося
            if (s_re_fly_n + cnt > cfg::kReissueMax) {
                return;
            }
            memcpy(&s_re_fly[s_re_fly_n], &s_re_new[base], cnt * sizeof(Reissue));
            s_re_fly_n += cnt;
        }
        TgSendOpts o;
        o.html = text;
        o.wait_ms = cfg::kTgEnqueueWaitMs;
        o.origin = kTgOrigReissue;
        o.refs = refs;
        o.nrefs = cnt;
        if (!telegram_send_ex(o)) {
            Guard g;
            s_re_fly_n -= cnt;   // колбеку не буде; додано останніми
            ESP_LOGW(TAG, "Черга Telegram повна — повторні випуски наступного разу");
            return;
        }
        i += cnt;
    }
}

static void recheck_pending()
{
    Pending list[cfg::kRnPendingMax];
    size_t n;
    {
        Guard g;
        n = s_pend_n;
        memcpy(list, s_pend, n * sizeof(Pending));
    }
    if (!n) {
        return;
    }
    int64_t now = time_now();
    bool changed = false;
    for (size_t i = 0; i < n; i++) {
        bool drop = false;
        int prod = list[i].prod < kProdCount ? list[i].prod : static_cast<int>(kProdFortiOS);
        const char *name = kPlatforms[prod].name;
        const uint32_t h = rn_hash(list[i].prod, list[i].ver);
        {
            Guard g;
            if (set_has(s_rn_fly, s_rn_fly_n, h)) {
                continue;   // сповіщення вже в дорозі — прибере колбек після доставки
            }
        }
        if (now && list[i].since && now - list[i].since > cfg::kRnPendingMaxSec) {
            ESP_LOGW(TAG, "Release Notes %s %s так і не з'явилися за 14 днів — більше не чекаю", name, list[i].ver);
            drop = true;
        } else if (rn_check(prod, list[i].ver) == 1) {
            char url[160];
            rn_url(prod, list[i].ver, url, sizeof(url));
            char text[512];
            snprintf(text, sizeof(text),
                     "📄 <b>Опубліковано Release Notes %s %s</b>\n<a href=\"%s\">%s %s Release Notes</a>", name,
                     list[i].ver, url, name, list[i].ver);
            if (!telegram_configured()) {
                ESP_LOGW(TAG, "Telegram не налаштовано — Release Notes %s %s більше не чекаю", name, list[i].ver);
                drop = true;
            } else if (!fos_enqueue(text, &h, 1, kTgOrigRn)) {
                ESP_LOGW(TAG, "Черга Telegram повна — Release Notes %s %s повідомлю наступного разу", name, list[i].ver);
            }
            // Поставлено в чергу — з очікуваних прибере колбек (fos_tg_done) після доставки
        }
        if (drop) {
            Guard g;
            for (size_t k = 0; k < s_pend_n; k++) {
                if (s_pend[k].prod == list[i].prod && !strcmp(s_pend[k].ver, list[i].ver)) {
                    memmove(&s_pend[k], &s_pend[k + 1], (s_pend_n - k - 1) * sizeof(Pending));
                    s_pend_n--;
                    break;
                }
            }
            changed = true;
        }
    }
    if (changed) {
        Guard g;
        save_pending();
    }
}

// Робочі буфери задачі fortios (PSRAM)
struct FosWork {
    // process_group()
    int new_idx[cfg::kFosMaxItems];
    int notify_idx[cfg::kFosMaxItems];
    int cl_of[cfg::kFosMaxItems];
    uint32_t refs[cfg::kFosMaxItems];
    int starts[cfg::kFosMaxItems + 1];   // межі частин зведення
    char tail[1024];                     // посилання наприкінці зведення
    // do_check(), finish()
    char sum_fw[cfg::kFosSumLen];        // підсумок релізів
    char sum[cfg::kFosSumLen];           // підсумок усієї перевірки
    char msg[cfg::kFosSumLen + 8];       // він же з ✅ / ❌ — у Telegram
};
static FosWork *s_work;

static void finish(bool ok, const char *text)
{
    char chat[cfg::kChatIdMaxLen + 1];
    {
        Guard g;
        util_copy(s_result_text, cfg::kFosSumLen, text);
        util_copy(chat, sizeof(chat), s_reply_chat);
        s_reply_chat[0] = '\0';
    }
    s_result = ok ? 2 : 3;
    if (chat[0]) {
        snprintf(s_work->msg, sizeof(s_work->msg), "%s %s", ok ? "✅" : "❌", text);
        telegram_send_chat(chat, s_work->msg);
    }
}

// Що сказати про продукт у підсумку перевірки: нічого (нових релізів немає), є нові, інше (вимкнено, фільтр, перший запуск)
enum GrpRes { kGrpQuiet, kGrpNew, kGrpNote };

// Обробити записи групи продуктів; t — підсумок одним рядком.
// FortiClient: нові записи однієї версії на різних платформах — одним повідомленням.
static GrpRes process_group(int grp, const FosItem *items, int n, const FosSettings &set, char *text, char *t, size_t tsize)
{
    const char *gname = kProducts[grp].name;
    const uint16_t gm = grp_mask(grp);
    const bool multi = grp == kFortiClient;
    bool enabled = grp_enabled(set, grp);
    int count = 0;
    for (int i = 0; i < n; i++) {
        count += (gm >> items[i].prod) & 1;
    }

    uint16_t unseeded = 0;
    {
        Guard g;
        for (int p = 0; p < kProdCount; p++) {
            if ((gm & (1u << p)) && !s_seeded[p]) {
                unseeded |= static_cast<uint16_t>(1u << p);
            }
        }
    }
    if (unseeded) {
        // Перший запуск: запам'ятовуємо все, що вже є, без сповіщень про кожен реліз
        {
            Guard g;
            for (int i = n - 1; i >= 0; i--) {
                if (unseeded & (1u << items[i].prod)) {
                    known_add(items[i].hash);
                    if (items[i].docs) {
                        s_docs_seeded[items[i].prod] = true;
                    }
                }
            }
            for (int p = 0; p < kProdCount; p++) {
                if (unseeded & (1u << p)) {
                    s_seeded[p] = true;
                }
            }
            save_known();
        }
        if (unseeded == gm && enabled && text) {
            snprintf(text, cfg::kTgMsgSize,
                     "🛡 <b>%s: моніторинг %s запущено</b>\n"
                     "Повідомлю про кожен новий реліз %s з посиланням на Release Notes.\n"
                     "Перевірка кожні %u хв\n\n<b>Актуальні релізи %s:</b>\n",
                     cfg::kDeviceName, gname, gname, (unsigned)set.interval_min, gname);
            append_group_latest(grp, set, text, cfg::kTgMsgSize);
            append_group_links(grp, text, cfg::kTgMsgSize);
            telegram_send(text, kTgAll);
        }
        ESP_LOGI(TAG, "%s: перший запуск, запам'ятовано %d релізів", gname, count);
        snprintf(t, tsize, "%s: запам'ятовано %d релізів, моніторинг запущено", gname, count);
        return kGrpNote;
    }

    {
        // Перше завантаження з docs.fortinet.com: наявні версії запам'ятовуємо без сповіщень
        Guard g;
        bool save = false;
        for (int p = 0; p < kProdCount; p++) {
            if (!(gm & (1u << p)) || !kPlatforms[p].docs_seed_key || s_docs_seeded[p]) {
                continue;
            }
            int nd = 0;
            for (int i = 0; i < n; i++) {
                if (items[i].prod == p && items[i].docs) {
                    known_add(items[i].hash);
                    nd++;
                }
            }
            if (nd) {
                s_docs_seeded[p] = true;
                save = true;
                ESP_LOGI(TAG, "%s: з docs.fortinet.com запам'ятовано %d версій", kPlatforms[p].name, nd);
            }
        }
        if (save) {
            save_known();
        }
    }

    // Нові записи — від старішого до новішого (у стрічці новіші перші). Відомим запис стає, лише коли Telegram
    // підтвердив доставку (fos_tg_done); поки сповіщення в дорозі — запис не вважається новим
    // Робочі масиви — у PSRAM (s_work, лише задача fortios)
    int *const new_idx = s_work->new_idx;
    int *const notify_idx = s_work->notify_idx;
    int *const cl_of = s_work->cl_of;   // номер повідомлення (FortiClient: одна версія — одне повідомлення)
    uint32_t *const refs = s_work->refs;
    int new_n = 0;
    {
        Guard g;
        for (int i = n - 1; i >= 0; i--) {
            if (!(gm & (1u << items[i].prod)) || known_has(items[i].hash) || set_has(s_fly, s_fly_n, items[i].hash)) {
                continue;
            }
            // Кілька записів однієї версії (повторний випуск між перевірками) — одне повідомлення, за найновішим
            bool dup = false;
            for (int j = 0; j < n && !dup; j++) {
                dup = j != i && items[j].hash == items[i].hash &&
                      (items[j].ts > items[i].ts || (items[j].ts == items[i].ts && j < i));
            }
            if (!dup) {
                new_idx[new_n++] = i;
            }
        }
    }
    const bool tg_ok = telegram_configured();
    int notify_n = 0;
    int ncl = 0;
    int skipped = 0;   // не за фільтром (або Telegram не налаштовано) — відомі одразу
    for (int k = 0; k < new_n; k++) {
        const FosItem &it = items[new_idx[k]];
        bool wanted = prod_enabled(set, it.prod) && (!it.fips || set.fips);
        ESP_LOGI(TAG, "Новий запис: %s (%s)", it.title, wanted ? "сповіщення" : "не за фільтром");
        if (wanted && !tg_ok) {
            ESP_LOGW(TAG, "Telegram не налаштовано — %s позначено відомим без сповіщення", it.title);
        }
        if (!wanted || !tg_ok) {
            Guard g;
            known_add(it.hash);
            skipped++;
            continue;
        }
        int c = -1;
        for (int j = 0; multi && j < notify_n; j++) {
            if (!strcmp(items[notify_idx[j]].ver, it.ver)) {
                c = cl_of[j];
            }
        }
        cl_of[notify_n] = c >= 0 ? c : ncl++;
        notify_idx[notify_n++] = new_idx[k];
    }
    if (skipped) {
        Guard g;
        save_known();
    }

    int queued = 0;          // записів, чиї сповіщення поставлено в чергу
    bool queue_full = false;
    if (text && ncl > cfg::kFosMaxNotifyPerCheck) {
        // Зведення: кожен запис — у тексті; не вміщується в ліміт Telegram — частинами «… · частина k» (refs частини —
        // лише її записи), посилання завантаження й продукту — наприкінці останньої частини
        char line[kTitleLen * 2 + 200];
        char head[160];
        char *const tail = s_work->tail;
        constexpr size_t kTailSize = sizeof(s_work->tail);
        tail[0] = '\0';
        util_append(tail, kTailSize, "\n⬇️ <a href=\"%s\">Завантажити (Fortinet Support)</a>\n", cfg::kFwDownloadUrl);
        append_group_links(grp, tail, kTailSize);
        auto make_line = [&](const FosItem &it) {
            if (it.fips) {
                char title[kTitleLen * 2];
                util_html_escape(title, sizeof(title), it.title);
                snprintf(line, sizeof(line), "• %s\n", title);
            } else {
                char url[160];
                rn_url(it.prod, it.ver, url, sizeof(url));
                snprintf(line, sizeof(line), "• <b>%s</b>%s%s %s — <a href=\"%s\">Release Notes</a>\n", it.ver,
                         multi ? " " : "", kPlatforms[it.prod].plat, it.build, url);
            }
        };
        auto make_head = [&](int part, int parts) {
            if (parts > 1) {
                snprintf(head, sizeof(head), "🆕 <b>Нові релізи %s (%d) · частина %d</b>\n\n", gname, notify_n, part);
            } else {
                snprintf(head, sizeof(head), "🆕 <b>Нові релізи %s (%d)</b>\n\n", gname, notify_n);
            }
        };
        make_head(99, 99);
        const size_t max_vis = cfg::kTgVisibleMax - util_tg_visible_len(head);
        const size_t max_bytes = cfg::kTgMsgSize - 1 - strlen(head);
        int *const starts = s_work->starts;
        int parts = 0;
        size_t vis = 0, bytes = 0;
        for (int k = 0; k <= notify_n; k++) {
            // k == notify_n — хвіст (посилання): завжди в останній частині
            if (k < notify_n) {
                make_line(items[notify_idx[k]]);
            }
            const char *l = k < notify_n ? line : tail;
            const size_t lv = util_tg_visible_len(l);
            const size_t lb = strlen(l);
            if (!parts || vis + lv > max_vis || bytes + lb > max_bytes) {
                starts[parts++] = k;
                vis = 0;
                bytes = 0;
            }
            vis += lv;
            bytes += lb;
        }
        starts[parts] = notify_n + 1;
        for (int p = 0; p < parts && !queue_full; p++) {
            make_head(p + 1, parts);
            util_copy(text, cfg::kTgMsgSize, head);
            int nr = 0;
            for (int k = starts[p]; k < starts[p + 1]; k++) {
                if (k == notify_n) {
                    util_append(text, cfg::kTgMsgSize, "%s", tail);
                    continue;
                }
                make_line(items[notify_idx[k]]);
                util_append(text, cfg::kTgMsgSize, "%s", line);
                refs[nr++] = items[notify_idx[k]].hash;
            }
            if (fos_enqueue(text, refs, static_cast<size_t>(nr), kTgOrigFw)) {
                queued += nr;
            } else {
                queue_full = true;
            }
        }
    } else if (text) {
        for (int c = 0; c < ncl && !queue_full; c++) {
            const FosItem *list[kFctPlatCount + 1];
            int rn[kFctPlatCount + 1];
            int cnt = 0;
            for (int k = 0; k < notify_n && cnt <= kFctPlatCount; k++) {
                if (cl_of[k] != c) {
                    continue;
                }
                const FosItem &it = items[notify_idx[k]];
                rn[cnt] = it.fips ? -1 : (it.docs ? 1 : rn_check(it.prod, it.ver));
                if (rn[cnt] == 0) {
                    pending_add(it.prod, it.ver);
                }
                refs[cnt] = it.hash;   // FortiClient з кількома платформами — одне повідомлення, refs усіх платформ
                list[cnt++] = &it;
            }
            if (!cnt) {
                continue;
            }
            if (multi) {
                build_fct_text(list, rn, cnt, false, text, cfg::kTgMsgSize);
            } else {
                build_release_text(*list[0], rn[0], false, text, cfg::kTgMsgSize);
            }
            if (fos_enqueue(text, refs, static_cast<size_t>(cnt), kTgOrigFw)) {
                queued += cnt;
            } else {
                queue_full = true;   // решту — наступна перевірка
            }
        }
    }
    if (queue_full) {
        ESP_LOGW(TAG, "%s: черга Telegram повна — решту сповіщень надішлю наступного разу", gname);
    }
    if (queued) {
        snprintf(t, tsize, "%s: нових релізів — %d, сповіщення поставлено в чергу%s", gname, notify_n,
                 queued < notify_n ? " (решта — наступного разу)" : "");
    } else if (notify_n) {
        snprintf(t, tsize, "%s: нових релізів — %d, черга Telegram повна — сповіщення наступного разу", gname, notify_n);
    } else if (new_n) {
        snprintf(t, tsize, "%s: нових за вашими фільтрами немає (поза фільтром: %d)", gname, new_n);
    } else if (!enabled) {
        snprintf(t, tsize, "%s: сповіщення вимкнено", gname);
    } else {
        snprintf(t, tsize, "%s: нових релізів немає (у стрічці %d)", gname, count);
        return kGrpQuiet;
    }
    return notify_n ? kGrpNew : kGrpNote;
}

// Наприкінці перевірки релізів: docs.fortinet.com відповів не на все — повторити раніше за звичайний інтервал
static void plan_docs_retry()
{
    s_docs_fails = s_docs_fail ? s_docs_fails + 1 : 0;
    if (!s_docs_fail) {
        return;
    }
    Guard g;
    const uint32_t min = util_backoff(cfg::kDocsRetryMin, s_docs_fails, s_set.interval_min);
    s_next_check_ms = mono_ms() + static_cast<int64_t>(min) * 60000;
    s_docs_retry = true;
    ESP_LOGW(TAG, "docs.fortinet.com: не все завантажено — повтор через %u хв", (unsigned)min);
}

// Релізи: true — стрічку оброблено; t — підсумок
static bool check_releases(char *t, size_t tsize)
{
    char err[96] = "";
    s_docs_fail = false;
    FosItem *items = static_cast<FosItem *>(ps_alloc(cfg::kFosMaxItems * sizeof(FosItem)));
    if (!items) {
        snprintf(err, sizeof(err), "мало пам'яті");
    }
    int n = items ? fetch_feed(items, cfg::kFosMaxItems, err, sizeof(err)) : -1;
    if (items) {
        health_report(kSrcFirmware, n >= 0, err, n == -2);
    }
    int64_t now = time_now();
    {
        Guard g;
        s_last_check_ts = now;
        s_docs_retry = false;
        s_next_check_ms = mono_ms() + static_cast<int64_t>(n < 0 ? cfg::kFosRetryMin : s_set.interval_min) * 60000;
        if (n < 0) {
            util_copy(s_last_err, sizeof(s_last_err), err);
        } else {
            s_last_err[0] = '\0';
            s_last_ok_ts = now;
            s_feed_items = n;
        }
    }
    if (n < 0) {
        ESP_LOGW(TAG, "Перевірка не вдалася: %s (повтор через %u хв)", err, (unsigned)cfg::kFosRetryMin);
        snprintf(t, tsize, "Релізи: не вдалося завантажити стрічку: %s", err);
        free(items);
        return false;
    }
    storage_set_i64("fos_ok", now);

    FosSettings set;
    fortios_get_settings(&set);
    // Гілки, яких у стрічці немає, — з docs.fortinet.com (за джерелом гілок продукту); derr — остання помилка
    char (*derr)[96] = static_cast<char (*)[96]>(ps_alloc(sizeof(char[96]) * kProductCount));
    if (derr) {
        memset(derr, 0, sizeof(char[96]) * kProductCount);
        for (int p = 0; p < kProductCount; p++) {
            if (!grp_enabled(set, p)) {
                continue;
            }
            switch (kProducts[p].branches) {
            case kBrFollowFos:
                n += fetch_fsw_docs(items, n, cfg::kFosMaxItems, derr[p], sizeof(derr[p]));
                break;
            case kBrFctDocs:
                n += fetch_fct_docs(items, n, cfg::kFosMaxItems, set, derr[p], sizeof(derr[p]));
                break;
            case kBrDocs:
                n += fetch_branch_docs(p, items, n, cfg::kFosMaxItems, derr[p], sizeof(derr[p]));
                break;
            default:
                break;
            }
        }
    }
    update_flc();   // FortiLink Compatibility — і для FortiOS, і для FortiSwitchOS
    update_latest(items, n, set);
    update_eol();
    update_rn_dates(set);
    {
        Guard g;
        int ns = 0;
        for (size_t i = 0; i < s_latest_n; i++) {
            char why[160];
            if (s_latest[i].prod < kProdCount && latest_stale(s_latest[i], why, sizeof(why))) {
                ESP_LOGI(TAG, "Застаріла гілка %s %d.%d: %s", kPlatforms[s_latest[i].prod].name, (int)s_latest[i].maj,
                         (int)s_latest[i].min, why);
                ns++;
            }
        }
        ESP_LOGI(TAG, "Застарілих гілок: %d (поріг %u міс.)", ns, (unsigned)s_set.stale_months);
    }
    if (grp_enabled(set, kFortiSwitch)) {
        for (int i = 0; i < n; i++) {
            if (items[i].prod == kProdFortiSwitch && !items[i].fips) {
                items[i].rn_ts = latest_rn_ts(kProdFortiSwitch, items[i].ver);
            }
        }
    }
    char *text = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    if (!text) {
        // Без буфера повідомлення нічого не надіслати — і нічого не позначати відомим: повтор через kFosRetryMin
        ESP_LOGW(TAG, "Мало пам'яті для повідомлення — повтор через %u хв", (unsigned)cfg::kFosRetryMin);
        snprintf(t, tsize, "Релізи: мало пам'яті — повтор через %u хв", (unsigned)cfg::kFosRetryMin);
        {
            Guard g;
            util_copy(s_last_err, sizeof(s_last_err), "мало пам'яті");
            s_next_check_ms = mono_ms() + static_cast<int64_t>(cfg::kFosRetryMin) * 60000;
        }
        free(derr);
        free(items);
        return false;
    }
    eol_remind(text);
    {
        // До обробки всіх груп: інакше новий реліз одного продукту витіснив би запис іншого, до якого черга ще не дійшла.
        // У NVS порядок потрапить разом із наступним новим релізом, а після перезапуску відновиться першою перевіркою
        Guard g;
        for (int i = n - 1; i >= 0; i--) {
            known_touch(items[i].hash);
        }
    }
    t[0] = '\0';
    bool quiet = false, any_new = false;
    for (int grp = 0; grp < kProductCount; grp++) {
        char part[200];
        const GrpRes res = process_group(grp, items, n, set, text, part, sizeof(part));
        ESP_LOGI(TAG, "%s", part);
        any_new = any_new || res == kGrpNew;
        const char *e = derr ? derr[grp] : "";
        if (res == kGrpQuiet && !e[0]) {
            quiet = true;   // без новин — одним рядком наприкінці
            continue;
        }
        util_append(t, tsize, "%s%s", t[0] ? "\n" : "", part);
        if (e[0]) {
            util_append(t, tsize, " (docs.fortinet.com недоступний: %s)", e);
        }
    }
    if (quiet && !any_new) {
        util_append(t, tsize, "%sРелізи: нових релізів не виявлено", t[0] ? "\n" : "");
    }
    notify_reissues(text);
    free(text);
    free(derr);
    free(items);
    recheck_pending();
    plan_docs_retry();
    return true;
}

static void do_check(int scope = 0)
{
    s_checking = true;
    char *const t1 = s_work->sum_fw;
    t1[0] = '\0';
    char t2[220] = "";
    bool ok1 = true;
    int ok2 = 0;
    if (scope != 2) {
        ok1 = check_releases(t1, sizeof(s_work->sum_fw));
    }
    if (scope != 1) {
        if (scope == 2) {
            update_eol();
        }
        ok2 = psirt_run(t2, sizeof(t2));   // -1 — помилка, 0 — вимкнено, 1 — успіх
        Guard g;
        s_ps_last_ms = mono_ms();
        s_ps_failed = ok2 < 0;
    }
    char *const t = s_work->sum;
    constexpr size_t kSize = sizeof(s_work->sum);
    if (scope == 2) {
        util_copy(t, kSize, ok2 == 0 ? "Вразливості: сповіщення про вразливості вимкнено для всіх продуктів" : t2);
    } else if (ok2 == 0) {
        util_copy(t, kSize, t1);
    } else {
        util_copy(t, kSize, t1);
        util_append(t, kSize, "\n%s", t2);
    }
    finish(ok1 && ok2 >= 0, t);
    s_checking = false;
    if (scope != 1) {
        psirt_kev_check();   // після відповіді: завантаження списків може тривати кілька хвилин
    }
}

// Найновіший звичайний реліз групи — у Telegram як тест формату
// (найновіша версія, не дата: у версій з docs.fortinet.com дати немає)
static void do_resend(uint16_t mask)
{
    FosSettings set;
    fortios_get_settings(&set);
    for (int grp = 0; grp < kProductCount; grp++) {
        if (!(mask & (1u << grp))) {
            continue;
        }
        uint16_t pm = grp_mask(grp);
        if (grp == kFortiClient && (set.fct_plat & kFctPlatAll)) {
            pm = static_cast<uint16_t>((set.fct_plat & kFctPlatAll) << kProdFctWindows);
        }
        Latest best = {};
        Latest same[kFctPlatCount + 1];
        int cnt = 0;
        {
            Guard g;
            for (size_t i = 0; i < s_latest_n; i++) {
                const Latest &l = s_latest[i];
                if ((pm & (1u << l.prod)) &&
                    (!best.ver[0] || ver_cmp(l.maj, l.min, l.pat, best.maj, best.min, best.pat) > 0)) {
                    best = l;
                }
            }
            for (size_t i = 0; best.ver[0] && i < s_latest_n && cnt <= kFctPlatCount; i++) {
                if ((pm & (1u << s_latest[i].prod)) && !strcmp(s_latest[i].ver, best.ver)) {
                    same[cnt++] = s_latest[i];
                }
            }
        }
        if (!cnt) {
            ESP_LOGW(TAG, "%s: немає даних для тестового надсилання", kProducts[grp].name);
            continue;
        }
        // Платформи — у порядку Windows, macOS, Linux, EMS
        for (int a = 0; a < cnt; a++) {
            for (int b = a + 1; b < cnt; b++) {
                if (same[b].prod < same[a].prod) {
                    Latest x = same[a];
                    same[a] = same[b];
                    same[b] = x;
                }
            }
        }
        FosItem its[kFctPlatCount + 1] = {};
        const FosItem *list[kFctPlatCount + 1];
        int rn[kFctPlatCount + 1];
        for (int k = 0; k < cnt; k++) {
            FosItem &it = its[k];
            const Latest &l = same[k];
            snprintf(it.title, sizeof(it.title), "%s%s", kPlatforms[l.prod].feed_prefix, l.ver);
            util_copy(it.ver, kVerLen, l.ver);
            util_copy(it.build, kBuildLen, l.build);
            it.prod = l.prod;
            it.maj = l.maj;
            it.min = l.min;
            it.pat = l.pat;
            it.ts = l.ts;
            it.rn_ts = l.rn_ts;
            rn[k] = rn_check(l.prod, it.ver);
            list[k] = &it;
        }
        char *text = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
        if (text) {
            if (grp == kFortiClient) {
                build_fct_text(list, rn, cnt, true, text, cfg::kTgMsgSize);
            } else {
                build_release_text(its[0], rn[0], true, text, cfg::kTgMsgSize);
            }
            telegram_send(text, kTgAll);
            free(text);
        }
    }
}

static void fortios_task(void *)
{
    bool ready_logged = false;
    int64_t ready_since = -1;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(1000));
        health_task_beat(kTaskFortios);   // цикл — щосекунди; перевірка між відмітками — до kWdFortiosSec
        if (s_reset_req.exchange(false)) {
            Guard g;
            s_known_n = 0;
            for (bool &sd : s_seeded) {
                sd = false;
            }
            s_pend_n = 0;
            storage_erase("fos_known");
            storage_erase("fos_pend2");
            for (int p = 0; p < kProdCount; p++) {
                storage_set_u32(kPlatforms[p].seed_key, 0);
                s_docs_seeded[p] = false;
                if (kPlatforms[p].docs_seed_key) {
                    storage_set_u32(kPlatforms[p].docs_seed_key, 0);
                }
            }
            memset(s_docs_ms, 0, sizeof(s_docs_ms));
            ESP_LOGW(TAG, "Історію релізів скинуто");
        }
        if (!g_have_ip || !time_is_synced()) {
            ready_since = -1;
            if (s_check_req.exchange(false)) {
                finish(false, g_have_ip ? "час ще не синхронізовано (NTP)" : "немає підключення до Wi-Fi");
            }
            continue;
        }
        int64_t now = mono_ms();
        if (ready_since < 0) {
            ready_since = now;
            if (!ready_logged) {
                ESP_LOGI(TAG, "Мережа і час готові — перша перевірка за %u с", (unsigned)(cfg::kFosFirstDelayMs / 1000));
                ready_logged = true;
            }
        }
        bool due;
        bool docs_retry;
        {
            Guard g;
            docs_retry = s_docs_retry;
            due = s_next_check_ms ? now >= s_next_check_ms : now - ready_since >= cfg::kFosFirstDelayMs;
        }
        PsirtSettings ps;
        psirt_get_settings(&ps);
        bool ps_due;
        {
            Guard g;
            int64_t every = static_cast<int64_t>(s_ps_failed ? cfg::kFosRetryMin : ps.interval_min) * 60000;
            ps_due = s_ps_last_ms && now - s_ps_last_ms >= every;
        }
        if (s_check_req.exchange(false)) {
            do_check(s_check_scope.exchange(0));   // на запит: усе, лише релізи або лише вразливості
        } else if (due) {
            do_check(docs_retry ? 1 : 0);   // релізи і вразливості; повтор через docs.fortinet.com — лише релізи
        } else if (ps_due) {
            // Вразливості — за власним розкладом
            s_checking = true;
            update_eol();   // якщо Product Lifecycle під час перевірки релізів був недоступний — повторити раніше
            char t2[220];
            int ok2 = psirt_run(t2, sizeof(t2));
            {
                Guard g;
                s_ps_last_ms = mono_ms();
                s_ps_failed = ok2 < 0;
            }
            s_checking = false;
            psirt_kev_check();
        }
        uint16_t rm = s_resend_mask.exchange(0);
        if (rm) {
            do_resend(rm);
        }
        psirt_poll_test();
    }
}

bool fortios_request_check(const char *reply_chat, int scope)
{
    if (s_checking || s_check_req) {
        return false;
    }
    {
        Guard g;
        util_copy(s_reply_chat, sizeof(s_reply_chat), reply_chat ? reply_chat : "");
    }
    s_result = 1;
    s_check_scope = scope >= 0 && scope <= 2 ? scope : 0;
    s_check_req = true;
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
    return true;
}

bool fortios_branch_newest(int prod, int maj, int min, char *ver, size_t vsize, char *note, size_t nsize)
{
    ver[0] = '\0';
    note[0] = '\0';
    Guard g;
    for (size_t i = 0; i < s_latest_n; i++) {
        const Latest &l = s_latest[i];
        if (l.prod != prod || l.maj != maj || l.min != min) {
            continue;
        }
        util_copy(ver, vsize, l.ver);
        char why[160];
        if (latest_stale(l, why, sizeof(why))) {
            snprintf(note, nsize, "гілка застаріла: %s", why);
        } else {
            eol_note(l, note, nsize);
        }
        return true;
    }
    // Гілки у стрічці вже немає: найновішої версії плата не знає, але чи скінчилася підтримка — може знати
    char why[160];
    if (!old_branch_ended(prod, maj, min, why, sizeof(why))) {
        return false;
    }
    snprintf(note, nsize, "гілка застаріла: %s", why);
    return true;
}

int fortios_check_result(char *text, size_t size)
{
    int r = s_result;
    Guard g;
    util_copy(text, size, r >= 2 ? s_result_text : "");
    return r;
}

bool fortios_request_resend(int grp)
{
    if (grp < 0 || grp >= kProductCount) {
        return false;
    }
    {
        Guard g;
        bool any = false;
        for (size_t i = 0; i < s_latest_n; i++) {
            any = any || kPlatforms[s_latest[i].prod].group == grp;
        }
        if (!any) {
            return false;
        }
    }
    s_resend_mask |= static_cast<uint16_t>(1u << grp);
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
    return true;
}

void fortios_reset_history()
{
    s_reset_req = true;
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
}

// Актуальні релізи продукту (гілки від новішої до старішої) — елементи масиву JSON
static bool json_latest(int prod, char *buf, size_t size, size_t *o, bool *first)
{
    bool used[kLatestMax] = {};
    for (;;) {
        int best = -1;
        for (size_t i = 0; i < s_latest_n; i++) {
            if (!used[i] && s_latest[i].prod == prod &&
                (best < 0 || ver_cmp(s_latest[i].maj, s_latest[i].min, 0, s_latest[best].maj, s_latest[best].min, 0) > 0)) {
                best = static_cast<int>(i);
            }
        }
        if (best < 0) {
            return true;
        }
        used[best] = true;
        const Latest &l = s_latest[best];
        char date[24];
        char url[160];
        util_fmt_datetime(l.ts, date, sizeof(date));
        rn_url(prod, l.ver, url, sizeof(url));
        char rd[16] = "";
        if (l.rn_ts > 0) {
            util_fmt_date(l.rn_ts, rd, sizeof(rd));
        }
        char why[160];
        bool st = latest_stale(l, why, sizeof(why));
        char note[128];   // «підтримка до … (лише критичні виправлення)» — ~85 байтів UTF-8
        eol_note(l, note, sizeof(note));
        int w = snprintf(buf + *o, size - *o,
                         "%s{\"v\":\"%s\",\"b\":\"%s\",\"d\":\"%s\",\"rn\":\"%s\",\"rd\":\"%s\",\"p\":\"%s\","
                         "\"st\":%s,\"why\":\"%s\",\"eol\":\"%s\"}",
                         *first ? "" : ",", l.ver, l.build, l.ts > 0 ? date : "", url, rd, kPlatforms[prod].plat,
                         st ? "true" : "false", why, note);
        if (w < 0 || *o + static_cast<size_t>(w) >= size) {
            return false;
        }
        *o += static_cast<size_t>(w);
        *first = false;
    }
}

static bool json_put(char *buf, size_t size, size_t *o, const char *s)
{
    int w = snprintf(buf + *o, size - *o, "%s", s);
    if (w < 0 || *o + static_cast<size_t>(w) >= size) {
        return false;
    }
    *o += static_cast<size_t>(w);
    return true;
}

bool fortios_json(char *buf, size_t size)
{
    PsirtSettings ps;
    psirt_get_settings(&ps);
    Guard g;
    long long ps_left = -1;
    if (s_ps_last_ms) {
        int64_t every = static_cast<int64_t>(s_ps_failed ? cfg::kFosRetryMin : ps.interval_min) * 60000;
        ps_left = (s_ps_last_ms + every - mono_ms()) / 1000;
        if (ps_left < 0) {
            ps_left = 0;
        }
    }
    char last[24];
    char ok[24];
    char err[200];
    util_fmt_datetime(s_last_check_ts, last, sizeof(last));
    util_fmt_datetime(s_last_ok_ts, ok, sizeof(ok));
    util_json_escape(err, sizeof(err), s_last_err);
    int64_t left = s_next_check_ms ? (s_next_check_ms - mono_ms()) / 1000 : -1;
    // Вмикачі продуктів — під тими ж іменами, що й поля форми (fos, fsw, fct, …)
    int w = snprintf(buf, size, "{");
    for (int p = 0; p < kProductCount && w > 0 && static_cast<size_t>(w) < size; p++) {
        w += snprintf(buf + w, size - w, "\"%s\":%s,", kProducts[p].web, (s_set.notify & product_bit(p)) ? "true" : "false");
    }
    if (w < 0 || static_cast<size_t>(w) >= size) {
        return false;
    }
    size_t o = static_cast<size_t>(w);
    w = snprintf(buf + o, size - o,
                 "\"stale_months\":%u,\"interval\":%u,\"interval_min\":%u,\"interval_max\":%u,\"fips\":%s,"
                 "\"fct_plat\":%u,\"up\":\"%s\",\"flc\":\"%s\","
                 "\"checking\":%s,\"state\":%d,\"last_check\":\"%s\",\"last_ok\":\"%s\","
                 "\"err\":\"%s\",\"next_in\":%lld,\"ps_next_in\":%lld,\"known\":%u,\"items\":%d,\"seeded\":%s,\"feed\":\"%s\"",
                 (unsigned)s_set.stale_months, (unsigned)s_set.interval_min, (unsigned)cfg::kFosIntervalMinMin,
                 (unsigned)cfg::kFosIntervalMaxMin, s_set.fips ? "true" : "false", (unsigned)s_set.fct_plat,
                 cfg::kUpgradeToolUrl, s_flc_url, s_checking ? "true" : "false", s_result.load(), last, ok, err,
                 (long long)left, ps_left, (unsigned)s_known_n, s_feed_items, s_seeded[kProdFortiOS] ? "true" : "false",
                 cfg::kFwFeedUrl);
    if (w < 0 || o + static_cast<size_t>(w) >= size) {
        return false;
    }
    o += static_cast<size_t>(w);
    // Актуальні релізи: FortiOS — "latest", решта — "<web>_latest" (FortiClient — усі платформи в одному масиві)
    for (int p = 0; p < kProductCount; p++) {
        char key[24];
        snprintf(key, sizeof(key), ",\"%s%s\":[", p == kFortiOS ? "" : kProducts[p].web, p == kFortiOS ? "latest" : "_latest");
        if (!json_put(buf, size, &o, key)) {
            return false;
        }
        bool first = true;
        for (int i = 0; i < kProducts[p].nplat; i++) {
            if (!json_latest(kProducts[p].first + i, buf, size, &o, &first)) {
                return false;
            }
        }
        if (!json_put(buf, size, &o, "]")) {
            return false;
        }
    }
    w = snprintf(buf + o, size - o, ",\"pending\":[");
    if (w < 0 || o + static_cast<size_t>(w) >= size) {
        return false;
    }
    o += static_cast<size_t>(w);
    for (size_t i = 0; i < s_pend_n; i++) {
        int prod = s_pend[i].prod < kProdCount ? s_pend[i].prod : static_cast<int>(kProdFortiOS);
        w = snprintf(buf + o, size - o, "%s\"%s %s\"", i ? "," : "", kPlatforms[prod].name, s_pend[i].ver);
        if (w < 0 || o + static_cast<size_t>(w) >= size) {
            return false;
        }
        o += static_cast<size_t>(w);
    }
    if (o + 3 >= size) {
        return false;
    }
    snprintf(buf + o, size - o, "]}");
    return true;
}

static void load_eol_sent()
{
    size_t len = sizeof(s_eol_sent);
    s_eol_sent_n = 0;
    s_first_run = storage_get_blob("eol_sent", s_eol_sent, &len) != ESP_OK || len % sizeof(EolSent) != 0;
    if (!s_first_run && s_eol_sent[0].prod != kEolNoProd) {
        s_eol_sent_n = len / sizeof(EolSent);
    }
}

void fortios_init()
{
    s_mtx = xSemaphoreCreateMutex();
    configASSERT(s_mtx);
    s_known = static_cast<uint32_t *>(ps_alloc(cfg::kFosKnownMax * sizeof(uint32_t)));
    configASSERT(s_known);
    s_work = static_cast<FosWork *>(ps_alloc(sizeof(FosWork)));
    configASSERT(s_work);
    s_result_text = static_cast<char *>(ps_alloc(cfg::kFosSumLen));
    configASSERT(s_result_text);
    s_result_text[0] = '\0';
    load_state();
    load_eol_sent();
    telegram_set_done_cb(kTgOrigFw, fos_tg_done);
    telegram_set_done_cb(kTgOrigRn, fos_tg_done);
    telegram_set_done_cb(kTgOrigReissue, reissue_tg_done);
    telegram_set_done_cb(kTgOrigEol, eol_tg_done);
    ESP_LOGI(TAG, "Відомих релізів: %u, актуальних гілок: %u, очікують Release Notes: %u, перевірка кожні %u хв",
             (unsigned)s_known_n, (unsigned)s_latest_n, (unsigned)s_pend_n, (unsigned)s_set.interval_min);
}

void fortios_start()
{
    xTaskCreate(fortios_task, "fortios", cfg::kFosTaskStack, nullptr, cfg::kFosTaskPrio, &s_task);
}

uint8_t fortios_fct_platforms()
{
    Guard g;
    return s_set.fct_plat & kFctPlatAll;   // і для вразливостей, тож не залежить від вмикача релізів
}

int64_t fortios_ps_next_sec()
{
    PsirtSettings ps;
    psirt_get_settings(&ps);
    Guard g;
    if (!s_ps_last_ms) {
        return -1;
    }
    int64_t every = static_cast<int64_t>(s_ps_failed ? cfg::kFosRetryMin : ps.interval_min) * 60000;
    int64_t left = (s_ps_last_ms + every - mono_ms()) / 1000;
    return left > 0 ? left : 0;
}
