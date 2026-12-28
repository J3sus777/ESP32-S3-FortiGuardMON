#include "psirt.h"

#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>
#include <cstddef>
#include <ctime>

#include "cJSON.h"
#include "esp_heap_caps.h"
#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "auth.h"
#include "config.h"
#include "fortios.h"
#include "health.h"
#include "https.h"
#include "kev.h"
#include "net.h"
#include "storage.h"
#include "telegram.h"
#include "time_sync.h"
#include "util.h"

static const char *TAG = "psirt";

constexpr const char *kArticlePrefix = cfg::kPsirtArticleUrl;


// Запис стрічки
struct PsItem {
    char id[20];       // FG-IR-26-288
    char title[200];
    char link[128];
    char csaf[300];
    char desc[700];    // опис без HTML
    int64_t ts;
    int64_t rev;       // дата перегляду ("Revised on …"); немає — ts
    int cvss10;        // з опису в стрічці (-1 — немає)
    bool exploited;
    uint32_t hash;
};

// Рядки, що не вмістилися в буфер переліку: для точного «… і ще N» (hash — щоб не рахувати повтори)
struct Lost {
    uint16_t n;
    uint32_t hash[cfg::kPsirtLostMax];
};

// Чи зачіпає оголошення версії обладнання з вкладки «Звіт» (біт k — k-та введена версія продукту)
struct HwRes {
    uint16_t seen;                 // продукт має в CSAF хоч один рядок, застосовний до звичайної прошивки
    uint8_t yes[kProductCount];    // версія входить у перелік уражених
    uint8_t unk[kProductCount];    // є рядок, який для цієї версії не розібрано
};

// Розбір CSAF (~13 КБ — лише в PSRAM, не на стеку)
struct Advisory {
    uint16_t mask;        // уражені продукти: bit kFortiOS / kFortiSwitch / kFortiClient / kFortiAuth
    uint8_t fc_plat;      // платформи FortiClient (біти kFctPlat…; 0 — невідомо)
    char cves[cfg::kPsirtCvesSize];   // через ", "
    int cvss10;        // -1 — немає
    char sev[16];
    char impact[120];
    char affected[cfg::kPsirtAffectedSize];   // рядки "• …\n"
    char fixed[cfg::kPsirtFixedSize];
    Lost cves_lost;
    Lost affected_lost;
    Lost fixed_lost;
    char summary[420];
    bool has_score;       // у CSAF є хоч одна оцінка CVSS v3 (будь-якої вразливості)
    bool exploited;       // експлуатують: сказано в references[].summary або є в каталозі CISA KEV
    bool csaf;            // CSAF завантажено й розібрано (зокрема заготовку)
    uint32_t aff_hash;    // суми хешів унікальних рядків: не залежать від порядку
    uint32_t fix_hash;
    HwRes hw;             // версії обладнання; усе по нулях (CSAF немає, заготовка) — «не вдалося перевірити»
};

// Експлуатується — за стрічкою, за CSAF або за каталогом CISA KEV
static bool is_exploited(const PsItem &it, const Advisory &a) { return it.exploited || a.exploited; }

// Останні оголошення продукту (NVS kRecentKey)
struct Recent {
    char id[20];
    char title[120];
    char cve[24];
    int16_t cvss10;
    uint8_t exploited;
    uint8_t sev;          // рівень зі списку FortiGuard, якщо CVSS невідомий: 1 Low, 2 Medium, 3 High, 4 Critical
    int64_t ts;
};

struct CsafFail {
    uint32_t hash;
    int count;
};

static SemaphoreHandle_t s_mtx;
static PsirtSettings s_set;
static uint32_t *s_known;
static uint32_t s_known_n = 0;
static bool s_seeded = false;
static bool s_rseeded[kProductCount];   // «останні» продукту заповнено (для нового продукту — окремо від s_seeded)
static Recent s_recent[kProductCount][cfg::kPsirtRecentMax];
static size_t s_recent_n[kProductCount];
static int64_t s_last_check_ts = 0;
static int64_t s_last_ok_ts = 0;
static char s_last_err[96];
static int s_feed_items = 0;
static CsafFail s_fail[8];
static std::atomic<bool> s_reset_req{false};
static std::atomic<int> s_test_req{-1};   // продукт для тестового надсилання (-1 — немає)
static int64_t s_list_ms[kProductCount];       // коли востаннє доповнювали «останні» зі списку FortiGuard (мс від запуску)

namespace {
class Guard {
public:
    Guard() { xSemaphoreTake(s_mtx, portMAX_DELAY); }
    ~Guard() { xSemaphoreGive(s_mtx); }
    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
};
} // namespace

static void *ps_alloc(size_t n)
{
    void *p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : malloc(n);
}

// ---------------------------------------------------------------------------
// Налаштування і стан
// ---------------------------------------------------------------------------
void psirt_get_settings(PsirtSettings *out)
{
    Guard g;
    *out = s_set;
}

bool psirt_save_settings(const PsirtSettings &in, char *err, size_t err_size)
{
    if (in.min_cvss10 > 100) {
        snprintf(err, err_size, "Мінімальний CVSS — від 0 до 10");
        return false;
    }
    if (in.interval_min < cfg::kFosIntervalMinMin || in.interval_min > cfg::kFosIntervalMaxMin) {
        snprintf(err, err_size, "Періодичність перевірки вразливостей — від %u до %u хв", (unsigned)cfg::kFosIntervalMinMin,
                 (unsigned)cfg::kFosIntervalMaxMin);
        return false;
    }
    if (storage_set_u32("ps_notify", in.notify & kAllProducts) != ESP_OK ||
        storage_set_u32("ps_min", in.min_cvss10) != ESP_OK ||
        storage_set_u32("ps_int", in.interval_min) != ESP_OK) {
        snprintf(err, err_size, "Не вдалося зберегти");
        return false;
    }
    char on[200] = "";
    for (int p = 0; p < kProductCount; p++) {
        if (in.notify & product_bit(p)) {
            util_append(on, sizeof(on), "%s%s", on[0] ? ", " : "", kProducts[p].name);
        }
    }
    Guard g;
    s_set = in;
    s_set.notify &= kAllProducts;
    ESP_LOGI(TAG, "Налаштування: мінімальний CVSS %u.%u, кожні %u хв; сповіщення: %s", in.min_cvss10 / 10,
             in.min_cvss10 % 10, (unsigned)in.interval_min, on[0] ? on : "вимкнено");
    return true;
}

static bool prod_on(const PsirtSettings &set, int p) { return set.notify & product_bit(p); }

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
    if (s_known_n >= cfg::kPsirtKnownMax) {
        memmove(s_known, s_known + 1, (cfg::kPsirtKnownMax - 1) * sizeof(uint32_t));
        s_known_n = cfg::kPsirtKnownMax - 1;
    }
    s_known[s_known_n++] = h;
}

// Оголошення «в дорозі»: поставлено в чергу Telegram, доставку ще не підтверджено (під Guard). Відомим запис стає лише
// в колбеку psirt_tg_done — після перезапуску посеред доставки наступна перевірка знайде його у стрічці знову
static uint32_t s_inflight[cfg::kPsirtInflightMax];
static size_t s_inflight_n = 0;

static bool inflight_has(uint32_t h)
{
    for (size_t i = 0; i < s_inflight_n; i++) {
        if (s_inflight[i] == h) {
            return true;
        }
    }
    return false;
}

static void inflight_del(uint32_t h)
{
    for (size_t i = 0; i < s_inflight_n; i++) {
        if (s_inflight[i] == h) {
            s_inflight[i] = s_inflight[--s_inflight_n];
            return;
        }
    }
}

// Колбек Telegram: сповіщення оброблено (доставлено або остаточна помилка) — записи відомі в будь-якому разі,
// інакше повтори щогодини були б нескінченні
static void psirt_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered)
{
    (void)origin;
    Guard g;
    for (size_t i = 0; i < n; i++) {
        inflight_del(refs[i]);
        known_add(refs[i]);
    }
    storage_set_blob("ps_known", s_known, s_known_n * sizeof(uint32_t));
    if (delivered) {
        ESP_LOGI(TAG, "Сповіщення доставлено (оголошень: %u)", (unsigned)n);
    } else {
        ESP_LOGW(TAG, "Сповіщення не доставлено (оголошень: %u) — позначено відомими", (unsigned)n);
    }
}

// Поставити сповіщення в чергу Telegram (чекати місця до kTgEnqueueWaitMs); refs — «в дорозі» до колбека.
// false — черга (або множина «в дорозі») повна: нічого не позначено. origin ≠ kTgOrigPsirt — тестова пачка (без «в дорозі»)
static bool ps_enqueue(const char *text, const uint32_t *refs, size_t n, uint8_t origin = kTgOrigPsirt)
{
    if (origin != kTgOrigPsirt) {
        TgSendOpts o;
        o.html = text;
        o.targets = kTgAll;
        o.wait_ms = cfg::kTgEnqueueWaitMs;
        o.origin = origin;
        o.refs = refs;
        o.nrefs = n;
        return telegram_send_ex(o);
    }
    {
        Guard g;
        if (s_inflight_n + n > cfg::kPsirtInflightMax) {
            ESP_LOGW(TAG, "В дорозі вже %u сповіщень — решту наступного разу", (unsigned)s_inflight_n);
            return false;
        }
        for (size_t i = 0; i < n; i++) {   // до постановки: колбек може спрацювати раніше, ніж ми повернемося
            s_inflight[s_inflight_n++] = refs[i];
        }
    }
    TgSendOpts o;
    o.html = text;
    o.targets = kTgAll;
    o.wait_ms = cfg::kTgEnqueueWaitMs;
    o.origin = kTgOrigPsirt;
    o.refs = refs;
    o.nrefs = n;
    if (telegram_send_ex(o)) {
        return true;
    }
    Guard g;
    for (size_t i = 0; i < n; i++) {
        inflight_del(refs[i]);
    }
    return false;
}

// ---------------------------------------------------------------------------
// Стан оголошень поточної стрічки (NVS "ps_rev") — щоб помітити оновлене й сказати, що змінилося
// ---------------------------------------------------------------------------
enum RevFlag : uint8_t {
    kRevExploited = 1,   // експлуатується
    kRevCsaf = 2,        // переліки (aff, fix) — з CSAF
    kRevCvssCsaf = 4,    // CVSS — з CSAF (інакше — зі стрічки)
    kRevOurs = 8,        // стосується відстежуваних продуктів
};
struct RevRec {
    uint32_t hash;       // номер FG-IR
    uint32_t rev;        // дата перегляду (Unix-час)
    uint32_t aff, fix;   // хеші переліків уражених версій і виправлень
    int16_t cvss10;      // -1 — невідомий
    uint8_t flags;       // RevFlag
    uint8_t spare;
};
static_assert(sizeof(RevRec) == 20, "ps_rev");
static RevRec *s_rev;            // PSRAM, до kPsirtMaxItems (під Guard)
static size_t s_rev_n = 0;
static bool s_rev_ready = false;   // стан заповнено (ключ є); ні — перша перевірка запам'ятає все мовчки
static bool s_rev_dirty = false;
// «Оновлені вразливості» в дорозі: нові стани, які запише колбек після доставки (PSRAM, під Guard)
static RevRec *s_rev_fly;
static size_t s_rev_fly_n = 0;

static RevRec *rev_find(RevRec *a, size_t n, uint32_t h)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i].hash == h) {
            return &a[i];
        }
    }
    return nullptr;
}

// 🔥 у списках і звіті: ознака збереженого запису, стан оголошення зі стрічки або каталог CISA KEV (під Guard).
// Перевіряється під час показу — збережені записи не змінюються
static bool rec_exploited(const Recent &r)
{
    const RevRec *v = rev_find(s_rev, s_rev_n, util_fnv1a(r.id));
    return r.exploited || (v && (v->flags & kRevExploited)) || kev_find(r.id, r.cve);
}

static bool rec_exploited_lock(const Recent &r)
{
    Guard g;
    return rec_exploited(r);
}

static void rev_put(const RevRec &r)
{
    RevRec *o = rev_find(s_rev, s_rev_n, r.hash);
    if (!o) {
        if (s_rev_n >= cfg::kPsirtMaxItems) {
            return;
        }
        o = &s_rev[s_rev_n++];
    }
    *o = r;
    s_rev_dirty = true;
}

static void rev_save()
{
    if (s_rev_ready && s_rev_dirty) {
        storage_set_blob("ps_rev", s_rev, s_rev_n * sizeof(RevRec));
        s_rev_dirty = false;
    }
}

static void rev_fly_del(uint32_t h)
{
    RevRec *f = rev_find(s_rev_fly, s_rev_fly_n, h);
    if (f) {
        *f = s_rev_fly[--s_rev_fly_n];
    }
}

static RevRec rev_make(const PsItem &it, const Advisory &a)
{
    RevRec r = {};
    r.hash = it.hash;
    r.rev = static_cast<uint32_t>(it.rev);
    r.aff = a.aff_hash;
    r.fix = a.fix_hash;
    r.cvss10 = static_cast<int16_t>(a.cvss10 >= 0 ? a.cvss10 : it.cvss10);
    r.flags = static_cast<uint8_t>((is_exploited(it, a) ? kRevExploited : 0) | (a.csaf ? kRevCsaf : 0) |
                                   (a.cvss10 >= 0 ? kRevCvssCsaf : 0) | (a.mask ? kRevOurs : 0));
    return r;
}

// Колбек Telegram: «Оновлені вразливості» оброблено — записати нові стани
static void rev_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered)
{
    (void)origin;
    Guard g;
    for (size_t i = 0; i < n; i++) {
        const RevRec *f = rev_find(s_rev_fly, s_rev_fly_n, refs[i]);
        if (f) {
            rev_put(*f);
            rev_fly_del(refs[i]);
        }
    }
    rev_save();
    if (delivered) {
        ESP_LOGI(TAG, "Сповіщення про оновлені оголошення доставлено (оголошень: %u)", (unsigned)n);
    } else {
        ESP_LOGW(TAG, "Сповіщення про оновлені оголошення не доставлено (оголошень: %u) — більше не надсилаю", (unsigned)n);
    }
}

static void save_state()
{
    storage_set_blob("ps_known", s_known, s_known_n * sizeof(uint32_t));
    storage_set_u32("ps_seed", s_seeded ? 1 : 0);
    for (int p = 1; p < kProductCount; p++) {   // FortiOS — ps_seed
        storage_set_u32(kProducts[p].nvs_recent_seed, s_rseeded[p] ? 1 : 0);
    }
    for (int p = 0; p < kProductCount; p++) {
        if (s_recent_n[p]) {
            storage_set_blob(kProducts[p].nvs_recent, s_recent[p], s_recent_n[p] * sizeof(Recent));
        } else {
            storage_erase(kProducts[p].nvs_recent);
        }
    }
}

// Новіші — на початку списку
static void recent_add(int p, const PsItem &it, const Advisory &a)
{
    Recent *rec = s_recent[p];
    size_t &rn = s_recent_n[p];
    for (size_t i = 0; i < rn; i++) {
        if (!strcmp(rec[i].id, it.id)) {
            if (is_exploited(it, a)) {
                rec[i].exploited = 1;   // запис зі списку FortiGuard цієї ознаки не має
            }
            return;
        }
    }
    Recent r = {};
    util_copy(r.id, sizeof(r.id), it.id);
    util_copy(r.title, sizeof(r.title), it.title);
    // Перший CVE
    size_t n = strcspn(a.cves, ", ");
    if (n >= sizeof(r.cve)) {
        n = sizeof(r.cve) - 1;
    }
    memcpy(r.cve, a.cves, n);
    r.cve[n] = '\0';
    r.cvss10 = static_cast<int16_t>(a.cvss10 >= 0 ? a.cvss10 : it.cvss10);
    r.exploited = is_exploited(it, a) ? 1 : 0;
    r.ts = it.ts;
    // Вставка за датою (новіші першими)
    size_t pos = 0;
    while (pos < rn && rec[pos].ts >= r.ts) {
        pos++;
    }
    if (pos >= cfg::kPsirtRecentMax) {
        return;
    }
    size_t last = rn < cfg::kPsirtRecentMax ? rn : cfg::kPsirtRecentMax - 1;
    memmove(&rec[pos + 1], &rec[pos], (last - pos) * sizeof(Recent));
    rec[pos] = r;
    if (rn < cfg::kPsirtRecentMax) {
        rn++;
    }
}

static void recent_add_all(const PsItem &it, const Advisory &a)
{
    for (int p = 0; p < kProductCount; p++) {
        if (a.mask & (1u << p)) {
            recent_add(p, it, a);
        }
    }
}

// Оновлене оголошення: нові CVSS і 🔥 у «останніх». true — щось змінилося
static bool recent_update(const PsItem &it, const Advisory &a)
{
    const int cvss = a.cvss10 >= 0 ? a.cvss10 : it.cvss10;
    bool changed = false;
    for (int p = 0; p < kProductCount; p++) {
        for (size_t i = 0; i < s_recent_n[p]; i++) {
            Recent &r = s_recent[p][i];
            if (strcmp(r.id, it.id) != 0) {
                continue;
            }
            const int16_t c = static_cast<int16_t>(cvss >= 0 ? cvss : r.cvss10);
            // Без CSAF ознаку лише додаємо: у стрічці її могли не повторити
            const uint8_t ex = is_exploited(it, a) || (!a.csaf && r.exploited) ? 1 : 0;
            changed = changed || c != r.cvss10 || ex != r.exploited;
            r.cvss10 = c;
            r.exploited = ex;
        }
    }
    return changed;
}

// ---------------------------------------------------------------------------
// Розбір стрічки
// ---------------------------------------------------------------------------
// HTML -> текст: без тегів, пробіли згорнуто
static void strip_tags(char *s)
{
    char *o = s;
    bool in_tag = false;
    bool space = true;
    for (char *p = s; *p; p++) {
        if (*p == '<') {
            in_tag = true;
            continue;
        }
        if (in_tag) {
            if (*p == '>') {
                in_tag = false;
                if (!space) {
                    *o++ = ' ';
                    space = true;
                }
            }
            continue;
        }
        if (isspace(static_cast<unsigned char>(*p))) {
            if (!space) {
                *o++ = ' ';
                space = true;
            }
            continue;
        }
        *o++ = *p;
        space = false;
    }
    while (o > s && o[-1] == ' ') {
        o--;
    }
    *o = '\0';
}

// &nbsp; і U+00A0 — звичайні пробіли (на місці)
static void nbsp_to_space(char *s)
{
    static const char *const kNbsp[] = {"&nbsp;", "&#160;", "\xC2\xA0"};
    char *o = s;
    for (const char *p = s; *p;) {
        size_t l = 0;
        for (const char *n : kNbsp) {
            if (!strncasecmp(p, n, strlen(n))) {
                l = strlen(n);
                break;
            }
        }
        *o++ = l ? ' ' : *p;
        p += l ? l : 1;
    }
    *o = '\0';
}

// Чи починається в s, на межі слова і раніше за end, одна з фраз (сама фраза може заходити за end)
static bool starts_before(const char *s, const char *end, const char *const *list, size_t n)
{
    for (const char *p = s; p < end; p++) {
        if (p > s && isalnum(static_cast<unsigned char>(p[-1]))) {
            continue;
        }
        for (size_t i = 0; i < n; i++) {
            if (!strncasecmp(p, list[i], strlen(list[i]))) {
                return true;
            }
        }
    }
    return false;
}

// Одне речення (без тегів, пробіли згорнуто) каже, що вразливість експлуатують
static bool sentence_exploited(const char *s)
{
    static const char *const kDirect[] = {"active exploitation", "actively exploited", "actively being exploited",
                                          "exploited in the wild", "exploitation in the wild"};
    static const char *const kGeneral[] = {"was exploited", "were exploited", "been exploited", "being exploited"};
    // Може заходити на саму фразу: "has not been exploited", "no active exploitation"
    static const char *const kNeg[] = {"not aware", "unaware", "no evidence", "no indication", "no report", "no known",
                                       "not known", "not been", "not being", "never been", "no active", "not actively"};
    static const char *const kCond[] = {"if ", "whether", "prevent"};
    constexpr size_t kNegN = sizeof(kNeg) / sizeof(kNeg[0]);
    constexpr size_t kCondN = sizeof(kCond) / sizeof(kCond[0]);
    for (const char *p = s; *p; p++) {
        if (p > s && isalnum(static_cast<unsigned char>(p[-1]))) {
            continue;
        }
        for (const char *f : kDirect) {
            if (!strncasecmp(p, f, strlen(f)) && !starts_before(s, p, kNeg, kNegN)) {
                return true;
            }
        }
        for (const char *f : kGeneral) {
            if (!strncasecmp(p, f, strlen(f)) && !starts_before(s, p, kNeg, kNegN) &&
                !starts_before(s, p, kCond, kCondN)) {
                return true;
            }
        }
    }
    return false;
}

// Текст (HTML, len байтів) каже, що вразливість експлуатують. Перевіряється по реченнях (кінець — . ! ? і пробіл) у
// копії без тегів і переносів, у PSRAM
static bool text_exploited(const char *text, size_t len)
{
    char *t = static_cast<char *>(ps_alloc(len + 1));
    if (!t) {
        return false;
    }
    memcpy(t, text, len);
    t[len] = '\0';
    util_xml_decode(t);
    nbsp_to_space(t);
    strip_tags(t);
    bool ex = false;
    for (char *s = t; *s && !ex;) {
        char *e = s;
        while (*e && !(strchr(".!?", *e) && e[1] == ' ')) {
            e++;
        }
        char *const next = *e ? e + 1 : e;
        *e = '\0';
        ex = sentence_exploited(s);
        s = next;
    }
    free(t);
    return ex;
}

// "9.8" -> 98; -1 — не число
static int parse_cvss10(const char *s)
{
    while (*s == ' ') {
        s++;
    }
    if (!isdigit(static_cast<unsigned char>(*s))) {
        return -1;
    }
    int a = 0;
    while (isdigit(static_cast<unsigned char>(*s))) {
        a = a * 10 + (*s++ - '0');
    }
    int b = 0;
    if (*s == '.' && isdigit(static_cast<unsigned char>(s[1]))) {
        b = s[1] - '0';
    }
    int v = a * 10 + b;
    return v <= 100 ? v : -1;
}

struct FeedBuf {
    char *data;
    size_t len;
    size_t cap;
    bool overflow;
};

static bool buf_chunk(const char *d, size_t n, void *ctx)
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

// Завантажити URL у буфер PSRAM; nullptr — помилка (err заповнено)
static char *download(const char *url, size_t cap, size_t *len, char *err, size_t err_size)
{
    FeedBuf f = {};
    f.cap = cap;
    f.data = static_cast<char *>(ps_alloc(cap));
    if (!f.data) {
        snprintf(err, err_size, "мало пам'яті");
        return nullptr;
    }
    f.data[0] = '\0';
    int st = https_get(url, buf_chunk, &f, err, err_size);
    if (st != 200 || f.overflow) {
        if (f.overflow) {
            snprintf(err, err_size, "відповідь більша за %u КБ", (unsigned)(cap / 1024));
        }
        free(f.data);
        return nullptr;
    }
    if (len) {
        *len = f.len;
    }
    return f.data;
}

// Дата перегляду в записі стрічки [p, e): "Revised on 2026-12-18 00:00:00" — у кінці опису; 0 — немає
static int64_t parse_revised(const char *p, const char *e)
{
    static const char kMark[] = "Revised on ";
    static const char kMon[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const char *last = nullptr;
    while ((p = strstr(p, kMark)) != nullptr && p < e) {
        last = p;
        p++;
    }
    int y = 0, m = 0, d = 0, hh = 0, mm = 0, ss = 0;
    if (!last || sscanf(last + sizeof(kMark) - 1, "%4d-%2d-%2d %2d:%2d:%2d", &y, &m, &d, &hh, &mm, &ss) < 3 || y < 2000 ||
        m < 1 || m > 12 || d < 1 || d > 31) {
        return 0;
    }
    char rfc[48];
    snprintf(rfc, sizeof(rfc), "%d %.3s %d %02d:%02d:%02d GMT", d, kMon + (m - 1) * 3, y, hh, mm, ss);
    return util_parse_rfc822(rfc);
}

static bool s_feed_full = false;   // остання стрічка прийшла до кінця: чого в ній немає — того вже справді немає

static int fetch_feed(PsItem *items, size_t max, char *err, size_t err_size)
{
    size_t len = 0;
    char *data = download(cfg::kPsirtFeedUrl, cfg::kFosFeedMaxBytes, &len, err, err_size);
    if (!data) {
        return -1;
    }
    if (!strstr(data, "<rss") || !strstr(data, "<item>")) {
        snprintf(err, err_size, "відповідь не схожа на RSS (%u Б)", (unsigned)len);
        free(data);
        return -2;   // формат
    }
    s_feed_full = strstr(data, "</rss>") != nullptr;
    char date[48];
    size_t n = 0;
    const char *p = data;
    while ((p = strstr(p, "<item>")) != nullptr && n < max) {
        const char *e = strstr(p, "</item>");
        if (!e) {
            break;
        }
        PsItem &it = items[n];
        memset(&it, 0, sizeof(it));
        util_xml_tag(p, e, "title", it.title, sizeof(it.title));
        util_xml_tag(p, e, "link", it.link, sizeof(it.link));
        util_xml_tag(p, e, "csaf:link", it.csaf, sizeof(it.csaf));
        util_xml_tag(p, e, "pubDate", date, sizeof(date));
        it.ts = util_parse_rfc822(date);
        it.rev = parse_revised(p, e);
        if (!it.rev) {
            it.rev = it.ts;
        }
        util_xml_tag(p, e, "description", it.desc, sizeof(it.desc));
        strip_tags(it.desc);
        // Ідентифікатор — останній сегмент посилання
        const char *slash = strrchr(it.link, '/');
        util_copy(it.id, sizeof(it.id), slash ? slash + 1 : it.link);
        it.cvss10 = -1;
        const char *cv = strstr(it.desc, "CVSSv3 Score:");
        if (cv) {
            it.cvss10 = parse_cvss10(cv + 13);
        }
        it.exploited = text_exploited(p, static_cast<size_t>(e - p));   // увесь запис: desc — лише початок опису
        it.hash = util_fnv1a(it.id);
        if (it.id[0]) {
            n++;
        }
        p = e + 7;
    }
    free(data);
    ESP_LOGI(TAG, "Стрічка PSIRT: %u оголошень", (unsigned)n);
    if (!n) {
        snprintf(err, err_size, "у стрічці немає вразливостей");
        return -2;   // формат
    }
    return static_cast<int>(n);
}

// ---------------------------------------------------------------------------
// Розбір CSAF
// ---------------------------------------------------------------------------


// Біти продуктів у дереві продуктів CSAF; plat — платформи FortiClient
static_assert(kProductCount <= 16, "маски продуктів — uint16_t");

static uint16_t tree_mask(const cJSON *n, uint8_t *plat)
{
    if (!cJSON_IsObject(n)) {
        return 0;
    }
    uint16_t m = 0;
    const cJSON *cat = cJSON_GetObjectItem(n, "category");
    const cJSON *name = cJSON_GetObjectItem(n, "name");
    if (cJSON_IsString(cat) && cJSON_IsString(name) &&
        (!strcmp(cat->valuestring, "product") || !strcmp(cat->valuestring, "product_name") ||
         !strcmp(cat->valuestring, "product_family"))) {
        uint8_t pl = 0;
        int p = product_of_csaf_name(name->valuestring, &pl);
        if (p >= 0) {
            m |= static_cast<uint16_t>(1u << p);
            *plat |= pl;
        }
    }
    const cJSON *c;
    cJSON_ArrayForEach(c, cJSON_GetObjectItem(n, "branches"))
    {
        m |= tree_mask(c, plat);
    }
    return m;
}

// Масив оцінок вразливості: CSAF 2.0 — "scores", CSAF 2.1 — "metrics" (за наявним ключем, а не за csaf_version)
static const cJSON *vuln_scores(const cJSON *v)
{
    const cJSON *s = cJSON_GetObjectItem(v, "scores");
    return cJSON_GetArraySize(s) > 0 ? s : cJSON_GetObjectItem(v, "metrics");
}

// CVSS v3 з елемента масиву оцінок: 2.0 — одразу в елементі, 2.1 — у "content"; nullptr — немає
static const cJSON *score_cvss3(const cJSON *s)
{
    const cJSON *c3 = cJSON_GetObjectItem(s, "cvss_v3");
    return c3 ? c3 : cJSON_GetObjectItem(cJSON_GetObjectItem(s, "content"), "cvss_v3");
}

// Рівень за балом CVSS v3 (коли в CSAF немає baseSeverity)
static const char *sev_of_cvss(int cvss10)
{
    return cvss10 >= 90 ? "CRITICAL" : cvss10 >= 70 ? "HIGH" : cvss10 >= 40 ? "MEDIUM" : "LOW";
}

// Чи стосується вразливість (елемент vulnerabilities) відстежуваних продуктів: за products оцінок і known_affected
static bool vuln_relevant(const cJSON *v)
{
    const cJSON *s;
    cJSON_ArrayForEach(s, vuln_scores(v))
    {
        const cJSON *pr;
        cJSON_ArrayForEach(pr, cJSON_GetObjectItem(s, "products"))
        {
            if (cJSON_IsString(pr) && product_of_csaf_name(pr->valuestring) >= 0) {
                return true;
            }
        }
    }
    const cJSON *ka;
    cJSON_ArrayForEach(ka, cJSON_GetObjectItem(cJSON_GetObjectItem(v, "product_status"), "known_affected"))
    {
        if (cJSON_IsString(ka) && product_of_csaf_name(ka->valuestring) >= 0) {
            return true;
        }
    }
    return false;
}

// Текст згадує продукт окремим словом ("FortiSwitch", але не "FortiSwitchManager")
static bool text_mentions(const char *text, const char *name)
{
    size_t l = strlen(name);
    for (const char *p = strstr(text, name); p; p = strstr(p + 1, name)) {
        if (!isalnum(static_cast<unsigned char>(p[l]))) {
            return true;
        }
    }
    return false;
}

// false — такий рядок уже враховано
static bool lost_add(Lost *l, const char *s)
{
    const uint32_t h = util_fnv1a(s);
    for (size_t i = 0; i < l->n && i < cfg::kPsirtLostMax; i++) {
        if (l->hash[i] == h) {
            return false;
        }
    }
    if (l->n < cfg::kPsirtLostMax) {
        l->hash[l->n] = h;
    }
    l->n++;
    return true;
}

// Дописати s у buf; не вміщується — врахувати в lost. false — повтор уже врахованого
static bool append_or_lost(char *buf, size_t size, const char *s, Lost *lost)
{
    const size_t before = strlen(buf);
    util_append(buf, size, "%s", s);
    return strlen(buf) != before || lost_add(lost, s);
}

// Додати рядок "• text\n", якщо такого ще немає; sum — сума хешів унікальних рядків raw (вихідний текст рядка)
static void add_line(char *buf, size_t size, const char *text, Lost *lost, const char *raw, uint32_t *sum)
{
    char line[cfg::kPsirtLineLen];
    snprintf(line, sizeof(line), "• %s\n", text);
    if (!strstr(buf, line) && append_or_lost(buf, size, line, lost)) {
        *sum += util_fnv1a(raw);
    }
}

// Додати CVE в a->cves, якщо такого ще немає (цілим номером: CVE-2026-1234 — не частина CVE-2026-12345)
static void add_cve(Advisory *a, const char *cve)
{
    const size_t l = strlen(cve);
    if (!l) {
        return;
    }
    for (const char *p = strstr(a->cves, cve); p; p = strstr(p + 1, cve)) {
        if (p[l] == '\0' || p[l] == ',') {
            return;
        }
    }
    char item[48];
    snprintf(item, sizeof(item), "%s%.40s", a->cves[0] ? ", " : "", cve);
    append_or_lost(a->cves, sizeof(a->cves), item, &a->cves_lost);
}

// ---------------------------------------------------------------------------
// Версії обладнання (вкладка «Звіт»): чи входять у known_affected
// ---------------------------------------------------------------------------
struct HwVers {
    uint8_t plat;                                           // вибрані платформи FortiClient
    uint8_t n[kProductCount];                               // скільки версій введено
    char s[kProductCount][cfg::kRepMaxVersions][16];
    int v[kProductCount][cfg::kRepMaxVersions][3];
};
static HwVers *s_hw;   // PSRAM; лише задача fortios

static int rep_split(const char *in, char out[][16], int max);

// Прочитати введені версії — раз на перевірку
static void hw_load()
{
    memset(s_hw, 0, sizeof(*s_hw));
    s_hw->plat = fortios_fct_platforms();
    ReportSettings r;
    report_get_settings(&r);
    for (int p = 0; p < kProductCount; p++) {
        const int n = rep_split(r.ver[p], s_hw->s[p], cfg::kRepMaxVersions);
        for (int k = 0; k < n; k++) {
            int *v = s_hw->v[p][k];
            sscanf(s_hw->s[p][k], "%d.%d.%d", &v[0], &v[1], &v[2]);
        }
        s_hw->n[p] = static_cast<uint8_t>(n > 0 ? n : 0);
    }
}

enum VerIn { kVerNo, kVerYes, kVerUnknown };

// "7.4.13" -> {7, 4, 13}; повертає, скільки чисел (0 — не версія), *p — за нею
static int ver_parse(const char **p, int v[3])
{
    int n = 0;
    const char *q = *p;
    while (isdigit(static_cast<unsigned char>(*q))) {
        int x = 0, d = 0;
        for (; isdigit(static_cast<unsigned char>(*q)); q++) {
            x = x * 10 + (*q - '0');
            if (++d > 6) {
                return 0;
            }
        }
        if (n == 3) {
            return 0;   // чотири числа — невідома форма
        }
        v[n++] = x;
        if (*q != '.') {
            *p = q;
            return n;
        }
        q++;
    }
    return 0;
}

static int ver_cmp_n(const int *a, const int *b, int n)
{
    for (int i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

// Чи входить версія v у вираз known_affected (без назви продукту): ">=7.6.0|<=7.6.7", "8.0.0", "7.0 all versions",
// "7.2.8 and above" (лише в гілці 7.2). Усе незнайоме — kVerUnknown: помилкове «не зачіпає» гірше за «не знаю»
static VerIn ver_in(const char *p, const int v[3])
{
    int x[3] = {};
    if (*p == '>' || *p == '<') {
        bool in = true, upper = false, branch = true;
        while (*p) {
            const bool gt = *p == '>';
            if (!gt && *p != '<') {
                return kVerUnknown;
            }
            const bool eq = p[1] == '=';
            p += eq ? 2 : 1;
            while (*p == ' ') {
                p++;
            }
            if (ver_parse(&p, x) != 3) {
                return kVerUnknown;
            }
            const int c = ver_cmp_n(v, x, 3);
            in = in && (gt ? c > 0 || (eq && c == 0) : c < 0 || (eq && c == 0));
            upper = upper || !gt;
            branch = branch && ver_cmp_n(v, x, 2) == 0;
            while (*p == ' ' || *p == '|') {
                p++;
            }
        }
        // Без верхньої межі: чи йдеться і про новіші гілки — невідомо
        return !in ? kVerNo : (upper || branch) ? kVerYes : kVerUnknown;
    }
    const int n = ver_parse(&p, x);
    while (*p == ' ') {
        p++;
    }
    if (n == 3 && !*p) {
        return ver_cmp_n(v, x, 3) == 0 ? kVerYes : kVerNo;
    }
    if (n == 2 && !strcmp(p, "all versions")) {
        return ver_cmp_n(v, x, 2) == 0 ? kVerYes : kVerNo;
    }
    if (n == 3 && !strcmp(p, "and above")) {
        return ver_cmp_n(v, x, 2) == 0 && v[2] >= x[2] ? kVerYes : kVerNo;
    }
    return kVerUnknown;
}

// Рядок known_affected продукту p (платформи FortiClient — plat): звірити з усіма введеними версіями
static void hw_row(const char *row, int p, uint8_t plat, HwRes *r)
{
    const ProductInfo &pi = kProducts[p];
    if (!s_hw->n[p]) {
        return;
    }
    if (pi.nplat > 1 && !(plat & s_hw->plat)) {
        r->seen |= product_bit(p);   // рядок про платформу, якої у власника немає
        return;
    }
    size_t nl = strlen(pi.csaf);
    for (int i = 0; pi.nplat > 1 && i < pi.nplat; i++) {
        if (pi.fgd[i] && product_name_is(row, pi.fgd[i])) {
            nl = strlen(pi.fgd[i]);
            break;
        }
    }
    const char *q = row + nl;
    if (*q == '-') {
        return;   // різновид ("FortiOS-6K7K …") — не звичайна прошивка
    }
    while (*q == ' ' || *q == '/') {
        q++;
    }
    static const char kOnPrem[] = "on-premise ";   // звичайна (не хмарна) прошивка
    if (!strncasecmp(q, kOnPrem, sizeof(kOnPrem) - 1)) {
        q += sizeof(kOnPrem) - 1;
    }
    r->seen |= product_bit(p);
    for (int k = 0; k < s_hw->n[p]; k++) {
        const VerIn in = ver_in(q, s_hw->v[p][k]);
        if (in != kVerNo) {
            (in == kVerYes ? r->yes : r->unk)[p] |= static_cast<uint8_t>(1u << k);
        }
    }
}

static bool hw_hit(const HwRes &r)
{
    for (uint8_t y : r.yes) {
        if (y) {
            return true;
        }
    }
    return false;
}

// Рядки про версії обладнання: «Впливає на», ✅ не в переліку, ❔ не вдалося перевірити (hits_only — лише перший).
// mask — уражені продукти; продукти, чиїх версій не введено, пропускаються
static void hw_lines(uint16_t mask, const HwRes &r, bool hits_only, char *buf, size_t size)
{
    static const char *const kHead[3] = {"Впливає на: ", "✅ Не в переліку уражених: ",
                                         "❔ Не вдалося перевірити: "};
    for (int kind = 0; kind < (hits_only ? 1 : 3); kind++) {
        bool any = false;
        for (int p = 0; p < kProductCount; p++) {
            bool named = false;
            for (int k = 0; (mask & product_bit(p)) && k < s_hw->n[p]; k++) {
                const uint8_t bit = static_cast<uint8_t>(1u << k);
                const int is = (r.yes[p] & bit) ? 0 : ((r.unk[p] & bit) || !(r.seen & product_bit(p))) ? 2 : 1;
                if (is != kind) {
                    continue;
                }
                if (named) {
                    util_append(buf, size, ", %s", s_hw->s[p][k]);
                } else {
                    util_append(buf, size, "%s%s %s", any ? "; " : kHead[kind], kProducts[p].name, s_hw->s[p][k]);
                }
                named = any = true;
            }
        }
        if (any) {
            util_append(buf, size, "%s\n", kind == 2 ? " — дивіться статтю" : "");
        }
    }
}

// "FortiOS >=7.6.0|<=7.6.7" -> "FortiOS 7.6.0 – 7.6.7"; "FortiOS 7.2 all versions" -> "FortiOS 7.2 (усі версії)"
static void fmt_affected(const char *src, char *out, size_t size)
{
    char name[64];
    size_t nl = 0;
    while (src[nl] && src[nl] != ' ' && src[nl] != '/' && nl + 1 < sizeof(name)) {
        name[nl] = src[nl];
        nl++;
    }
    name[nl] = '\0';
    const char *p = src + nl;
    while (*p == ' ' || *p == '/') {
        p++;
    }
    // Уточнення між назвою і діапазоном — у назву: "FortiSOAR on-premise >=7.6.0|<=7.6.3"
    const char *ge = strstr(p, " >=");
    if (ge && static_cast<size_t>(ge - src) < sizeof(name)) {
        memcpy(name, src, static_cast<size_t>(ge - src));
        name[ge - src] = '\0';
        p = ge + 1;
    }
    if (strncmp(p, ">=", 2) == 0) {
        char a[24] = {};
        char b[24] = {};
        const char *bar = strchr(p, '|');
        size_t al = bar ? static_cast<size_t>(bar - p - 2) : strlen(p + 2);
        if (al >= sizeof(a)) {
            al = sizeof(a) - 1;
        }
        memcpy(a, p + 2, al);
        if (bar && strncmp(bar + 1, "<=", 2) == 0) {
            util_copy(b, sizeof(b), bar + 3);
        }
        snprintf(out, size, b[0] ? "%s %s – %s" : "%s %s+", name, a, b);
        return;
    }
    const char *all = strstr(p, "all versions");
    if (all) {
        char ver[24] = {};
        size_t vl = static_cast<size_t>(all - p);
        while (vl > 0 && p[vl - 1] == ' ') {
            vl--;
        }
        if (vl >= sizeof(ver)) {
            vl = sizeof(ver) - 1;
        }
        memcpy(ver, p, vl);
        snprintf(out, size, "%s %s (усі версії)", name, ver);
        return;
    }
    snprintf(out, size, "%s %s", name, p);
}

// CVE-… із тексту (заголовок CSAF-заготовки) — у a->cves, без повторів
static void cves_from_text(const char *t, Advisory *a)
{
    for (const char *p = t ? strstr(t, "CVE-") : nullptr; p; p = strstr(p + 4, "CVE-")) {
        size_t l = 4;
        while (isdigit(static_cast<unsigned char>(p[l])) || (p[l] == '-' && l == 8)) {
            l++;
        }
        if (l < 13 || l > 24) {   // CVE-РРРР-NNNN… (щонайменше 4 цифри номера)
            continue;
        }
        char cve[25];
        memcpy(cve, p, l);
        cve[l] = '\0';
        add_cve(a, cve);
    }
}

// Результат parse_csaf
enum CsafRes { kCsafBad, kCsafEmpty, kCsafOk };

// kCsafBad — це не CSAF (не JSON, немає document або product_tree / vulnerabilities невідомого вигляду): змінився
// формат. kCsafEmpty — коректна заготовка без жодної вразливості (Fortinet так публікує оголошення про сторонні
// вразливості: є document і порожнє product_tree, немає vulnerabilities) — продукти визначаються за текстом стрічки
static CsafRes parse_csaf(const char *json, Advisory *a)
{
    cJSON *root = cJSON_Parse(json);
    if (!root) {
        ESP_LOGW(TAG, "CSAF не розібрано");
        return kCsafBad;
    }
    const cJSON *doc = cJSON_GetObjectItem(root, "document");
    const cJSON *tree = cJSON_GetObjectItem(root, "product_tree");
    const cJSON *vulns = cJSON_GetObjectItem(root, "vulnerabilities");
    if (cJSON_IsObject(doc) && (!tree || cJSON_IsObject(tree)) &&
        (!vulns || (cJSON_IsArray(vulns) && cJSON_GetArraySize(vulns) == 0))) {
        const cJSON *title = cJSON_GetObjectItem(doc, "title");
        cves_from_text(cJSON_IsString(title) ? title->valuestring : nullptr, a);
        cJSON_Delete(root);
        return kCsafEmpty;
    }
    if (!cJSON_IsObject(tree) || !cJSON_IsArray(vulns)) {
        ESP_LOGW(TAG, "CSAF без product_tree або vulnerabilities");
        cJSON_Delete(root);
        return kCsafBad;
    }
    a->mask = tree_mask(cJSON_GetObjectItem(root, "product_tree"), &a->fc_plat);
    // Оголошення буває про десятки продуктів (OpenSSH…) з різними CVSS — беремо лише вразливості, що стосуються
    // FortiOS/FortiSwitch/FortiClient; якщо таких не позначено — усі
    bool any_relevant = false;
    const cJSON *v;
    cJSON_ArrayForEach(v, cJSON_GetObjectItem(root, "vulnerabilities"))
    {
        any_relevant = any_relevant || vuln_relevant(v);
        const cJSON *s;
        cJSON_ArrayForEach(s, vuln_scores(v))
        {
            a->has_score = a->has_score || cJSON_IsNumber(cJSON_GetObjectItem(score_cvss3(s), "baseScore"));
        }
    }
    cJSON_ArrayForEach(v, cJSON_GetObjectItem(root, "vulnerabilities"))
    {
        if (any_relevant && !vuln_relevant(v)) {
            continue;
        }
        const cJSON *cve = cJSON_GetObjectItem(v, "cve");
        if (cJSON_IsString(cve)) {
            add_cve(a, cve->valuestring);
        }
        const cJSON *s;
        cJSON_ArrayForEach(s, vuln_scores(v))
        {
            const cJSON *c3 = score_cvss3(s);
            const cJSON *bs = cJSON_GetObjectItem(c3, "baseScore");
            const cJSON *sv = cJSON_GetObjectItem(c3, "baseSeverity");
            if (cJSON_IsNumber(bs)) {
                int x = static_cast<int>(bs->valuedouble * 10 + 0.5);
                if (x > a->cvss10) {
                    a->cvss10 = x;
                    util_copy(a->sev, sizeof(a->sev), cJSON_IsString(sv) && sv->valuestring[0] ? sv->valuestring : sev_of_cvss(x));
                }
            }
        }
        const cJSON *t;
        cJSON_ArrayForEach(t, cJSON_GetObjectItem(v, "threats"))
        {
            const cJSON *cat = cJSON_GetObjectItem(t, "category");
            const cJSON *det = cJSON_GetObjectItem(t, "details");
            if (cJSON_IsString(cat) && !strcmp(cat->valuestring, "impact") && cJSON_IsString(det) &&
                !strstr(a->impact, det->valuestring)) {
                util_append(a->impact, sizeof(a->impact), "%s%s", a->impact[0] ? ", " : "", det->valuestring);
            }
        }
        const cJSON *ps = cJSON_GetObjectItem(v, "product_status");
        const cJSON *ka;
        cJSON_ArrayForEach(ka, cJSON_GetObjectItem(ps, "known_affected"))
        {
            uint8_t pl = 0;
            int p = cJSON_IsString(ka) ? product_of_csaf_name(ka->valuestring, &pl) : -1;
            if (p < 0) {
                continue;
            }
            a->mask |= static_cast<uint16_t>(1u << p);
            a->fc_plat |= pl;
            char line[96];
            hw_row(ka->valuestring, p, pl, &a->hw);
            fmt_affected(ka->valuestring, line, sizeof(line));
            add_line(a->affected, sizeof(a->affected), line, &a->affected_lost, ka->valuestring, &a->aff_hash);
        }
        const cJSON *rm;
        cJSON_ArrayForEach(rm, cJSON_GetObjectItem(v, "remediations"))
        {
            const cJSON *det = cJSON_GetObjectItem(rm, "details");
            if (!cJSON_IsString(det)) {
                continue;
            }
            // Рядки "FortiOS 7.6: Upgrade to 7.6.8 or above"
            const char *p = det->valuestring;
            while (*p) {
                const char *e = strchr(p, '\n');
                size_t l = e ? static_cast<size_t>(e - p) : strlen(p);
                char line[180];
                if (l >= sizeof(line)) {
                    l = sizeof(line) - 1;
                }
                memcpy(line, p, l);
                line[l] = '\0';
                if (product_of_csaf_name(line) >= 0) {
                    add_line(a->fixed, sizeof(a->fixed), line, &a->fixed_lost, line, &a->fix_hash);
                }
                p += e ? l + 1 : l;
                if (e && *p == '\0') {
                    break;
                }
            }
        }
        const cJSON *ref;
        cJSON_ArrayForEach(ref, cJSON_GetObjectItem(v, "references"))
        {
            const cJSON *sm = cJSON_GetObjectItem(ref, "summary");
            if (!cJSON_IsString(sm)) {
                continue;
            }
            const size_t l = strlen(sm->valuestring);
            if (!a->summary[0] && l > 20) {
                util_copy(a->summary, sizeof(a->summary), sm->valuestring);
            }
            a->exploited = a->exploited || text_exploited(sm->valuestring, l);
        }
    }
    cJSON_Delete(root);
    return kCsafOk;
}

// Коли востаннє завантажували CSAF (esp_timer, мс; 0 — після запуску ще ні) — для перевірки джерела, див. psirt_run
static int64_t s_csaf_ms = 0;

// Продукти за назвою й описом оголошення у стрічці (коли CSAF недоступний або без переліку вразливостей)
static void text_mask(const PsItem &it, Advisory *a)
{
    for (int p = 0; p < kProductCount; p++) {
        // FortiClient: будь-яке "FortiClient…" (FortiClientEMS тощо) — платформа невідома
        bool hit = p == kFortiClient ? (strstr(it.title, kProducts[p].csaf) || strstr(it.desc, kProducts[p].csaf))
                                       : (text_mentions(it.title, kProducts[p].csaf) || text_mentions(it.desc, kProducts[p].csaf));
        if (hit) {
            a->mask |= static_cast<uint16_t>(1u << p);
        }
    }
}

// 1 — розібрано (або CSAF без переліку вразливостей: продукти за текстом), 0 — CSAF недоступний (рішення за текстом стрічки)
static int analyze_csaf(const PsItem &it, Advisory *a)
{
    memset(a, 0, sizeof(*a));
    a->cvss10 = -1;
    health_task_beat(kTaskFortios);   // кожне оголошення — окреме завантаження; перший запуск переглядає десятки
    if (it.csaf[0]) {
        s_csaf_ms = esp_timer_get_time() / 1000;
        char err[96] = "";
        size_t len = 0;
        char *json = download(it.csaf, cfg::kPsirtCsafMaxBytes, &len, err, sizeof(err));
        if (!json) {
            char he[128];
            snprintf(he, sizeof(he), "%s: %s", it.id, err[0] ? err : "не завантажено");
            health_report(kSrcCsaf, false, he);
        }
        const CsafRes res = json ? parse_csaf(json, a) : kCsafBad;
        if (json && res == kCsafEmpty) {
            // Заготовка без вразливостей: джерело працює, продукти — за текстом стрічки (без повторних завантажень)
            free(json);
            health_report(kSrcCsaf, true, nullptr);
            a->csaf = true;
            text_mask(it, a);
            ESP_LOGI(TAG, "%s: CSAF без переліку вразливостей (%u Б) — продукти за текстом стрічки (0x%x), %s", it.id,
                     (unsigned)len, a->mask, a->cves[0] ? a->cves : "CVE немає");
            return 1;
        }
        if (json && res == kCsafBad) {
            // Раніше таке оголошення мовчки вважалося «не про наші продукти»; тепер — як недоступний CSAF:
            // повтор під час наступних перевірок, далі рішення за текстом стрічки
            free(json);
            json = nullptr;
            char he[128];
            snprintf(he, sizeof(he), "%s: вміст не схожий на CSAF (%u Б)", it.id, (unsigned)len);
            health_report(kSrcCsaf, false, he, true);
            memset(a, 0, sizeof(*a));
            a->cvss10 = -1;
            snprintf(err, sizeof(err), "вміст не схожий на CSAF");
        }
        if (json) {
            a->csaf = true;
            if (!a->has_score && it.cvss10 >= 0) {
                // У стрічці CVSS є, а в CSAF не знайдено в жодному з відомих місць — схоже, формат знову змінився.
                // Сповіщення йде з балом зі стрічки
                char he[128];
                snprintf(he, sizeof(he), "%s: у CSAF немає оцінки CVSS", it.id);
                health_report(kSrcCsaf, false, he, true);
            } else {
                health_report(kSrcCsaf, true, nullptr);
            }
            free(json);
            ESP_LOGI(TAG, "%s: FortiOS %s, FortiSwitch %s, FortiClient %s (0x%x), FortiAuthenticator %s, FortiManager %s, FortiNAC-F %s, "
                     "FortiWeb %s, FortiAnalyzer %s, FortiSIEM %s, FortiPAM %s, FortiSOAR %s, CVSS %d, %s",
                     it.id, (a->mask & 1) ? "так" : "ні", (a->mask & 2) ? "так" : "ні", (a->mask & 4) ? "так" : "ні",
                     a->fc_plat, (a->mask & 8) ? "так" : "ні", (a->mask & 16) ? "так" : "ні",
                     (a->mask & 32) ? "так" : "ні", (a->mask & 64) ? "так" : "ні",
                     (a->mask & 128) ? "так" : "ні",
                     (a->mask & 256) ? "так" : "ні", (a->mask & 512) ? "так" : "ні", (a->mask & 1024) ? "так" : "ні",
                     a->cvss10,
                     a->cves);
            return 1;
        }
        ESP_LOGW(TAG, "%s: CSAF не завантажено: %s", it.id, err);
    }
    text_mask(it, a);
    return 0;
}

// Розбір оголошення (див. analyze_csaf). Експлуатацію підтверджує і каталог CISA KEV — навіть коли CSAF недоступний
static int analyze(const PsItem &it, Advisory *a)
{
    const int ok = analyze_csaf(it, a);
    a->exploited = a->exploited || kev_find(it.id, a->cves);
    return ok;
}

// ---------------------------------------------------------------------------
// Повідомлення
// ---------------------------------------------------------------------------
static const char *const kSevName[5] = {"", "Low", "Medium", "High", "Critical"};

static const char *sev_emoji(int cvss10, int sev = 0)
{
    if (cvss10 < 0 && sev >= 1 && sev <= 4) {
        static const char *const kE[5] = {"⚪", "🟢", "🟡", "🟠", "🔴"};
        return kE[sev];
    }
    if (cvss10 >= 90) return "🔴";
    if (cvss10 >= 70) return "🟠";
    if (cvss10 >= 40) return "🟡";
    if (cvss10 >= 0) return "🟢";
    return "⚪";
}

static void append_esc(char *buf, size_t size, const char *text)
{
    size_t len = strnlen(buf, size);
    if (len + 1 < size) {
        util_html_escape(buf + len, size - len, text);
    }
}

// Продукт рядка переліку ("• FortiClientMac 7.4…") — біт для «цей продукт уже був»; платформи FortiClient — окремо
static uint32_t line_product(const char *line)
{
    const char *name = line + strlen("• ");
    uint8_t plat = 0;
    const int p = product_of_csaf_name(name, &plat);
    if (p < 0) {
        return 0;
    }
    return p == kFortiClient ? 1u << (16 + (plat & kFctPlatAll)) : 1u << p;
}

// Перелік («Уражені версії», «Виправлення») — цілими рядками, не довше max байтів. Не вміщується — спершу по одному
// рядку на кожен продукт, далі решта за порядком і «… і ще N — повністю у статті» (N — скільки рядків пропущено,
// разом із тими, що не вмістилися в буфер Advisory)
static void append_list(char *buf, size_t size, const char *title, const char *list, const Lost &lost, size_t max)
{
    if (!list[0]) {
        return;
    }
    util_append(buf, size, "\n<b>%s</b>\n", title);
    int skipped = lost.n;
    if (strlen(list) <= max) {
        append_esc(buf, size, list);
    } else {
        size_t used = 0;
        bool full = false;
        for (int pass = 0; pass < 2; pass++) {   // 0 — перший рядок кожного продукту, 1 — решта
            uint32_t seen = 0;
            for (const char *p = list; *p;) {
                const char *e = strchr(p, '\n');
                const size_t l = e ? static_cast<size_t>(e + 1 - p) : strlen(p);
                char line[cfg::kPsirtLineLen];
                const size_t c = l < sizeof(line) ? l : sizeof(line) - 1;
                memcpy(line, p, c);
                line[c] = '\0';
                p += l;
                const uint32_t prod = line_product(line);
                const bool first = prod && !(seen & prod);
                seen |= prod;
                if (first != (pass == 0)) {
                    continue;
                }
                full = full || used + l > max;
                if (full) {
                    skipped++;
                    continue;
                }
                append_esc(buf, size, line);
                used += l;
            }
        }
    }
    if (skipped) {
        util_append(buf, size, "… і ще %d — повністю у статті\n", skipped);
    }
}

// "CVE: …" — до kPsirtCvesShown номерів, далі «і ще N»
static void append_cves(char *buf, size_t size, const Advisory &a)
{
    if (!a.cves[0]) {
        return;
    }
    int n = 1;
    size_t cut = strlen(a.cves);   // скільки байтів показати
    for (const char *p = strstr(a.cves, ", "); p; p = strstr(p + 2, ", ")) {
        if (n == cfg::kPsirtCvesShown) {
            cut = static_cast<size_t>(p - a.cves);
        }
        n++;
    }
    const int more = (n > cfg::kPsirtCvesShown ? n - cfg::kPsirtCvesShown : 0) + a.cves_lost.n;
    util_append(buf, size, "CVE: %.*s", static_cast<int>(cut), a.cves);
    if (more) {
        util_append(buf, size, " і ще %d", more);
    }
    util_append(buf, size, "\n");
}

// Скорочення задовгого сповіщення, рівні: 0 — усе повністю; далі — коротший опис (символи), потім без опису й коротші
// переліки (байти кожного). Останній рівень — лише «… і ще N»: вміщується завжди
static const uint16_t kDescMax[] = {359, 180, 0, 0, 0, 0, 0, 0, 0, 0, 0};
static const uint16_t kListMax[] = {UINT16_MAX, UINT16_MAX, UINT16_MAX, 3000, 2500, 2000, 1600, 1300, 1000, 500, 0};
static_assert(sizeof(kDescMax) == sizeof(kListMax), "рівні скорочення");

// Відстежувані продукти оголошення: "FortiOS, FortiClient (Windows, macOS)"
static void prod_names(uint16_t mask, uint8_t fc_plat, char *out, size_t size)
{
    out[0] = '\0';
    for (int p = 0; p < kProductCount; p++) {
        if (mask & (1u << p)) {
            util_append(out, size, "%s%s", out[0] ? ", " : "", kProducts[p].name);
            if (p == kFortiClient && fc_plat && fc_plat != kFctPlatAll) {
                char pl[48] = "";
                for (int i = 0; i < kFctPlatCount; i++) {
                    if (fc_plat & (1u << i)) {
                        util_append(pl, sizeof(pl), "%s%s", pl[0] ? ", " : "", kPlatforms[kProdFctWindows + (i)].plat);
                    }
                }
                util_append(out, size, " (%s)", pl);
            }
        }
    }
}

// hw — рядки про версії обладнання ("" — без них)
static void build_text_lv(const PsItem &it, const Advisory &a, bool test, const char *hw, char *buf, size_t size, int lv)
{
    int cvss = a.cvss10 >= 0 ? a.cvss10 : it.cvss10;
    char date[24];
    util_fmt_datetime(it.ts, date, sizeof(date));
    char prods[cfg::kPsirtProdsLen];
    prod_names(a.mask, a.fc_plat, prods, sizeof(prods));
    // Давнє оголошення, яке повернулося у стрічку після перегляду
    const bool old = it.ts > 0 && it.rev - it.ts > cfg::kPsirtOldSec;
    snprintf(buf, size, "%s%s вразливість %s</b>\n", test ? "🧪 <i>Тестове надсилання останньої вразливості</i>\n\n" : "",
             old ? "🔄 <b>Оновлена" : "🚨 <b>Нова", prods[0] ? prods : "Fortinet");
    if (is_exploited(it, a)) {
        util_append(buf, size, "🔥 <b>Активно експлуатується!</b>\n");
    }
    util_append(buf, size, "%s", hw);
    util_append(buf, size, "\n<b>%s</b> · %s ", it.id, sev_emoji(cvss));
    if (cvss >= 0) {
        util_append(buf, size, "CVSS %d.%d%s%s%s\n", cvss / 10, cvss % 10, a.sev[0] ? " (" : "", a.sev, a.sev[0] ? ")" : "");
    } else {
        util_append(buf, size, "CVSS невідомий\n");
    }
    append_esc(buf, size, it.title);
    util_append(buf, size, "\n");
    append_cves(buf, size, a);
    if (a.impact[0]) {
        util_append(buf, size, "Вплив: ");
        append_esc(buf, size, a.impact);
        util_append(buf, size, "\n");
    }
    const char *descr = a.summary[0] ? a.summary : it.desc;
    if (descr[0] && kDescMax[lv]) {
        char d[360];
        const size_t dmax = static_cast<size_t>(kDescMax[lv]) + 1;
        util_copy(d, dmax < sizeof(d) ? dmax : sizeof(d), descr);
        // Не обрізати посередині UTF-8 символу
        size_t l = strlen(d);
        if (l < strlen(descr)) {
            while (l > 0 && (static_cast<unsigned char>(d[l - 1]) & 0xC0) == 0x80) {
                l--;
            }
            if (l > 0 && (static_cast<unsigned char>(d[l - 1]) & 0x80)) {
                l--;
            }
            d[l] = '\0';
            util_append(buf, size, "\n<i>");
            append_esc(buf, size, d);
            util_append(buf, size, "…</i>\n");
        } else {
            util_append(buf, size, "\n<i>");
            append_esc(buf, size, d);
            util_append(buf, size, "</i>\n");
        }
    }
    append_list(buf, size, "Уражені версії:", a.affected, a.affected_lost, kListMax[lv]);
    append_list(buf, size, "Виправлення:", a.fixed, a.fixed_lost, kListMax[lv]);
    char pub[16];
    char rev[16];
    util_fmt_date(it.ts, pub, sizeof(pub));
    util_fmt_date(it.rev, rev, sizeof(rev));
    if (it.ts > 0 && it.rev > it.ts && strcmp(pub, rev) != 0) {
        util_append(buf, size, "\nОпубліковано: %s · переглянуто: %s\n", pub, rev);
    } else {
        util_append(buf, size, "\nОпубліковано: %s\n", date);
    }
    util_append(buf, size, "📄 <a href=\"%s\">Стаття FortiGuard PSIRT %s</a>", it.link[0] ? it.link : kArticlePrefix,
                it.id);
}

// Сповіщення про вразливість не довше ліміту Telegram (kTgVisibleMax): задовге — скоротити спершу опис, потім
// «Уражені версії» і «Виправлення»; посилання на статтю лишається завжди.
// with_hw — з рядками про версії обладнання (s_hw — лише задача fortios)
static void build_text(const PsItem &it, const Advisory &a, bool test, char *buf, size_t size, bool with_hw = true)
{
    constexpr int kLevels = sizeof(kDescMax) / sizeof(kDescMax[0]);
    char hw[cfg::kPsirtHwLen] = "";
    if (with_hw) {
        hw_lines(a.mask, a.hw, false, hw, sizeof(hw));
    }
    for (int lv = 0; lv < kLevels; lv++) {
        build_text_lv(it, a, test, hw, buf, size, lv);
        if (util_tg_visible_len(buf) <= cfg::kTgVisibleMax && strstr(buf, "📄 <a href=")) {
            if (lv) {
                ESP_LOGW(TAG, "%s: сповіщення задовге — скорочено (рівень %d)", it.id, lv);
            }
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Список оголошень продукту на fortiguard.fortinet.com/psirt?product=… (новіші першими). Стрічка ir.xml містить
// лише 50 останніх оголошень усіх продуктів, тож оголошення про рідше уражені продукти (FortiClient) з неї швидко
// випадають. Список доповнює «останні» (без сповіщень): номер, назва, CVE, дата публікації, рівень.
// ---------------------------------------------------------------------------
struct ListScan {
    char buf[cfg::kPsirtListBufSize];
    size_t len;
    Recent *out;     // куди складати рядки (own — для «останніх», або зовнішній масив звіту)
    int max;
    int n;
    bool none;       // сторінка каже «No results» — порожній список, а не змінений формат
    Recent own[cfg::kPsirtRecentMax];
};

// "Nov 10, 2026" -> час (полудень UTC); 0 — не дата
static int64_t parse_short_date(const char *q)
{
    static const char kMon[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    for (int m = 0; m < 12; m++) {
        if (strncmp(q, kMon + m * 3, 3) == 0 && q[3] == ' ') {
            int d = 0, y = 0;
            if (sscanf(q + 4, "%2d, %4d", &d, &y) != 2 || d < 1 || d > 31 || y < 2000) {
                return 0;
            }
            char rfc[40];
            snprintf(rfc, sizeof(rfc), "%d %.3s %d 12:00:00 GMT", d, kMon + m * 3, y);
            return util_parse_rfc822(rfc);
        }
    }
    return 0;
}

// Текст між a і першим '<' (без пробілів по краях)
static void copy_until_tag(const char *a, char *out, size_t size)
{
    while (*a == ' ' || *a == '\n' || *a == '\r' || *a == '\t') {
        a++;
    }
    size_t l = strcspn(a, "<");
    while (l > 0 && isspace(static_cast<unsigned char>(a[l - 1]))) {
        l--;
    }
    if (l >= size) {
        l = size - 1;
    }
    memcpy(out, a, l);
    out[l] = '\0';
}

// Рядок таблиці (від "fwb_id_" до наступного)
static void list_row(ListScan *s, char *row)
{
    if (s->n >= s->max) {
        return;
    }
    const char *t = strstr(row, "<b>FG-IR-");
    if (!t) {
        return;
    }
    Recent r = {};
    r.cvss10 = -1;
    char head[200];
    copy_until_tag(t + 3, head, sizeof(head));
    size_t il = strcspn(head, " ");
    if (il == 0 || il >= sizeof(r.id)) {
        return;
    }
    memcpy(r.id, head, il);
    r.id[il] = '\0';
    const char *title = head + il;
    while (*title == ' ') {
        title++;
    }
    util_copy(r.title, sizeof(r.title), title);
    util_xml_decode(r.title);
    const char *cve = strstr(row, "class=\"cve\">");
    if (cve) {
        copy_until_tag(cve + 12, r.cve, sizeof(r.cve));
    }
    const char *pub = strstr(row, "Published:");
    if (pub) {
        const char *br = strstr(pub, "<br>");
        if (br) {
            const char *d = br + 4;
            while (*d == ' ' || *d == '\n' || *d == '\r' || *d == '\t') {
                d++;
            }
            r.ts = parse_short_date(d);
        }
    }
    // Рівень — останній "<p><b> Critical </b></p>"
    const char *sv = nullptr;
    for (const char *p = strstr(row, "<p><b>"); p; p = strstr(p + 1, "<p><b>")) {
        sv = p;
    }
    if (sv) {
        char w[16];
        copy_until_tag(sv + 6, w, sizeof(w));
        for (int k = 1; k <= 4; k++) {
            if (!strcasecmp(w, kSevName[k])) {
                r.sev = static_cast<uint8_t>(k);
            }
        }
    }
    s->out[s->n++] = r;
}

static bool list_chunk(const char *d, size_t n, void *ctx)
{
    ListScan *s = static_cast<ListScan *>(ctx);
    while (n) {
        size_t room = sizeof(s->buf) - 1 - s->len;
        if (!room) {
            // Рядок довший за буфер — відкидаємо першу половину
            memmove(s->buf, s->buf + sizeof(s->buf) / 2, s->len - sizeof(s->buf) / 2);
            s->len -= sizeof(s->buf) / 2;
            continue;
        }
        size_t take = n < room ? n : room;
        memcpy(s->buf + s->len, d, take);
        s->len += take;
        s->buf[s->len] = '\0';
        d += take;
        n -= take;
        for (;;) {
            char *m1 = strstr(s->buf, "fwb_id_");
            if (!m1) {
                if (!s->none && strstr(s->buf, "No results")) {
                    s->none = true;
                }
                size_t keep = s->len < 16 ? s->len : 16;   // маркер на межі шматків: "fwb_id_", "No results"
                memmove(s->buf, s->buf + s->len - keep, keep);
                s->len = keep;
                s->buf[s->len] = '\0';
                break;
            }
            char *m2 = strstr(m1 + 7, "fwb_id_");
            if (!m2) {
                if (m1 != s->buf) {
                    s->len -= static_cast<size_t>(m1 - s->buf);
                    memmove(s->buf, m1, s->len + 1);
                }
                break;
            }
            *m2 = '\0';
            list_row(s, m1);
            *m2 = 'f';
            s->len -= static_cast<size_t>(m2 - s->buf);
            memmove(s->buf, m2, s->len + 1);
            if (s->n >= s->max) {
                return false;
            }
        }
    }
    return true;
}

// Стан джерела «Вразливості прошивок (FortiGuard)» після завантаження сторінки (рядки вже розібрано, разом з останнім).
// 200 без жодного рядка і без «No results» — сторінка вже не така, якою її вміє читати прошивка
static void list_health(const char *what, int st, const char *err, const ListScan *s)
{
    char he[160];
    if (st == 200 && (s->n > 0 || s->none)) {
        health_report(kSrcPsirtList, true, nullptr);
    } else if (st == 200) {
        snprintf(he, sizeof(he), "%s: на сторінці немає ні рядків, ні «No results»", what);
        health_report(kSrcPsirtList, false, he, true);
    } else {
        snprintf(he, sizeof(he), "%s: HTTP %d %s", what, st, err ? err : "");
        health_report(kSrcPsirtList, false, he);
    }
}


// Доповнити «останні» продуктів, де їх менше kPsirtRecentMax (не частіше kPsirtListEveryMs)
static void fill_recent_from_list()
{
    int64_t now = esp_timer_get_time() / 1000;
    ListScan *s = nullptr;
    bool changed = false;
    for (int p = 0; p < kProductCount; p++) {
        {
            Guard g;
            if (s_recent_n[p] >= cfg::kPsirtRecentMax) {
                continue;
            }
        }
        if (s_list_ms[p] && now - s_list_ms[p] < static_cast<int64_t>(cfg::kPsirtListEveryMs)) {
            continue;
        }
        s_list_ms[p] = now;
        if (!s) {
            s = static_cast<ListScan *>(ps_alloc(sizeof(ListScan)));
            if (!s) {
                return;
            }
        }
        int added = 0;
        for (int k = 0; k < 4 && kProducts[p].fgd[k]; k++) {
            memset(s, 0, sizeof(*s));
            s->out = s->own;
            s->max = static_cast<int>(cfg::kPsirtRecentMax);
            char url[128];
            char err[96] = "";
            snprintf(url, sizeof(url), "%s%s", cfg::kPsirtListUrl, kProducts[p].fgd[k]);
            int st = https_get(url, list_chunk, s, err, sizeof(err));
            if (st == 200 && s->len && s->n < s->max) {
                list_row(s, s->buf);   // останній рядок сторінки
            }
            list_health(kProducts[p].fgd[k], st, err, s);
            if (st != 200 && !s->n) {
                ESP_LOGW(TAG, "Список PSIRT %s: HTTP %d %s", kProducts[p].fgd[k], st, err);
                s_list_ms[p] = 0;   // повторити під час наступної перевірки
                continue;
            }
            Guard g;
            for (int i = 0; i < s->n; i++) {
                Recent &r = s->out[i];
                bool have = false;
                for (size_t j = 0; j < s_recent_n[p]; j++) {
                    have = have || !strcmp(s_recent[p][j].id, r.id);
                }
                if (have || !r.ts) {
                    continue;
                }
                // Вставка за датою (новіші першими)
                Recent *rec = s_recent[p];
                size_t &rn = s_recent_n[p];
                size_t pos = 0;
                while (pos < rn && rec[pos].ts >= r.ts) {
                    pos++;
                }
                if (pos >= cfg::kPsirtRecentMax) {
                    continue;
                }
                size_t last = rn < cfg::kPsirtRecentMax ? rn : cfg::kPsirtRecentMax - 1;
                memmove(&rec[pos + 1], &rec[pos], (last - pos) * sizeof(Recent));
                rec[pos] = r;
                if (rn < cfg::kPsirtRecentMax) {
                    rn++;
                }
                added++;
                changed = true;
            }
        }
        ESP_LOGI(TAG, "Останні оголошення %s зі списку FortiGuard: додано %d", kProducts[p].name, added);
    }
    free(s);
    if (changed) {
        Guard g;
        save_state();
    }
}

// Посилання на CSAF зі сторінки статті (для оголошень, що вже випали зі стрічки)
struct CsafLinkScan {
    char buf[1024];
    size_t len;
    char url[300];
};

static bool csaf_link_chunk(const char *d, size_t n, void *ctx)
{
    const char *kPre = cfg::kPsirtCsafPrefix;
    CsafLinkScan *s = static_cast<CsafLinkScan *>(ctx);
    while (n) {
        size_t room = sizeof(s->buf) - 1 - s->len;
        size_t take = n < room ? n : room;
        memcpy(s->buf + s->len, d, take);
        s->len += take;
        s->buf[s->len] = '\0';
        d += take;
        n -= take;
        const char *a = strstr(s->buf, kPre);
        if (a) {
            const char *e = strstr(a, ".json");
            if (e && static_cast<size_t>(e + 5 - a) < sizeof(s->url)) {
                memcpy(s->url, a, static_cast<size_t>(e + 5 - a));
                s->url[e + 5 - a] = '\0';
                return false;
            }
        }
        size_t keep = s->len < 360 ? s->len : 360;
        memmove(s->buf, s->buf + s->len - keep, keep);
        s->len = keep;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Перевірка
// ---------------------------------------------------------------------------
static int csaf_fail_inc(uint32_t h)
{
    for (CsafFail &f : s_fail) {
        if (f.hash == h) {
            return ++f.count;
        }
    }
    for (CsafFail &f : s_fail) {
        if (f.count == 0) {
            f.hash = h;
            f.count = 1;
            return 1;
        }
    }
    s_fail[0].hash = h;
    s_fail[0].count = 1;
    return 1;
}

static void csaf_fail_clear(uint32_t h)
{
    for (CsafFail &f : s_fail) {
        if (f.hash == h) {
            f.hash = 0;
            f.count = 0;
        }
    }
}

// Нове оголошення, про яке треба сповістити
struct PsNew {
    int idx;           // номер в items
    int16_t cvss10;    // -1 — невідомий
    bool exploited;
    uint8_t fc_plat;   // як в Advisory
    uint16_t mask;
    bool hit;          // зачіпає введені версії обладнання (див. hw)
    HwRes hw;
    Advisory *adv;     // PSRAM; лише в перших kPsirtMaxNotifyPerCheck, nullptr — у зведення
};

// Номер оголошення для порівняння: "FG-IR-26-290" -> 26 000 290
static int64_t fgir_num(const char *id)
{
    int y = 0, n = 0;
    return sscanf(id, "FG-IR-%d-%d", &y, &n) == 2 ? y * 1000000LL + n : 0;
}

// Чи важливіше x за y: зачіпає ваші версії → експлуатується → більший CVSS (невідомий — останній) → новіша публікація → більший номер
static bool more_urgent(const PsItem *items, const PsNew &x, const PsNew &y)
{
    if (x.hit != y.hit) {
        return x.hit;
    }
    if (x.exploited != y.exploited) {
        return x.exploited;
    }
    if (x.cvss10 != y.cvss10) {
        return x.cvss10 > y.cvss10;
    }
    if (items[x.idx].ts != items[y.idx].ts) {
        return items[x.idx].ts > items[y.idx].ts;
    }
    return fgir_num(items[x.idx].id) > fgir_num(items[y.idx].id);
}

// Додати в список, упорядкований за more_urgent. Повний розбір (копія a) — лише для перших kPsirtMaxNotifyPerCheck:
// решта однаково піде у зведення, тож у PSRAM їх не більше kPsirtMaxNotifyPerCheck + 1
static void new_add(PsNew *list, int *n, const PsItem *items, PsNew x, const Advisory &a)
{
    int pos = *n;
    while (pos > 0 && more_urgent(items, x, list[pos - 1])) {
        pos--;
    }
    x.adv = nullptr;
    if (pos < cfg::kPsirtMaxNotifyPerCheck) {
        x.adv = static_cast<Advisory *>(ps_alloc(sizeof(Advisory)));
        if (x.adv) {
            *x.adv = a;
        } else {
            ESP_LOGW(TAG, "%s: мало пам'яті — піде у зведення", items[x.idx].id);
        }
    }
    memmove(&list[pos + 1], &list[pos], static_cast<size_t>(*n - pos) * sizeof(PsNew));
    list[pos] = x;
    (*n)++;
    if (*n > cfg::kPsirtMaxNotifyPerCheck) {
        PsNew &out = list[cfg::kPsirtMaxNotifyPerCheck];
        free(out.adv);
        out.adv = nullptr;
    }
}

// Рядок зведення: "• 🔥🔴 9.6 FG-IR-26-290 · FortiManager, FortiAnalyzer — назва" (номер — посилання)
static void overflow_line(const PsItem &it, const PsNew &x, char *line, size_t size)
{
    char t[220];
    util_html_escape(t, sizeof(t), it.title);
    char prods[cfg::kPsirtProdsLen];
    prod_names(x.mask, x.fc_plat, prods, sizeof(prods));
    char score[8] = "";
    if (x.cvss10 >= 0) {
        snprintf(score, sizeof(score), " %d.%d", x.cvss10 / 10, x.cvss10 % 10);
    }
    snprintf(line, size, "• %s%s%s <a href=\"%s\">%s</a> · %s — %s\n", x.exploited ? "🔥" : "", sev_emoji(x.cvss10), score,
             it.link, it.id, prods[0] ? prods : "Fortinet", t);
}

// «Впливає на: …» під записом зведення — лише коли зачіпає введені версії
static void hit_line(const PsNew &x, char *buf, size_t size)
{
    if (x.hit) {
        util_append(buf, size, "  ");
        hw_lines(x.mask, x.hw, true, buf, size);
    }
}

static void overflow_header(int n, int part, int parts, char *buf, size_t size)
{
    if (parts > 1) {
        snprintf(buf, size, "🚨 <b>Ще нові вразливості (%d) · частина %d</b>\n\n", n, part);
    } else {
        snprintf(buf, size, "🚨 <b>Ще нові вразливості (%d)</b>\n\n", n);
    }
}

// Список записів одним повідомленням; не вміщується в ліміт Telegram (kTgVisibleMax, kTgMsgSize) — частинами, refs
// кожної частини — лише її записи. head(part, parts, buf, size) — заголовок, line(k, buf, size) — запис k,
// ref(k) — його посилання. Повертає, скільки перших записів поставлено в чергу; решта — наступна перевірка
template <typename Head, typename Line, typename Ref>
static int send_parts(int n, char *text, uint8_t origin, Head head, Line line, Ref ref)
{
    char *const row = static_cast<char *>(ps_alloc(cfg::kPsirtRowLen));
    if (!row) {
        ESP_LOGW(TAG, "Зведення: мало пам'яті — наступного разу");
        return 0;
    }
    // Межі частин: заголовок — з найдовшим «частина NN»
    head(99, 99, row, cfg::kPsirtRowLen);
    const size_t max_vis = cfg::kTgVisibleMax - util_tg_visible_len(row);
    const size_t max_bytes = cfg::kTgMsgSize - 1 - strlen(row);
    int starts[cfg::kPsirtMaxItems + 1];
    int parts = 0;
    size_t vis = 0, bytes = 0;
    for (int k = 0; k < n; k++) {
        line(k, row, cfg::kPsirtRowLen);
        const size_t lv = util_tg_visible_len(row);
        const size_t lb = strlen(row);
        if (!parts || vis + lv > max_vis || bytes + lb > max_bytes) {
            starts[parts++] = k;
            vis = 0;
            bytes = 0;
        }
        vis += lv;
        bytes += lb;
    }
    starts[parts] = n;
    int queued = 0;
    uint32_t refs[cfg::kPsirtMaxItems];
    for (int p = 0; p < parts; p++) {
        head(p + 1, parts, text, cfg::kTgMsgSize);
        int nr = 0;
        for (int k = starts[p]; k < starts[p + 1]; k++) {
            line(k, row, cfg::kPsirtRowLen);
            util_append(text, cfg::kTgMsgSize, "%s", row);
            refs[nr++] = ref(k);
        }
        if (!ps_enqueue(text, refs, static_cast<size_t>(nr), origin)) {
            ESP_LOGW(TAG, "Зведення: частину %d/%d не поставлено в чергу — решту наступного разу", p + 1, parts);
            break;
        }
        queued += nr;
    }
    free(row);
    return queued;
}

// Зведення «Ще нові вразливості (N)» (у порядку list): кожне оголошення — у тексті. Повертає, скільки поставлено в чергу
static int send_overflow(const PsItem *items, const PsNew *list, int n, char *text, uint8_t origin = kTgOrigPsirt)
{
    return send_parts(
        n, text, origin, [&](int part, int parts, char *b, size_t bs) { overflow_header(n, part, parts, b, bs); },
        [&](int k, char *b, size_t bs) {
            overflow_line(items[list[k].idx], list[k], b, bs);
            hit_line(list[k], b, bs);
        },
        [&](int k) { return items[list[k].idx].hash; });
}

// Оновлене оголошення для повідомлення «Оновлені вразливості»
struct PsUpd {
    PsNew x;          // adv не використовується
    RevRec rec;       // новий стан — запише колбек після доставки
    char what[260];   // «почали експлуатувати · CVSS 6.5 → 9.1»
};

// Що змінилося: o — збережений стан (nullptr — немає), r — новий
static void upd_what(const RevRec *o, const RevRec &r, const PsItem &it, char *buf, size_t size)
{
    buf[0] = '\0';
    auto add = [&](const char *s) { util_append(buf, size, "%s%s", buf[0] ? " · " : "", s); };
    if (o) {
        // Стан зі стрічки (CSAF тоді не завантажився) порівнюємо лише зі стрічкою
        const bool old_csaf = o->flags & kRevCsaf;
        const bool ex = old_csaf ? (r.flags & kRevExploited) != 0 : (it.exploited || kev_find(it.id, nullptr));
        if (ex && !(o->flags & kRevExploited)) {
            add("почали експлуатувати");
        }
        const bool cv_csaf = o->flags & kRevCvssCsaf;
        const int c = !cv_csaf ? it.cvss10 : (r.flags & kRevCvssCsaf) ? r.cvss10 : -1;
        if (o->cvss10 >= 0 && c >= 0 && c != o->cvss10) {
            char s[48];
            snprintf(s, sizeof(s), "CVSS %d.%d → %d.%d", o->cvss10 / 10, o->cvss10 % 10, c / 10, c % 10);
            add(s);
        }
        if (old_csaf && (r.flags & kRevCsaf)) {
            if (o->aff != r.aff) {
                add("змінився перелік уражених версій");
            }
            if (o->fix != r.fix) {
                add("змінилися виправлення");
            }
        }
    }
    if (!buf[0]) {
        add("змінився опис");
    }
}

// Одне (або частинами) повідомлення «Оновлені вразливості (N)». Повертає, скільки поставлено в чергу
static int send_updates(const PsItem *items, const PsUpd *list, int n, char *text)
{
    int fit = 0;
    {
        Guard g;   // до постановки: колбек може спрацювати раніше, ніж ми повернемося
        for (; fit < n && s_rev_fly_n < cfg::kPsirtMaxItems; fit++) {
            s_rev_fly[s_rev_fly_n++] = list[fit].rec;
        }
    }
    const int queued = send_parts(
        fit, text, kTgOrigPsirtUpd,
        [&](int part, int parts, char *b, size_t bs) {
            char pt[32] = "";
            if (parts > 1) {
                snprintf(pt, sizeof(pt), " · частина %d", part);
            }
            snprintf(b, bs, "🔄 <b>Оновлені вразливості (%d)%s</b>\n\n", n, pt);
        },
        [&](int k, char *b, size_t bs) {
            const PsUpd &u = list[k];
            overflow_line(items[u.x.idx], u.x, b, bs);
            const size_t len = strlen(b);
            if (len && b[len - 1] == '\n') {
                b[len - 1] = '\0';   // що змінилося — у тому ж рядку, у дужках
            }
            util_append(b, bs, " (%s)\n", u.what);
            hit_line(u.x, b, bs);
        },
        [&](int k) { return list[k].rec.hash; });
    Guard g;
    for (int k = queued; k < fit; k++) {
        rev_fly_del(list[k].rec.hash);
    }
    return queued;
}

// Перше заповнення ps_rev (оновлення з 1.1.0, перший запуск, «Забути вразливості»): стан усіх відомих оголошень —
// мовчки. CSAF недоступний — стан зі стрічки
static void rev_seed(const PsItem *items, int n, Advisory *adv)
{
    int fails = 0;
    int cnt = 0;
    for (int i = 0; i < n; i++) {
        {
            Guard g;
            if ((s_seeded && !known_has(items[i].hash)) || rev_find(s_rev, s_rev_n, items[i].hash)) {
                continue;
            }
        }
        if (fails < cfg::kPsirtSeedFailMax) {
            fails = analyze(items[i], adv) || !items[i].csaf[0] ? 0 : fails + 1;
        } else {
            memset(adv, 0, sizeof(*adv));
            adv->cvss10 = -1;
            text_mask(items[i], adv);
        }
        Guard g;
        rev_put(rev_make(items[i], *adv));
        cnt++;
    }
    Guard g;
    s_rev_ready = true;
    s_rev_dirty = true;
    rev_save();
    ESP_LOGI(TAG, "Стан оголошень запам'ятовано: %d", cnt);
}

// Чи оновлене відоме оголошення. Запису немає — повернулося у стрічку, отже його переглянули; якщо ж дата перегляду та
// сама, що й публікації, — його просто бачила старіша прошивка: запам'ятати мовчки (*quiet)
static bool rev_changed(const PsItem &it, RevRec *old, bool *have, bool *quiet)
{
    const RevRec *r = rev_find(s_rev, s_rev_n, it.hash);
    *have = r != nullptr;
    *quiet = false;
    if (r) {
        *old = *r;
        return it.rev > static_cast<int64_t>(r->rev);
    }
    char a[16];
    char b[16];
    util_fmt_date(it.ts, a, sizeof(a));
    util_fmt_date(it.rev, b, sizeof(b));
    *quiet = !strcmp(a, b);
    return true;
}

// Зникло зі стрічки — запис прибрати (обірвана стрічка — не доказ)
static void rev_prune(const PsItem *items, int n)
{
    if (!s_feed_full) {
        return;
    }
    Guard g;
    size_t o = 0;
    for (size_t i = 0; i < s_rev_n; i++) {
        bool in = false;
        for (int k = 0; k < n && !in; k++) {
            in = items[k].hash == s_rev[i].hash;
        }
        if (in) {
            s_rev[o++] = s_rev[i];
        }
    }
    s_rev_dirty = s_rev_dirty || o != s_rev_n;
    s_rev_n = o;
}

// Оголошення проходить фільтри: продукт, платформи FortiClient, мінімальний CVSS
static bool ps_wanted(const PsirtSettings &set, const PsItem &it, const Advisory &a)
{
    const int cvss = a.cvss10 >= 0 ? a.cvss10 : it.cvss10;
    const bool cvss_ok = set.min_cvss10 == 0 || cvss < 0 || cvss >= set.min_cvss10;
    const uint8_t fc_plat = a.fc_plat ? a.fc_plat : kFctPlatAll;
    // Продукт з платформами (FortiClient) — лише якщо зачеплено вибрану платформу
    const uint16_t hit = a.mask & set.notify & ((fc_plat & fortios_fct_platforms()) ? kAllProducts : ~product_bit(kFortiClient));
    return cvss_ok && hit;
}

static PsNew ps_new(const PsItem &it, int idx, const Advisory &a)
{
    PsNew x = {};
    x.idx = idx;
    x.cvss10 = static_cast<int16_t>(a.cvss10 >= 0 ? a.cvss10 : it.cvss10);
    x.exploited = is_exploited(it, a);
    x.fc_plat = a.fc_plat;
    x.mask = a.mask;
    x.hw = a.hw;
    x.hit = hw_hit(a.hw);
    return x;
}

// Оновлені оголошення: знайти, порівняти зі збереженим станом і надіслати. *found — скільки пройшло фільтри.
// Повертає, скільки поставлено в чергу
static int check_updates(const PsItem *items, int n, const PsirtSettings &set, Advisory *adv, char *text, int *found)
{
    *found = 0;
    PsUpd *list = static_cast<PsUpd *>(ps_alloc(cfg::kPsirtMaxItems * sizeof(PsUpd)));
    if (!list) {
        ESP_LOGW(TAG, "Оновлені оголошення: мало пам'яті — наступного разу");
        return 0;
    }
    const bool tg_ok = telegram_configured();
    int un = 0;
    bool recent = false;
    for (int i = 0; i < n; i++) {
        const PsItem &it = items[i];
        RevRec old = {};
        bool have, quiet;
        {
            Guard g;
            if (!known_has(it.hash) || inflight_has(it.hash) || rev_find(s_rev_fly, s_rev_fly_n, it.hash) ||
                !rev_changed(it, &old, &have, &quiet)) {
                continue;
            }
        }
        bool dup = false;   // той самий номер двічі у стрічці
        for (int k = 0; k < un; k++) {
            dup = dup || list[k].rec.hash == it.hash;
        }
        if (dup) {
            continue;
        }
        if (!analyze(it, adv) && it.csaf[0] && csaf_fail_inc(it.hash) < cfg::kPsirtCsafRetries) {
            continue;   // CSAF тимчасово недоступний — спробуємо наступного разу
        }
        csaf_fail_clear(it.hash);
        const RevRec rec = rev_make(it, *adv);
        const bool wanted = !quiet && tg_ok && ps_wanted(set, it, *adv);
        {
            Guard g;
            recent = recent_update(it, *adv) || recent;
            if (!wanted) {
                rev_put(rec);
            }
        }
        if (!wanted) {
            ESP_LOGI(TAG, "Оновлене оголошення %s: запам'ятовано без сповіщення", it.id);
            continue;
        }
        PsUpd u = {};
        u.x = ps_new(it, i, *adv);
        u.rec = rec;
        upd_what(have ? &old : nullptr, rec, it, u.what, sizeof(u.what));
        ESP_LOGI(TAG, "Оновлене оголошення %s: %s", it.id, u.what);
        int pos = un++;
        for (; pos > 0 && more_urgent(items, u.x, list[pos - 1].x); pos--) {
            list[pos] = list[pos - 1];
        }
        list[pos] = u;
    }
    {
        Guard g;
        rev_save();
        if (recent) {
            save_state();
        }
    }
    const int queued = un ? send_updates(items, list, un, text) : 0;
    free(list);
    *found = un;
    return queued;
}

int psirt_run(char *summary, size_t size)
{
    summary[0] = '\0';
    if (s_reset_req.exchange(false)) {
        Guard g;
        s_known_n = 0;
        s_seeded = false;
        for (int p = 0; p < kProductCount; p++) {
            s_recent_n[p] = 0;
            s_rseeded[p] = false;
            s_list_ms[p] = 0;
            storage_erase(kProducts[p].nvs_recent);
        }
        storage_erase("ps_known");
        storage_erase("ps_rev");
        s_rev_n = 0;
        s_rev_fly_n = 0;
        s_rev_ready = false;
        for (int p = 0; p < kProductCount; p++) {
            storage_set_u32(kProducts[p].nvs_recent_seed, 0);
        }

        ESP_LOGW(TAG, "Історію вразливостей скинуто");
    }
    PsirtSettings set;
    psirt_get_settings(&set);
    if (!(set.notify & kAllProducts)) {
        return 0;
    }
    hw_load();
    kev_update();   // до розбору стрічки: 🔥 за каталогом — уже в сповіщеннях цієї перевірки
    char err[96] = "";
    PsItem *items = static_cast<PsItem *>(ps_alloc(cfg::kPsirtMaxItems * sizeof(PsItem)));
    Advisory *adv = static_cast<Advisory *>(ps_alloc(sizeof(Advisory)));
    PsNew *fresh = static_cast<PsNew *>(ps_alloc(cfg::kPsirtMaxItems * sizeof(PsNew)));
    char *text = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    int n = (items && adv && fresh && text) ? fetch_feed(items, cfg::kPsirtMaxItems, err, sizeof(err)) : -1;
    if (!items || !adv || !fresh || !text) {
        snprintf(err, sizeof(err), "мало пам'яті");
    } else {
        health_report(kSrcPsirt, n >= 0, err, n == -2);
    }
    int64_t now = time_now();
    {
        Guard g;
        s_last_check_ts = now;
        if (n < 0) {
            util_copy(s_last_err, sizeof(s_last_err), err);
        } else {
            s_last_err[0] = '\0';
            s_last_ok_ts = now;
            s_feed_items = n;
        }
    }
    if (n < 0) {
        ESP_LOGW(TAG, "Перевірка не вдалася: %s", err);
        snprintf(summary, size, "Вразливості: не вдалося завантажити стрічку PSIRT: %s", err);
        free(items);
        free(adv);
        free(fresh);
        free(text);
        return -1;
    }

    // CSAF завантажується лише для нових оголошень — їх буває кілька на тиждень, і стан джерела довго лишався б
    // невідомим («⏳»). Тож раз на добу (і після запуску) — пробне завантаження CSAF найновішого оголошення
    if (!s_csaf_ms || esp_timer_get_time() / 1000 - s_csaf_ms >= 24LL * 3600 * 1000) {
        for (int i = 0; i < n; i++) {
            if (items[i].csaf[0]) {
                ESP_LOGI(TAG, "Перевірка джерела CSAF: %s", items[i].id);
                analyze(items[i], adv);
                break;
            }
        }
    }

    // «Останні» оголошення для продуктів, яких ще не заповнено) (перший запуск або новий продукт) —
    // з найновіших оголошень, без сповіщень
    uint16_t need = 0;
    {
        Guard g;
        for (int p = 0; p < kProductCount; p++) {
            if (!s_rseeded[p] || !s_seeded) {
                need |= static_cast<uint16_t>(1u << p);
            }
        }
    }
    if (need) {
        int found[kProductCount] = {};
        for (int i = 0; i < n && i < static_cast<int>(cfg::kPsirtSeedScan); i++) {
            bool full = true;
            for (int p = 0; p < kProductCount; p++) {
                full = full && (!(need & (1u << p)) || found[p] >= static_cast<int>(cfg::kPsirtRecentMax));
            }
            if (full) {
                break;
            }
            if (!analyze(items[i], adv)) {
                continue;
            }
            Guard g;
            for (int p = 0; p < kProductCount; p++) {
                if ((need & (1u << p)) && (adv->mask & (1u << p))) {
                    recent_add(p, items[i], *adv);
                    found[p]++;
                }
            }
            if (!s_rev_ready && (!s_seeded || known_has(items[i].hash))) {
                rev_put(rev_make(items[i], *adv));   // щоб rev_seed() не завантажувала цей CSAF удруге
            }
        }
        Guard g;
        for (int p = 0; p < kProductCount; p++) {
            if (need & (1u << p)) {
                s_rseeded[p] = true;
                ESP_LOGI(TAG, "Останні оголошення %s: %d", kProducts[p].name, found[p]);
            }
        }
        save_state();
    }
    fill_recent_from_list();
    if (!s_rev_ready) {
        rev_seed(items, n, adv);
    }
    rev_prune(items, n);

    if (!s_seeded) {
        // Перший запуск: усе наявне — відоме
        {
            Guard g;
            for (int i = n - 1; i >= 0; i--) {
                known_add(items[i].hash);
            }
            s_seeded = true;
            save_state();
        }
        snprintf(summary, size, "Вразливості: запам'ятовано %d, моніторинг запущено", n);
        ESP_LOGI(TAG, "%s", summary);
        free(items);
        free(adv);
        free(fresh);
        free(text);
        return 1;
    }

    // Нові оголошення: спершу проаналізувати всі, потім надсилати — від найважливішого (more_urgent). Відомим запис
    // стає, лише коли Telegram підтвердив доставку (psirt_tg_done); поки сповіщення в дорозі — не аналізуємо його вдруге
    const bool tg_ok = telegram_configured();
    int new_n = 0;
    int notified = 0;
    int fortios_n = 0;   // нових оголошень про відстежувані продукти
    int fresh_n = 0;
    for (int i = n - 1; i >= 0; i--) {
        const PsItem &it = items[i];
        bool skip;
        {
            Guard g;
            skip = known_has(it.hash) || inflight_has(it.hash);
        }
        for (int k = 0; k < fresh_n && !skip; k++) {
            skip = items[fresh[k].idx].hash == it.hash;   // той самий номер двічі у стрічці
        }
        if (skip) {
            continue;
        }
        int ok = analyze(it, adv);
        if (!ok && it.csaf[0] && csaf_fail_inc(it.hash) < cfg::kPsirtCsafRetries) {
            continue;   // CSAF тимчасово недоступний — спробуємо наступного разу
        }
        csaf_fail_clear(it.hash);
        new_n++;
        const bool wanted = ps_wanted(set, it, *adv);
        ESP_LOGI(TAG, "Нове оголошення %s «%s»: %s", it.id, it.title,
                 !adv->mask ? "не відстежуваний продукт" : (wanted ? "сповіщення" : "не за фільтром"));
        if (wanted && !tg_ok) {
            ESP_LOGW(TAG, "Telegram не налаштовано — %s позначено відомим без сповіщення", it.id);
        }
        {
            Guard g;
            recent_add_all(it, *adv);   // «останні» — лише для показу (без повторів за id)
            rev_put(rev_make(it, *adv));
            if (!wanted || !tg_ok) {
                known_add(it.hash);
            }
        }
        if (adv->mask) {
            fortios_n++;
        }
        if (!wanted || !tg_ok) {
            continue;
        }
        new_add(fresh, &fresh_n, items, ps_new(it, i, *adv), *adv);
    }
    {
        Guard g;
        rev_save();   // до надсилання: після перезапуску доставлене не має здатися оновленим
    }
    // Перші kPsirtMaxNotifyPerCheck — повним текстом; решта (і те, на що не вистачило пам'яті) — зведенням
    bool queue_full = false;
    int ov_n = 0;   // зведення збирається на початку fresh, порядок той самий
    for (int k = 0; k < fresh_n; k++) {
        const PsNew x = fresh[k];
        if (!x.adv) {
            fresh[ov_n++] = x;
            continue;
        }
        if (!queue_full) {
            const PsItem &it = items[x.idx];
            build_text(it, *x.adv, false, text, cfg::kTgMsgSize);
            if (ps_enqueue(text, &it.hash, 1)) {
                notified++;
            } else {
                queue_full = true;   // решту нових — наступна перевірка
                ESP_LOGW(TAG, "Черга Telegram повна — %s і решту нових оголошень перевірю наступного разу", it.id);
            }
        }
        free(x.adv);
    }
    const int ov_queued = ov_n && !queue_full ? send_overflow(items, fresh, ov_n, text) : 0;
    {
        Guard g;
        if (new_n) {
            save_state();
        }
    }
    int upd_n = 0;
    const int upd_queued = queue_full || ov_queued < ov_n ? 0 : check_updates(items, n, set, adv, text, &upd_n);
    free(items);
    free(adv);
    free(fresh);
    free(text);
    const int queued = notified + ov_queued;
    if (queued) {
        snprintf(summary, size, "Вразливості: нових — %d, поставлено в чергу сповіщень: %d%s", new_n, queued,
                 queue_full || ov_queued < ov_n ? " (решта — наступного разу)" : "");
    } else if (queue_full) {
        snprintf(summary, size, "Вразливості: нових — %d, черга Telegram повна — сповіщення наступного разу", new_n);
    } else if (fortios_n) {
        snprintf(summary, size, "Вразливості: нових за вашими фільтрами немає (поза фільтром: %d)", fortios_n);
    } else {
        snprintf(summary, size, "Вразливості: нових для відстежуваних продуктів немає (нових вразливостей PSIRT: %d)",
                 new_n);
    }
    if (upd_n) {
        util_append(summary, size, "; оновлених — %d%s", upd_n, upd_queued < upd_n ? " (решта — наступного разу)" : "");
    }
    ESP_LOGI(TAG, "%s", summary);
    return 1;
}

void psirt_reset_history() { s_reset_req = true; }

#if CONFIG_FG_TEST_HOOKS
// ---------------------------------------------------------------------------
// Тестова пачка (/testburst N): N фіктивних сповіщень тим самим шляхом, що й справжня перевірка — перші
// kPsirtMaxNotifyPerCheck окремо, решта зведенням частинами. Колбек лише рахує і пише в журнал
// ---------------------------------------------------------------------------
static std::atomic<int> s_tb_done{0};
static int s_tb_n = 0;
static std::atomic<bool> s_tb_busy{false};

static void test_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered)
{
    (void)origin;
    (void)refs;
    const int done = s_tb_done += static_cast<int>(n);
    ESP_LOGI(TAG, "Тестова пачка: оброблено записів ще %u (усього %d з %d), доставлено: %s", (unsigned)n, done, s_tb_n,
             delivered ? "так" : "ні");
}

static void test_burst_task(void *)
{
    const int n = s_tb_n;
    PsItem *items = static_cast<PsItem *>(ps_alloc(n * sizeof(PsItem)));
    Advisory *adv = static_cast<Advisory *>(ps_alloc(sizeof(Advisory)));
    PsNew *fresh = static_cast<PsNew *>(ps_alloc(n * sizeof(PsNew)));
    char *text = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    if (items && adv && fresh && text) {
        static const char *const kWords[] = {"Improper", "neutralization", "of", "input", "in", "FortiOS", "SSL-VPN",
                                             "allows", "remote", "unauthenticated", "attacker", "to", "execute",
                                             "arbitrary", "code", "via", "crafted", "HTTP", "requests"};
        const int64_t now = time_now();
        for (int i = 0; i < n; i++) {
            PsItem &it = items[i];
            memset(&it, 0, sizeof(it));
            snprintf(it.id, sizeof(it.id), "FG-IR-99-%03d", i + 1);
            const size_t want = 90 + static_cast<size_t>(i % 30);   // назви 90–119 символів, як у справжніх
            for (int w = i; strlen(it.title) < want; w++) {
                util_append(it.title, sizeof(it.title), "%s%s", it.title[0] ? " " : "", kWords[w % 19]);
            }
            it.title[want] = '\0';
            snprintf(it.link, sizeof(it.link), "%s%s", kArticlePrefix, it.id);
            it.ts = now;
            it.rev = now;
            it.cvss10 = 40 + (i * 7) % 60;
            it.hash = util_fnv1a(it.id) ^ 0x7e57u;
        }
        const int single = n < cfg::kPsirtMaxNotifyPerCheck ? n : cfg::kPsirtMaxNotifyPerCheck;
        int queued = 0;
        for (int i = 0; i < single; i++) {
            memset(adv, 0, sizeof(*adv));
            adv->mask = product_bit(kFortiOS);
            adv->cvss10 = items[i].cvss10;
            snprintf(adv->cves, sizeof(adv->cves), "CVE-2099-%05d", 10000 + i);
            snprintf(adv->impact, sizeof(adv->impact), "Execute unauthorized code or commands");
            snprintf(adv->affected, sizeof(adv->affected), "• FortiOS 7.4.0 — 7.4.8\n• FortiOS 7.2 all versions\n");
            snprintf(adv->fixed, sizeof(adv->fixed), "• FortiOS 7.4.9 або новіша\n");
            build_text(items[i], *adv, true, text, cfg::kTgMsgSize, false);
            if (ps_enqueue(text, &items[i].hash, 1, kTgOrigTest)) {
                queued++;
            }
        }
        if (n > single) {
            for (int i = single; i < n; i++) {
                PsNew &x = fresh[i - single];
                x = {};
                x.idx = i;
                x.cvss10 = static_cast<int16_t>(items[i].cvss10);
                x.mask = product_bit(kFortiOS);
            }
            queued += send_overflow(items, fresh, n - single, text, kTgOrigTest);
        }
        ESP_LOGI(TAG, "Тестова пачка: %d записів, поставлено в чергу %d", n, queued);
    }
    free(items);
    free(adv);
    free(fresh);
    free(text);
    s_tb_busy = false;
    vTaskDelete(nullptr);
}

// Забути n найновіших відомих оголошень (останні в ps_known): наступна перевірка вважатиме їх новими — справжній
// шлях сповіщення (для перевірки «щонайменше один раз»). Повертає, скільки забуто
int psirt_test_forget(int n)
{
    Guard g;
    if (n < 1) {
        return 0;
    }
    const uint32_t k = static_cast<uint32_t>(n) < s_known_n ? static_cast<uint32_t>(n) : s_known_n;
    s_known_n -= k;
    storage_set_blob("ps_known", s_known, s_known_n * sizeof(uint32_t));
    ESP_LOGW(TAG, "Тест: забуто %u відомих оголошень", (unsigned)k);
    return static_cast<int>(k);
}

// Дата перегляду n оголошень про відстежувані продукти — на добу раніше (спершу найновіші перегляди)
int psirt_test_rev(int n)
{
    Guard g;
    int done = 0;
    bool used[cfg::kPsirtMaxItems] = {};
    while (done < n) {
        int best = -1;
        for (size_t i = 0; i < s_rev_n; i++) {
            if (!used[i] && (s_rev[i].flags & kRevOurs) && known_has(s_rev[i].hash) &&
                (best < 0 || s_rev[i].rev > s_rev[best].rev)) {
                best = static_cast<int>(i);
            }
        }
        if (best < 0) {
            break;
        }
        used[best] = true;
        s_rev[best].rev -= 86400;
        s_rev_dirty = true;
        done++;
    }
    rev_save();
    ESP_LOGW(TAG, "Тест: змінено дату перегляду %d оголошень", done);
    return done;
}

bool psirt_test_burst(int n)
{
    if (n < 1 || n > static_cast<int>(cfg::kPsirtMaxItems) || s_tb_busy.exchange(true)) {
        return false;
    }
    s_tb_n = n;
    s_tb_done = 0;
    if (xTaskCreate(test_burst_task, "fgtest", 8192, nullptr, 3, nullptr) != pdPASS) {
        s_tb_busy = false;
        return false;
    }
    return true;
}
#endif

bool psirt_request_test(int prod)
{
    if (prod < 0 || prod >= kProductCount) {
        return false;
    }
    {
        Guard g;
        if (!s_recent_n[prod]) {
            return false;
        }
    }
    s_test_req = prod;
    return true;
}

// Найновіше оголошення продукту зі списку «останніх» — у Telegram у форматі сповіщення
void psirt_poll_test()
{
    int prod = s_test_req.exchange(-1);
    if (prod < 0 || prod >= kProductCount) {
        return;
    }
    Recent r;
    {
        Guard g;
        if (!s_recent_n[prod]) {
            return;
        }
        r = s_recent[prod][0];
    }
    ESP_LOGI(TAG, "Тестове надсилання %s: %s", kProducts[prod].name, r.id);
    hw_load();
    PsItem *items = static_cast<PsItem *>(ps_alloc(cfg::kPsirtMaxItems * sizeof(PsItem)));
    Advisory *adv = static_cast<Advisory *>(ps_alloc(sizeof(Advisory)));
    char *text = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    if (!items || !adv || !text) {
        free(items);
        free(adv);
        free(text);
        return;
    }
    char err[96] = "";
    int n = fetch_feed(items, cfg::kPsirtMaxItems, err, sizeof(err));
    int idx = -1;
    for (int i = 0; i < n; i++) {
        if (!strcmp(items[i].id, r.id)) {
            idx = i;
            break;
        }
    }
    if (idx >= 0) {
        analyze(items[idx], adv);
        build_text(items[idx], *adv, true, text, cfg::kTgMsgSize);
    } else {
        // Оголошення вже випало зі стрічки: CSAF — за посиланням зі сторінки статті
        CsafLinkScan *cl = static_cast<CsafLinkScan *>(ps_alloc(sizeof(CsafLinkScan)));
        if (cl) {
            memset(cl, 0, sizeof(*cl));
            char url[96];
            snprintf(url, sizeof(url), "%s%s", kArticlePrefix, r.id);
            https_get(url, csaf_link_chunk, cl);
        }
        if (cl && cl->url[0]) {
            idx = 0;
            PsItem *it = &items[0];
            memset(it, 0, sizeof(*it));
            util_copy(it->id, sizeof(it->id), r.id);
            util_copy(it->title, sizeof(it->title), r.title);
            snprintf(it->link, sizeof(it->link), "%s%s", kArticlePrefix, r.id);
            util_copy(it->csaf, sizeof(it->csaf), cl->url);
            it->ts = r.ts;
            it->cvss10 = r.cvss10;
            it->exploited = r.exploited;
            analyze(*it, adv);
            build_text(*it, *adv, true, text, cfg::kTgMsgSize);
        }
        free(cl);
    }
    if (idx < 0) {
        // Ні у стрічці, ні CSAF — з того, що збережено
        PsItem *it = &items[0];
        memset(it, 0, sizeof(*it));
        util_copy(it->id, sizeof(it->id), r.id);
        util_copy(it->title, sizeof(it->title), r.title);
        snprintf(it->link, sizeof(it->link), "%s%s", kArticlePrefix, r.id);
        it->ts = r.ts;
        it->cvss10 = r.cvss10;
        it->exploited = r.exploited;
        memset(adv, 0, sizeof(*adv));
        adv->cvss10 = -1;
        adv->mask = static_cast<uint16_t>(1u << prod);
        util_copy(adv->cves, sizeof(adv->cves), r.cve);
        build_text(*it, *adv, true, text, cfg::kTgMsgSize);
    }
    TgSendOpts o;
    o.html = text;
    telegram_send_ex(o);
    free(items);
    free(adv);
    free(text);
}

// ---------------------------------------------------------------------------
// Тексти і JSON
// ---------------------------------------------------------------------------
void psirt_recent_text(int prod, char *buf, size_t size)
{
    if (prod < 0 || prod >= kProductCount) {
        prod = kFortiOS;
    }
    Guard g;
    snprintf(buf, size, "🛡 <b>Останні вразливості %s (FortiGuard PSIRT)</b>\n\n", kProducts[prod].name);
    if (!prod_on(s_set, prod)) {
        util_append(buf, size, "Сповіщення про вразливості %s вимкнено у веб-інтерфейсі.\n\n", kProducts[prod].name);
    }
    if (!s_recent_n[prod]) {
        if (s_rseeded[prod] && s_seeded) {
            util_append(buf, size, "Вразливостей %s серед останніх немає.", kProducts[prod].name);
        } else {
            util_append(buf, size, "Стрічку PSIRT ще не завантажено.");
        }
        return;
    }
    for (size_t i = 0; i < s_recent_n[prod]; i++) {
        const Recent &r = s_recent[prod][i];
        char date[24];
        char t[240];
        util_fmt_datetime(r.ts, date, sizeof(date));
        util_html_escape(t, sizeof(t), r.title);
        util_append(buf, size, "%s <a href=\"%s%s\">%s</a>%s", sev_emoji(r.cvss10, r.sev), kArticlePrefix, r.id, r.id,
                    rec_exploited(r) ? " 🔥" : "");
        if (r.cvss10 >= 0) {
            util_append(buf, size, " · CVSS %d.%d", r.cvss10 / 10, r.cvss10 % 10);
        } else if (r.sev >= 1 && r.sev <= 4) {
            util_append(buf, size, " · %s", kSevName[r.sev]);
        }
        util_append(buf, size, " · %s\n%s%s%s\n\n", date, t, r.cve[0] ? "\n" : "", r.cve);
    }
}

bool psirt_json(char *buf, size_t size)
{
    Guard g;
    char last[24];
    char ok[24];
    char err[200];
    util_fmt_datetime(s_last_check_ts, last, sizeof(last));
    util_fmt_datetime(s_last_ok_ts, ok, sizeof(ok));
    util_json_escape(err, sizeof(err), s_last_err);
    // Вмикачі продуктів — під тими ж іменами, що й поля форми ("enabled" для FortiOS, далі fsw, fct, …)
    int w = snprintf(buf, size, "{");
    for (int p = 0; p < kProductCount && w > 0 && static_cast<size_t>(w) < size; p++) {
        w += snprintf(buf + w, size - w, "\"%s\":%s,", kProducts[p].web_ps, prod_on(s_set, p) ? "true" : "false");
    }
    if (w < 0 || static_cast<size_t>(w) >= size) {
        return false;
    }
    w += snprintf(buf + w, size - w, "\"interval\":%u,\"min_cvss\":%u,\"last_check\":\"%s\",\"last_ok\":\"%s\","
                     "\"err\":\"%s\",\"known\":%u,\"items\":%d,\"seeded\":%s,\"feed\":\"%s\"",
                     (unsigned)s_set.interval_min, (unsigned)s_set.min_cvss10, last, ok, err, (unsigned)s_known_n, s_feed_items, s_seeded ? "true" : "false",
                     cfg::kPsirtFeedUrl);
    if (w < 0 || static_cast<size_t>(w) >= size) {
        return false;
    }
    size_t o = static_cast<size_t>(w);
    for (int p = 0; p < kProductCount; p++) {
        w = snprintf(buf + o, size - o, "%s,\"%s\":[", p ? "]" : "", kProducts[p].recent_json);
        if (w < 0 || o + static_cast<size_t>(w) >= size) {
            return false;
        }
        o += static_cast<size_t>(w);
        for (size_t i = 0; i < s_recent_n[p]; i++) {
            const Recent &r = s_recent[p][i];
            char date[24];
            char t[400];
            util_fmt_datetime(r.ts, date, sizeof(date));
            util_json_escape(t, sizeof(t), r.title);
            w = snprintf(buf + o, size - o,
                         "%s{\"id\":\"%s\",\"t\":\"%s\",\"cve\":\"%s\",\"cvss\":%d,\"sev\":%d,\"ex\":%s,\"d\":\"%s\","
                         "\"url\":\"%s%s\"}",
                         i ? "," : "", r.id, t, r.cve, r.cvss10, r.sev <= 4 ? r.sev : 0, rec_exploited(r) ? "true" : "false", date,
                         kArticlePrefix, r.id);
            if (w < 0 || o + static_cast<size_t>(w) >= size) {
                return false;
            }
            o += static_cast<size_t>(w);
        }
    }
    if (o + 3 >= size) {
        return false;
    }
    snprintf(buf + o, size - o, "]}");
    return true;
}

static void report_load();
static void rep_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered);
static void kev_sent_load();
static void kev_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered);

void psirt_init()
{
    s_mtx = xSemaphoreCreateMutex();
    configASSERT(s_mtx);
    telegram_set_done_cb(kTgOrigPsirt, psirt_tg_done);
    telegram_set_done_cb(kTgOrigPsirtUpd, rev_tg_done);
    telegram_set_done_cb(kTgOrigReport, rep_tg_done);
    telegram_set_done_cb(kTgOrigKev, kev_tg_done);
#if CONFIG_FG_TEST_HOOKS
    telegram_set_done_cb(kTgOrigTest, test_tg_done);
#endif
    kev_init();
    kev_sent_load();
    report_load();
    s_known = static_cast<uint32_t *>(ps_alloc(cfg::kPsirtKnownMax * sizeof(uint32_t)));
    configASSERT(s_known);
    s_hw = static_cast<HwVers *>(ps_alloc(sizeof(HwVers)));
    configASSERT(s_hw);
    memset(s_hw, 0, sizeof(*s_hw));
    uint32_t v = 0;
    s_set.notify = products_load_notify("ps_notify", true);
    s_set.min_cvss10 = (storage_get_u32("ps_min", &v) == ESP_OK && v <= 100) ? static_cast<uint8_t>(v) : 0;
    s_set.interval_min = (storage_get_u32("ps_int", &v) == ESP_OK && v >= cfg::kFosIntervalMinMin &&
                          v <= cfg::kFosIntervalMaxMin)
                             ? v
                             : cfg::kPsirtIntervalDefaultMin;
    s_seeded = storage_get_u32("ps_seed", &v) == ESP_OK && v;
    storage_erase("ps_mcache");   // попередні підрахунки для /cvestatus — більше не використовуються
    storage_erase("ps_totals");
    size_t len = cfg::kPsirtKnownMax * sizeof(uint32_t);
    if (storage_get_blob("ps_known", s_known, &len) == ESP_OK) {
        s_known_n = static_cast<uint32_t>(len / sizeof(uint32_t));
    }
    if (!s_known_n) {
        s_seeded = false;
    }
    s_rev = static_cast<RevRec *>(ps_alloc(cfg::kPsirtMaxItems * sizeof(RevRec)));
    s_rev_fly = static_cast<RevRec *>(ps_alloc(cfg::kPsirtMaxItems * sizeof(RevRec)));
    configASSERT(s_rev && s_rev_fly);
    s_rev_n = 0;
    s_rev_fly_n = 0;
    len = cfg::kPsirtMaxItems * sizeof(RevRec);
    s_rev_ready = storage_get_blob("ps_rev", s_rev, &len) == ESP_OK && len % sizeof(RevRec) == 0;
    s_rev_ready = s_rev_ready && s_seeded;   // відомих оголошень немає — і стан заповнити заново
    if (s_rev_ready) {
        s_rev_n = len / sizeof(RevRec);
    }
    for (int p = 0; p < kProductCount; p++) {
        s_rseeded[p] = s_seeded && storage_get_u32(kProducts[p].nvs_recent_seed, &v) == ESP_OK && v;
        len = sizeof(s_recent[p]);
        if (storage_get_blob(kProducts[p].nvs_recent, s_recent[p], &len) == ESP_OK && len % sizeof(Recent) == 0) {
            s_recent_n[p] = len / sizeof(Recent);
        }
        for (size_t i = 0; i < s_recent_n[p]; i++) {
            const Recent &r = s_recent[p][i];
            char d[16];
            util_fmt_date(r.ts, d, sizeof(d));
            ESP_LOGI(TAG, "Останні %s: %s %s CVSS %d рівень %u %s «%.60s»", kProducts[p].name, r.id, d, r.cvss10, r.sev, r.cve,
                     r.title);
        }
    }
    ESP_LOGI(TAG, "Вразливості: маска продуктів 0x%03x, відомих оголошень %u", s_set.notify, (unsigned)s_known_n);
}

// ===========================================================================
// Загальний звіт вразливостей за версіями обладнання. Дані — список fortiguard.fortinet.com/psirt?product=X&version=V
// (FortiGuard сам відбирає оголошення, що зачіпають версію): номер, назва, CVE, рівень. Повна версія звіту — спершу
// Critical та High (+ рекомендована версія — найновіша в гілці), потім Medium та Low. Коротка — «Потребує оновлення»: ті
// самі блоки без рядків вразливостей. Плановий звіт складається з увімкнених версій; за запитом — і кожна частина окремо.
// ===========================================================================
static_assert(sizeof(ReportSettings::ver[0]) == cfg::kRepVerLen, "kRepVerLen");

static ReportSettings s_rep;                 // під Guard
static uint32_t s_rep_clear = cfg::kRepClearDefaultMin;   // автоочищення звіту, хв (NVS "rep_clr"; 0 — вимкнено), під Guard
static uint32_t s_rep_clear_min = cfg::kRepClearDefaultMin;   // останній заданий час — для поля, коли вимкнено (NVS "rep_clm"), під Guard
static uint8_t s_rep_parts = kRepPartAll;    // ввімкнені версії звіту (NVS "rep_parts"), під Guard
static uint32_t s_rep_last_key = 0;          // період останнього планового звіту (NVS "rep_key")
static int64_t s_rep_last_ts = 0;            // коли надіслано останній звіт (NVS "rep_ts")
static std::atomic<bool> s_rep_busy{false};   // звіт, запит версії або звірка з CISA KEV: кеш s_rcache — без м'ютекса, FortiGuard — по черзі
static std::atomic<bool> s_ver_busy{false};   // зайнято саме запитом версії або звіркою
static int64_t s_rep_retry_ms = 0;
static char s_rep_chat[24];
static RepKind s_rep_kind = kRepFull;
static bool s_rep_sched = false;
// Доставка звіту (під Guard): частини — окремі повідомлення черги з refs = {номер звіту}. rep_ts / rep_key
// зберігаються лише тоді, коли Telegram підтвердив усі частини (rep_tg_done)
struct RepDelivery {
    uint32_t seq;      // номер поточного звіту
    int parts;         // поставлено в чергу
    int done;          // оброблено (доставлено або остаточна помилка)
    int ok;            // з них доставлено
    bool built;        // формування завершено — частин більше не буде
    bool build_ok;     // дані отримано (rep_build повернув true)
    bool enq_fail;     // частину не вдалося поставити в чергу
    bool await;        // чекаємо підтвердження
    bool sched;        // плановий
};
static RepDelivery s_rd;

// FwProduct для рекомендації версії (FortiClient — перша вибрана платформа)
static int rep_fw_prod(int p, uint8_t plat)
{
    for (int i = 0; kProducts[p].nplat > 1 && i < kProducts[p].nplat; i++) {
        if (plat & (1u << i)) {
            return kProducts[p].first + i;
        }
    }
    return kProducts[p].first;
}

// "7.4.8, 7.2.11" -> версії; повертає кількість (0 — порожньо), -1 — помилка формату
static int rep_split(const char *in, char out[][16], int max)
{
    int n = 0;
    const char *p = in;
    while (*p) {
        while (*p == ' ' || *p == ',' || *p == ';') {
            p++;
        }
        if (!*p) {
            break;
        }
        size_t l = strcspn(p, " ,;");
        int a, b, c;
        char tail;
        char tok[16];
        if (l >= sizeof(tok) || n >= max) {
            return -1;
        }
        memcpy(tok, p, l);
        tok[l] = '\0';
        if (sscanf(tok, "%d.%d.%d%c", &a, &b, &c, &tail) != 3 || a < 0 || b < 0 || c < 0) {
            return -1;
        }
        util_copy(out[n++], 16, tok);
        p += l;
    }
    return n;
}

static int ver_cmp3(const char *x, const char *y)
{
    int a[3] = {}, b[3] = {};
    sscanf(x, "%d.%d.%d", &a[0], &a[1], &a[2]);
    sscanf(y, "%d.%d.%d", &b[0], &b[1], &b[2]);
    for (int i = 0; i < 3; i++) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

// Усі оголошення, що зачіпають версію (з усіх сторінок і платформ, без повторів). -1 — не вдалося завантажити;
// partial — частину сторінок отримати не вдалося
static int rep_collect(int p, uint8_t plat, const char *ver, ListScan *s, Recent *all, int max, bool *partial)
{
    int n = 0;
    bool any_ok = false;
    *partial = false;
    for (int k = 0; k < 4 && kProducts[p].fgd[k]; k++) {
        if (p == kFortiClient && !(plat & (1u << k))) {
            continue;
        }
        for (int page = 1; page <= cfg::kRepMaxPages && n < max; page++) {
            memset(s, 0, offsetof(ListScan, own));
            s->out = all + n;   // рядки сторінки — одразу у хвіст all
            s->max = max - n;
            char url[192];
            char err[96] = "";
            snprintf(url, sizeof(url), "%s%s&version=%s&page=%d", cfg::kPsirtListUrl, kProducts[p].fgd[k], ver, page);
            // fortiguard.fortinet.com відповідає 429 на часті запити — пауза між сторінками і повтор
            int st = -1;
            for (int attempt = 0; attempt < 3; attempt++) {
                vTaskDelay(pdMS_TO_TICKS(attempt ? cfg::kRepRetry429Ms : cfg::kRepPageDelayMs));
                memset(s, 0, offsetof(ListScan, own));
                s->out = all + n;
                s->max = max - n;
                st = https_get(url, list_chunk, s, err, sizeof(err));
                if (st == 200 || (st != 429 && st > 0)) {
                    break;
                }
            }
            health_task_beat(kTaskReport);
            if (st != 200) {
                ESP_LOGW(TAG, "Звіт: %s %s, сторінка %d: HTTP %d %s", kProducts[p].fgd[k], ver, page, st, err);
                list_health(kProducts[p].fgd[k], st, err, s);
                *partial = true;
                break;
            }
            if (s->len && s->n < s->max) {
                list_row(s, s->buf);   // останній рядок сторінки
            }
            if (!s->n && !s->none) {   // не список: «вразливостей немає» чи «це вся решта» було б неправдою
                list_health(kProducts[p].fgd[k], st, err, s);
                *partial = true;
                break;
            }
            any_ok = true;
            if (page == 1) {   // решта сторінок — лише про збої
                list_health(kProducts[p].fgd[k], st, err, s);
            }
            // Прибрати повтори (той самий FG-IR на іншій платформі чи сторінці)
            int added = 0;
            for (int i = 0; i < s->n; i++) {
                Recent &r = all[n + i];
                bool dup = false;
                for (int j = 0; j < n + added && !dup; j++) {
                    dup = !strcmp(all[j].id, r.id);
                }
                if (!dup) {
                    if (n + added != n + i) {
                        all[n + added] = r;
                    }
                    added++;
                }
            }
            n += added;
            if (s->n < 15 || !added) {
                break;   // остання сторінка
            }
        }
    }
    return any_ok ? n : -1;
}

// Кеш зібраних оголошень (задача звіту, запиту версії або звірка з CISA KEV — одночасно одна, без м'ютекса). Неповні й невдалі дані
// (partial, n < 0) дійсні лише в межах того самого звіту (run): друга половина повного звіту не завантажує їх знову
struct RepCache {
    int p;
    uint8_t plat;
    char ver[16];
    int n;
    bool partial;
    uint32_t run;
    int64_t at_ms;
    Recent *items;   // PSRAM, n записів; nullptr — вільно
};
static RepCache s_rcache[kProductCount * cfg::kRepMaxVersions];
static uint32_t s_rep_run = 0;   // номер звіту чи запиту, що виконується

static bool rep_cache_key(const RepCache &c, int p, uint8_t plat, const char *ver)
{
    return c.items && c.p == p && c.plat == plat && !strcmp(c.ver, ver);
}

static int rep_collect_cached(int p, uint8_t plat, const char *ver, ListScan *s, Recent *all, int max, bool *partial)
{
    const int64_t now = esp_timer_get_time() / 1000;
    for (RepCache &c : s_rcache) {
        const bool fresh = c.n >= 0 && !c.partial && now - c.at_ms < cfg::kRepCacheMs;
        if (rep_cache_key(c, p, plat, ver) && (fresh || c.run == s_rep_run)) {
            const int n = c.n < max ? c.n : max;
            if (n > 0) {
                memcpy(all, c.items, n * sizeof(Recent));
            }
            c.run = s_rep_run;   // не застаріє до кінця цього звіту
            *partial = c.partial;
            ESP_LOGI(TAG, "Звіт: %s %s — з кешу (%d)", kProducts[p].name, ver, n);
            return n;
        }
    }
    const int n = rep_collect(p, plat, ver, s, all, max, partial);
    // Слот: той самий ключ, вільний або найстаріший не з цього звіту
    RepCache *slot = nullptr;
    for (RepCache &c : s_rcache) {
        if (rep_cache_key(c, p, plat, ver)) {
            slot = &c;
            break;
        }
        const bool used = c.items != nullptr;
        if (used && c.run == s_rep_run) {
            continue;
        }
        if (!slot || (slot->items && (!used || c.at_ms < slot->at_ms))) {
            slot = &c;
        }
    }
    if (!slot) {
        return n;
    }
    free(slot->items);
    slot->items = static_cast<Recent *>(ps_alloc((n > 0 ? n : 1) * sizeof(Recent)));   // «немає оголошень» і збій — теж запис
    if (!slot->items) {
        return n;
    }
    if (n > 0) {
        memcpy(slot->items, all, n * sizeof(Recent));
    }
    slot->p = p;
    slot->plat = plat;
    util_copy(slot->ver, sizeof(slot->ver), ver);
    slot->n = n;
    slot->partial = *partial;
    slot->run = s_rep_run;
    slot->at_ms = now;
    return n;
}

static void rep_send(const char *text, uint8_t kb = 0)
{
    // Звіт формується лише з паролем звіту (rep_start); видалиться через час із вкладки «Звіт». Повна черга — чекати місця
    uint32_t seq;
    {
        Guard g;
        seq = s_rd.seq;
        s_rd.parts++;   // до постановки: колбек може спрацювати раніше, ніж ми повернемося
    }
    TgSendOpts o;
    o.chat = s_rep_chat[0] ? s_rep_chat : nullptr;
    o.targets = kTgAll;
    o.html = text;
    o.kb = kb;
    {
        Guard g;
        o.temp = s_rep_clear * 60;
    }
    o.wait_ms = cfg::kTgEnqueueWaitMs;
    o.origin = kTgOrigReport;
    o.refs = &seq;
    o.nrefs = 1;
    if (!telegram_send_ex(o)) {
        Guard g;
        s_rd.parts--;
        s_rd.enq_fail = true;
        ESP_LOGW(TAG, "Звіт: частину не поставлено в чергу Telegram");
    }
}

// Дописати блок у повідомлення; не вміщується (байти kTgMsgSize або видимі символи kTgVisibleMax) — надіслати
// накопичене і почати нове
static void rep_add(char *msg, const char *block)
{
    if (msg[0] && (strlen(msg) + strlen(block) + 1 >= cfg::kTgMsgSize ||
                   util_tg_visible_len(msg) + util_tg_visible_len(block) > cfg::kTgVisibleMax)) {
        rep_send(msg);
        msg[0] = '\0';
    }
    util_append(msg, cfg::kTgMsgSize, "%s", block);
}

// Вразливості однієї версії — для звіту і відповіді на «FortiOS 6.0.12»
struct RepVer {
    int p;
    uint8_t plat;
    const char *name;   // у заголовку: "FortiOS", "FortiClient (macOS)"
    const char *ver;
    const Recent *all;
    int n;
    bool partial;
};

// Блок версії: лічильники, вразливості рівнів hi…lo (4 — Critical … 1 — Low), «… і ще N», advice — порада оновитися.
// brief (короткий звіт) — той самий блок без рядків вразливостей; *brief = true, якщо версію слід показати: є порада
// оновитися, гілка застаріла або дані неповні. Повертає, скільки не вмістилося
static int rep_block(char *blk, const RepVer &r, int hi, int lo, bool advice, bool *brief = nullptr)
{
    int cnt[5] = {};
    for (int i = 0; i < r.n; i++) {
        cnt[r.all[i].sev <= 4 ? r.all[i].sev : 0]++;
    }
    snprintf(blk, cfg::kTgMsgSize, "\n<b>%s %s</b>\nВразливостей: %d (🔴 %d · 🟠 %d · 🟡 %d · 🟢 %d)\n", r.name, r.ver, r.n,
             cnt[4], cnt[3], cnt[2], cnt[1]);
    // Скільки з них 🔥: у частинах звіту — лише рівні цієї частини, у короткому — усі разом; немає — без рядка
    int fire = 0;
    for (int i = 0; i < r.n; i++) {
        fire += (brief || (r.all[i].sev <= hi && r.all[i].sev >= lo)) && rec_exploited_lock(r.all[i]);
    }
    if (fire) {
        util_append(blk, cfg::kTgMsgSize, "🔥 Використовують у реальних атаках: %d\n", fire);
    }
    if (r.partial) {
        util_append(blk, cfg::kTgMsgSize, "⚠️ <i>Частину даних отримати не вдалося — перелік може бути неповним</i>\n");
    }
    bool attention = r.partial;
    int found = 0, hidden = 0;
    // Блок версії — не більше kTgVisibleMax − 300 видимих символів (запас на рекомендацію й «… і ще N»)
    size_t blk_vis = util_tg_visible_len(blk);
    for (int want = hi; want >= lo; want--) {
        found += cnt[want];
        for (int i = 0; i < r.n && !brief; i++) {
            const Recent &a = r.all[i];
            if (a.sev != want) {
                continue;
            }
            char t[sizeof(a.title) * 2];
            util_html_escape(t, sizeof(t), a.title);
            char line[420];
            snprintf(line, sizeof(line), "%s <a href=\"%s%s\">%s</a>%s %s%s%s\n",
                     want == 4 ? "🔴" : want == 3 ? "🟠" : want == 2 ? "🟡" : "🟢", kArticlePrefix, a.id, a.id,
                     rec_exploited_lock(a) ? " 🔥" : "", t,
                     a.cve[0] ? " · " : "", a.cve);
            const size_t lv = util_tg_visible_len(line);
            if (strlen(blk) + strlen(line) + 400 < cfg::kTgMsgSize && blk_vis + lv <= cfg::kTgVisibleMax - 300) {
                util_append(blk, cfg::kTgMsgSize, "%s", line);
                blk_vis += lv;
            } else {
                hidden++;
            }
        }
    }
    if (hidden) {
        // FortiClient — список вибраної платформи (першої з кількох)
        util_append(blk, cfg::kTgMsgSize, "… і ще %d — <a href=\"%s%s&amp;version=%s\">повний список</a>\n", hidden,
                    cfg::kPsirtListUrl, kProducts[r.p].fgd[rep_fw_prod(r.p, r.plat) - kProducts[r.p].first], r.ver);
    }
    if (!found) {
        util_append(blk, cfg::kTgMsgSize, "✅ %s відсутні\n", lo >= 3 ? "Critical та High" : "Medium та Low");
    }
    if (advice) {
        int maj = 0, mn = 0;
        sscanf(r.ver, "%d.%d", &maj, &mn);
        char nv[24], note[200];
        if (fortios_branch_newest(rep_fw_prod(r.p, r.plat), maj, mn, nv, sizeof(nv), note, sizeof(note))) {
            if (!nv[0]) {
                // найновішої версії гілки плата не знає — лише про кінець підтримки
            } else if (ver_cmp3(nv, r.ver) > 0) {
                attention = true;
                util_append(blk, cfg::kTgMsgSize, "⬆️ Рекомендовано оновитися до <b>%s %s</b> (найновіша в гілці %d.%d)\n",
                            r.name, nv, maj, mn);
            } else {
                util_append(blk, cfg::kTgMsgSize, "✅ Це найновіша версія гілки %d.%d\n", maj, mn);
            }
            if (!strncmp(note, "гілка застаріла", strlen("гілка застаріла"))) {
                attention = true;
                util_append(blk, cfg::kTgMsgSize, "⚠️ %s — варто перейти на новішу гілку\n", note);
            }
        }
    }
    if (brief) {
        *brief = attention;
    }
    return hidden;
}

// true — хоча б одну версію вдалося перевірити (або версій не задано)
static bool rep_build(RepKind kind, bool sched)
{
    ReportSettings rs;
    report_get_settings(&rs);
    FosSettings fs;
    fortios_get_settings(&fs);
    const uint8_t plat = (fs.fct_plat & kFctPlatAll) ? (fs.fct_plat & kFctPlatAll) : kFctPlatAll;
    bool any_ver = false;
    for (int p = 0; p < kProductCount; p++) {
        any_ver = any_ver || rs.ver[p][0];
    }
    if (!any_ver) {
        if (!sched) {
            rep_send("📊 <b>Звіт вразливостей</b>\nВерсії вашого обладнання не задано — вкажіть їх у веб-інтерфейсі "
                     "(«Звіт» → «Звіт вразливостей»).");
        }
        return true;
    }
    int minor_total = 0;   // Medium і Low у всіх версіях — для кнопки під звітом
    ListScan *s = static_cast<ListScan *>(ps_alloc(sizeof(ListScan)));
    Recent *all = static_cast<Recent *>(ps_alloc(cfg::kRepMaxItems * sizeof(Recent)));
    char *msg = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    char *blk = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    if (!s || !all || !msg || !blk) {
        free(s);
        free(all);
        free(msg);
        free(blk);
        return false;
    }
    static const char *const kFreqName[] = {"на запит", "щоденний", "щотижневий", "щомісячний"};
    char today[16];
    util_fmt_date(time_now(), today, sizeof(today));
    bool ok_any = false, ok_all = true;
    uint8_t on;
    {
        Guard g;
        on = s_rep_parts;
    }
    const bool full = kind == kRepFull && (!sched || (on & kRepPartFull));   // за запитом — завжди
    // Critical/High, Medium/Low, короткий
    bool part[3] = {full || kind == kRepHigh, full || kind == kRepLow,
                    kind == kRepUpdate || (kind == kRepFull && (on & kRepPartBrief))};
    for (int h = 0; h < 3; h++) {
        if (!part[h]) {
            continue;
        }
        const bool minor = h == 1;
        const bool brief = h == 2;
        bool brief_any = false;   // у короткому звіті є що показати
        if (brief) {
            snprintf(msg, cfg::kTgMsgSize, "<b>Потребує оновлення</b>\n");
        } else if (minor) {
            snprintf(msg, cfg::kTgMsgSize, "📋 <b>Вразливості Medium та Low</b> · %s\n", today);
        } else {
            snprintf(msg, cfg::kTgMsgSize,
                     "📊 <b>Загальний звіт вразливостей</b> · %s · %s\n"
                     "<i>Вразливості FortiGuard PSIRT, що зачіпають версії вашого обладнання</i>\n",
                     kFreqName[sched ? rs.freq : 0], today);
        }
        for (int p = 0; p < kProductCount; p++) {
            char vers[cfg::kRepMaxVersions][16];
            int nv = rep_split(rs.ver[p], vers, cfg::kRepMaxVersions);
            for (int v = 0; v < nv; v++) {
                // Друга половина і короткий звіт беруть дані з кешу, а кожна частина може хвилину чекати місця в черзі
                health_task_beat(kTaskReport);
                bool partial = false;
                int n = rep_collect_cached(p, plat, vers[v], s, all, cfg::kRepMaxItems, &partial);
                ok_all = ok_all && n >= 0 && !partial;
                if (n < 0) {
                    snprintf(blk, cfg::kTgMsgSize, "\n<b>%s %s</b>\n❌ Не вдалося отримати дані з fortiguard.fortinet.com\n",
                             kProducts[p].name, vers[v]);
                    rep_add(msg, blk);
                    brief_any = true;
                    continue;
                }
                ok_any = true;
                const RepVer rv = {p, plat, kProducts[p].name, vers[v], all, n, partial};
                if (brief) {
                    bool show = false;
                    rep_block(blk, rv, 4, 3, true, &show);
                    if (show) {
                        rep_add(msg, blk);
                        brief_any = true;
                    }
                    continue;
                }
                rep_block(blk, rv, minor ? 2 : 4, minor ? 1 : 3, !minor);
                for (int i = 0; i < n && !minor; i++) {
                    minor_total += all[i].sev == 1 || all[i].sev == 2;
                }
                rep_add(msg, blk);
            }
        }
        if (h == 0 && kind == kRepFull && !minor_total && ok_all) {
            rep_add(msg, "\n✅ Medium та Low відсутні\n");
            part[1] = false;
        }
        if (brief && !brief_any) {
            snprintf(msg, cfg::kTgMsgSize, "✅ Рекомендацій щодо оновлення немає");
        }
        // Під звітом Critical/High — кнопка «Report (Medium/Low)», якщо такі оголошення є
        rep_send(msg, kind == kRepHigh && minor_total ? kTgKbReportLow : 0);
    }
    free(s);
    free(all);
    free(msg);
    free(blk);
    return ok_any;
}

// Час планового звіту в поточному (off = 0) або наступному (off = 1) періоді
static time_t rep_target(const ReportSettings &r, time_t now, int off)
{
    struct tm tm;
    localtime_r(&now, &tm);
    struct tm d = tm;
    d.tm_hour = r.hour;
    d.tm_min = r.minute;
    d.tm_sec = 0;
    d.tm_isdst = -1;
    if (r.freq == kRepWeekly) {
        d.tm_mday += -((tm.tm_wday + 6) % 7) + (r.wday - 1) + 7 * off;   // тиждень — з понеділка
    } else if (r.freq == kRepMonthly) {
        d.tm_mon += off;
        d.tm_mday = 1;
        mktime(&d);   // нормалізувати місяць і рік
        static const int kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        const int y = d.tm_year + 1900;
        const int dim = kDays[d.tm_mon] + (d.tm_mon == 1 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0));
        d.tm_mday = r.mday < dim ? r.mday : dim;
        d.tm_hour = r.hour;
        d.tm_min = r.minute;
        d.tm_sec = 0;
        d.tm_isdst = -1;
    } else {
        d.tm_mday += off;
    }
    return mktime(&d);
}

// Ключ періоду — дата планового звіту (РРРРММДД) + періодичність
static uint32_t rep_key(uint8_t freq, time_t target)
{
    struct tm d;
    localtime_r(&target, &d);
    return static_cast<uint32_t>((d.tm_year + 1900) * 10000 + (d.tm_mon + 1) * 100 + d.tm_mday) + freq * 100000000u;
}

// Звіт сформовано і всі частини оброблено (під Guard): rep_ts / rep_key — лише якщо дані отримано і Telegram
// підтвердив доставку всіх частин. Плановий: дані не отримано або частину не поставлено в чергу — повтор через
// kRepRetryMs; усі частини оброблено, але Telegram остаточно відмовив (403, chat not found…) — період закрито без
// повтору (rep_key зберігається, rep_ts — ні: повтор не допоміг би або продублював би вже доставлені частини)
static void rep_finish_locked()
{
    if (!s_rd.await || !s_rd.built || s_rd.done < s_rd.parts) {
        return;
    }
    s_rd.await = false;
    const bool delivered = !s_rd.enq_fail && s_rd.ok == s_rd.parts;
    if (s_rd.build_ok && delivered) {
        const int64_t now = time_now();
        s_rep_last_ts = now;
        storage_set_blob("rep_ts", &s_rep_last_ts, sizeof(s_rep_last_ts));
        if (s_rd.sched) {
            s_rep_last_key = rep_key(s_rep.freq, rep_target(s_rep, static_cast<time_t>(now), 0));
            storage_set_u32("rep_key", s_rep_last_key);
        }
        s_rep_retry_ms = 0;
        ESP_LOGI(TAG, "Звіт вразливостей доставлено (частин: %d)", s_rd.parts);
    } else if (s_rd.sched && s_rd.build_ok && !s_rd.enq_fail) {
        s_rep_last_key = rep_key(s_rep.freq, rep_target(s_rep, static_cast<time_t>(time_now()), 0));
        storage_set_u32("rep_key", s_rep_last_key);
        s_rep_retry_ms = 0;
        ESP_LOGW(TAG, "Плановий звіт не доставлено (Telegram відмовив остаточно, доставлено частин: %d з %d) — до "
                      "наступного періоду", s_rd.ok, s_rd.parts);
    } else if (s_rd.sched) {
        s_rep_retry_ms = esp_timer_get_time() / 1000 + cfg::kRepRetryMs;
        ESP_LOGW(TAG, "Плановий звіт %s — повтор за %u хв", s_rd.build_ok ? "не поставлено в чергу" : "не вдався",
                 (unsigned)(cfg::kRepRetryMs / 60000));
    } else if (!delivered) {
        ESP_LOGW(TAG, "Звіт вразливостей не доставлено (доставлено частин: %d з %d)", s_rd.ok, s_rd.parts);
    }
}

// Колбек Telegram: частину звіту оброблено
static void rep_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered)
{
    (void)origin;
    Guard g;
    if (!n || refs[0] != s_rd.seq || !s_rd.await) {
        return;   // частина попереднього звіту (поточний уже інший)
    }
    s_rd.done++;
    s_rd.ok += delivered ? 1 : 0;
    rep_finish_locked();
}

static void report_task(void *)
{
    health_task_beat(kTaskReport);   // далі — на кожній сторінці списку
    const RepKind kind = s_rep_kind;
    const bool sched = s_rep_sched;
    ESP_LOGI(TAG, "Звіт вразливостей (%s, %s) — формую", kind == kRepFull     ? "повний"
             : kind == kRepLow    ? "Medium і Low"
             : kind == kRepUpdate ? "короткий"
                                  : "Critical і High",
             sched ? "плановий" : "на запит");
    {
        Guard g;
        s_rd.seq++;
        s_rd.parts = s_rd.done = s_rd.ok = 0;
        s_rd.built = s_rd.build_ok = s_rd.enq_fail = false;
        s_rd.await = true;
        s_rd.sched = sched;
    }
    s_rep_run++;
    bool ok = rep_build(kind, sched);
    int parts;
    {
        Guard g;
        s_rd.built = true;
        s_rd.build_ok = ok;
        parts = s_rd.parts;
        rep_finish_locked();   // частин немає або всі вже доставлено — одразу
    }
    health_task_done(kTaskReport);
    ESP_LOGI(TAG, "Звіт вразливостей: %s, частин у черзі Telegram: %d", ok ? "сформовано" : "дані отримати не вдалося",
             parts);
    s_rep_busy = false;
    vTaskDelete(nullptr);
}

static RepReq rep_start(const char *chat, RepKind kind, bool sched)
{
    if (!auth_has_reppw()) {   // без пароля звіту звіт не надсилається нікому (див. report_request)
        return kRepReqNoPw;
    }
    {
        // Під Guard, як і s_rd у report_task: між перевіркою і запуском плановий не почне доставку непомітно.
        // Ручний не запускаємо, поки доставляється плановий (інакше s_rd.seq++ обірвав би відстеження планового,
        // rep_key не зберігся б і плановий сформувався б удруге). Плановий під час ручного — можна: для ручного
        // нічого не зберігається
        Guard g;
        if (!sched && s_rd.await && s_rd.sched) {
            return kRepReqSchedPending;
        }
        if (s_rep_busy.exchange(true)) {
            return s_ver_busy ? kRepReqVerBusy : kRepReqBusy;
        }
    }
    util_copy(s_rep_chat, sizeof(s_rep_chat), chat ? chat : "");
    s_rep_kind = kind;
    s_rep_sched = sched;
    if (xTaskCreate(report_task, "report", cfg::kRepStack, nullptr, 3, nullptr) != pdPASS) {
        s_rep_busy = false;
        return kRepReqBusy;
    }
    return kRepReqOk;
}

RepReq report_request(const char *chat, RepKind kind) { return rep_start(chat, kind, false); }

// ---------------------------------------------------------------------------
// Вразливості версії: «FortiOS 6.0.12» у чаті. Дані відкриті, версію написав сам користувач — без пароля звіту.
// Кеш і нагляд — спільні зі звітом (s_rep_busy); стан доставки звіту s_rd не змінюється
// ---------------------------------------------------------------------------
struct VerReq {
    char chat[cfg::kChatIdMaxLen + 1];
    int p;
    uint8_t plat;
    char ver[16];
};
static VerReq s_ver_req;

static void ver_send(const char *chat, const char *html)
{
    TgSendOpts o;
    o.chat = chat;
    o.html = html;
    o.wait_ms = cfg::kTgEnqueueWaitMs;
    if (!telegram_send_ex(o)) {
        ESP_LOGW(TAG, "Вразливості версії: відповідь не поставлено в чергу Telegram");
    }
}

// "FortiClient (macOS, EMS)"; усі платформи або інший продукт — лише назва
static void ver_name(int p, uint8_t plat, char *buf, size_t size)
{
    util_copy(buf, size, kProducts[p].name);
    if (kProducts[p].nplat < 2 || plat == kFctPlatAll) {
        return;
    }
    const char *sep = " (";
    for (int k = 0; k < kProducts[p].nplat; k++) {
        if (plat & (1u << k)) {
            util_append(buf, size, "%s%s", sep, kPlatforms[kProducts[p].first + k].plat);
            sep = ", ";
        }
    }
    util_append(buf, size, ")");
}

static void ver_answer(const VerReq &q, ListScan *s, Recent *all, char *blk)
{
    char name[64];
    ver_name(q.p, q.plat, name, sizeof(name));
    bool partial = false;
    const int n = rep_collect_cached(q.p, q.plat, q.ver, s, all, cfg::kRepMaxItems, &partial);
    ESP_LOGI(TAG, "Вразливості %s %s: %d%s", name, q.ver, n, partial ? " (неповні дані)" : "");
    if (n < 0 || (!n && partial)) {
        ver_send(q.chat, "❌ Не вдалося отримати дані з fortiguard.fortinet.com. Спробуйте пізніше.");
        return;
    }
    if (!n) {
        snprintf(blk, cfg::kTgMsgSize,
                 "За даними FortiGuard, для %s %s вразливостей немає. Перевірте, чи правильно вказано версію.", name, q.ver);
        ver_send(q.chat, blk);
        return;
    }
    const RepVer rv = {q.p, q.plat, name, q.ver, all, n, partial};
    int minor = 0;
    for (int i = 0; i < n; i++) {
        minor += all[i].sev == 1 || all[i].sev == 2;
    }
    // Вміщується все — одне повідомлення; ні — Critical/High з порадою, потім Medium/Low
    if (rep_block(blk, rv, 4, 1, true) && minor) {
        rep_block(blk, rv, 4, 3, true);
        ver_send(q.chat, blk + 1);   // блок починається з порожнього рядка
        rep_block(blk, rv, 2, 1, false);
    }
    ver_send(q.chat, blk + 1);
}

static void ver_task(void *)
{
    health_task_beat(kTaskReport);
    const VerReq q = s_ver_req;
    s_rep_run++;
    ListScan *s = static_cast<ListScan *>(ps_alloc(sizeof(ListScan)));
    Recent *all = static_cast<Recent *>(ps_alloc(cfg::kRepMaxItems * sizeof(Recent)));
    char *blk = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    if (s && all && blk) {
        ver_answer(q, s, all, blk);
    } else {
        ver_send(q.chat, "❌ Не вдалося сформувати перелік, причина: мало пам'яті. Спробуйте пізніше.");
    }
    free(s);
    free(all);
    free(blk);
    health_task_done(kTaskReport);
    s_ver_busy = false;
    s_rep_busy = false;
    vTaskDelete(nullptr);
}

bool psirt_ver_request(const char *chat, int prod, uint8_t plat, const char *ver)
{
    if (prod < 0 || prod >= kProductCount || s_rep_busy.exchange(true)) {
        return false;
    }
    s_ver_busy = true;
    util_copy(s_ver_req.chat, sizeof(s_ver_req.chat), chat);
    util_copy(s_ver_req.ver, sizeof(s_ver_req.ver), ver);
    s_ver_req.p = prod;
    if (!plat) {
        FosSettings fs;
        fortios_get_settings(&fs);
        plat = (fs.fct_plat & kFctPlatAll) ? (fs.fct_plat & kFctPlatAll) : kFctPlatAll;
    }
    s_ver_req.plat = plat;
    if (xTaskCreate(ver_task, "cvever", cfg::kRepStack, nullptr, 3, nullptr) != pdPASS) {
        s_ver_busy = false;
        s_rep_busy = false;
        telegram_send_chat(chat, "❌ Не вдалося сформувати перелік, причина: мало пам'яті. Спробуйте пізніше.");
    }
    return true;
}

// ---------------------------------------------------------------------------
// Звірка каталогу CISA KEV з версіями обладнання (вкладка «Звіт»). Чи зачеплено версію, каже той самий список FortiGuard,
// що й у звіті. Кожен збіг «оголошення + версія» надсилається один раз — власнику і в групу
// ---------------------------------------------------------------------------
struct KevPair {
    uint32_t id;    // хеш номера FG-IR
    uint32_t ver;   // хеш "FortiOS 7.4.8"
};
struct KevFly {
    uint32_t ref;   // рядок повідомлення (спільний для всіх його версій)
    KevPair pair;
};
static KevPair *s_kev_sent;        // надіслано: NVS "kev_sent", до kKevSentMax (PSRAM, під Guard)
static size_t s_kev_sent_n = 0;
static KevFly *s_kev_fly;          // у черзі Telegram, доставку ще не підтверджено (PSRAM, під Guard)
static size_t s_kev_fly_n = 0;
static uint32_t s_kev_ref = 0;
static bool s_kev_done = false;    // звірку після запуску вже завершено
static int64_t s_kev_done_ms = 0;  // коли розпочато останню завершену
static uint32_t s_kev_key = 0;     // за яких каталогу, версій і вмикачів її зроблено
static int64_t s_kev_retry_ms = 0; // незавершену повторити не раніше (0 — немає)

struct KevRow {
    Recent r;
    KevHit hit;
    int p[kProductCount * cfg::kRepMaxVersions];   // продукт і
    int k[kProductCount * cfg::kRepMaxVersions];   // номер введеної версії — нові збіги цього оголошення
    int n;
    uint32_t ref;
};

static uint32_t kev_ver_hash(int p, int k)
{
    char s[64];
    snprintf(s, sizeof(s), "%s %s", kProducts[p].name, s_hw->s[p][k]);
    return util_fnv1a(s);
}

static void kev_sent_save()
{
    if (s_kev_sent_n) {
        storage_set_blob("kev_sent", s_kev_sent, s_kev_sent_n * sizeof(KevPair));
    } else {
        storage_erase("kev_sent");
    }
}

static void kev_sent_load()
{
    if (!s_kev_sent) {
        s_kev_sent = static_cast<KevPair *>(ps_alloc(cfg::kKevSentMax * sizeof(KevPair)));
        s_kev_fly = static_cast<KevFly *>(ps_alloc(cfg::kKevSentMax * sizeof(KevFly)));
        configASSERT(s_kev_sent && s_kev_fly);
    }
    s_kev_sent_n = s_kev_fly_n = 0;
    s_kev_done = false;
    s_kev_retry_ms = 0;
    size_t len = cfg::kKevSentMax * sizeof(KevPair);
    if (storage_get_blob("kev_sent", s_kev_sent, &len) == ESP_OK && len % sizeof(KevPair) == 0) {
        s_kev_sent_n = len / sizeof(KevPair);
    }
}

// Уже надіслано або в дорозі (під Guard)
static bool kev_pair_has(const KevPair &x)
{
    for (size_t i = 0; i < s_kev_sent_n; i++) {
        if (s_kev_sent[i].id == x.id && s_kev_sent[i].ver == x.ver) {
            return true;
        }
    }
    for (size_t i = 0; i < s_kev_fly_n; i++) {
        if (s_kev_fly[i].pair.id == x.id && s_kev_fly[i].pair.ver == x.ver) {
            return true;
        }
    }
    return false;
}

// Прибрати з «у дорозі» пари рядка ref; done — перенести їх у надіслані (під Guard)
static void kev_fly_end(uint32_t ref, bool done)
{
    size_t o = 0;
    for (size_t i = 0; i < s_kev_fly_n; i++) {
        const KevFly f = s_kev_fly[i];
        if (f.ref != ref) {
            s_kev_fly[o++] = f;
        } else if (done && s_kev_sent_n < cfg::kKevSentMax) {
            s_kev_sent[s_kev_sent_n++] = f.pair;
        }
    }
    s_kev_fly_n = o;
}

// Колбек Telegram: доставлено або остаточна відмова — записати, більше не надсилати
static void kev_tg_done(uint8_t origin, const uint32_t *refs, size_t n, bool delivered)
{
    (void)origin;
    Guard g;
    for (size_t i = 0; i < n; i++) {
        kev_fly_end(refs[i], true);
    }
    kev_sent_save();
    if (delivered) {
        ESP_LOGI(TAG, "Сповіщення за каталогом CISA KEV доставлено (оголошень: %u)", (unsigned)n);
    } else {
        ESP_LOGW(TAG, "Сповіщення за каталогом CISA KEV не доставлено (оголошень: %u) — більше не надсилаю", (unsigned)n);
    }
}

// Версію прибрано з вкладки «Звіт» — забути її пари
static void kev_sent_prune()
{
    uint32_t cur[kProductCount * cfg::kRepMaxVersions];
    size_t cn = 0;
    for (int p = 0; p < kProductCount; p++) {
        for (int k = 0; k < s_hw->n[p]; k++) {
            cur[cn++] = kev_ver_hash(p, k);
        }
    }
    Guard g;
    size_t o = 0;
    for (size_t i = 0; i < s_kev_sent_n; i++) {
        bool in = false;
        for (size_t c = 0; c < cn && !in; c++) {
            in = cur[c] == s_kev_sent[i].ver;
        }
        if (in) {
            s_kev_sent[o++] = s_kev_sent[i];
        }
    }
    if (o != s_kev_sent_n) {
        s_kev_sent_n = o;
        kev_sent_save();
    }
}

// Від чого залежить результат звірки: записи каталогу, версії, платформи FortiClient, вмикачі продуктів
static uint32_t kev_check_key(uint16_t notify, uint8_t plat)
{
    uint32_t h = 2166136261u;
    auto mix = [&](uint32_t v) { h = (h ^ v) * 16777619u; };
    mix(kev_version());
    mix(notify);
    mix(plat);
    for (int p = 0; p < kProductCount; p++) {
        for (int k = 0; k < s_hw->n[p]; k++) {
            mix(kev_ver_hash(p, k));
        }
    }
    return h;
}

// Нові збіги однієї версії — у rows. false — місця для оголошень (kPsirtMaxItems) забракло
static bool kev_match(const Recent *all, int n, int p, int k, KevRow *rows, int *nr, size_t *pairs)
{
    bool fit = true;
    for (int i = 0; i < n; i++) {
        KevHit hit;
        if (!kev_find(all[i].id, all[i].cve, &hit)) {
            continue;
        }
        const KevPair pr = {util_fnv1a(all[i].id), kev_ver_hash(p, k)};
        {
            Guard g;
            if (kev_pair_has(pr)) {
                continue;
            }
            if (s_kev_sent_n + s_kev_fly_n + *pairs >= cfg::kKevSentMax) {
                ESP_LOGW(TAG, "Каталог CISA KEV: перелік надісланого повний — %s для %s %s не надсилаю", all[i].id,
                         kProducts[p].name, s_hw->s[p][k]);
                continue;
            }
        }
        KevRow *row = nullptr;
        for (int j = 0; j < *nr && !row; j++) {
            row = strcmp(rows[j].r.id, all[i].id) ? nullptr : &rows[j];
        }
        if (!row) {
            if (*nr >= static_cast<int>(cfg::kPsirtMaxItems)) {
                fit = false;
                continue;
            }
            row = &rows[(*nr)++];
            memset(row, 0, sizeof(*row));
            row->r = all[i];
            row->hit = hit;
        }
        row->p[row->n] = p;
        row->k[row->n++] = k;
        (*pairs)++;
    }
    return fit;
}

// Повідомлення про збіги (від Critical до Low, у межах рівня новіші в каталозі вище). true — усе поставлено в чергу
static bool kev_send(KevRow *rows, int n)
{
    int *ord = static_cast<int *>(ps_alloc(static_cast<size_t>(n) * sizeof(int)));
    char *text = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    if (!ord || !text) {
        free(ord);
        free(text);
        ESP_LOGW(TAG, "Каталог CISA KEV: мало пам'яті для повідомлення");
        return false;
    }
    auto above = [&](const KevRow &x, const KevRow &y) {
        if (x.r.sev != y.r.sev) {
            return x.r.sev > y.r.sev;
        }
        if (x.hit.added != y.hit.added) {
            return x.hit.added > y.hit.added;
        }
        return fgir_num(x.r.id) > fgir_num(y.r.id);
    };
    for (int i = 0; i < n; i++) {
        int pos = i;
        for (; pos > 0 && above(rows[i], rows[ord[pos - 1]]); pos--) {
            ord[pos] = ord[pos - 1];
        }
        ord[pos] = i;
    }
    {
        Guard g;   // до постановки: колбек може спрацювати раніше, ніж ми повернемося
        for (int i = 0; i < n; i++) {
            rows[i].ref = ++s_kev_ref;
            for (int v = 0; v < rows[i].n && s_kev_fly_n < cfg::kKevSentMax; v++) {
                s_kev_fly[s_kev_fly_n++] = {rows[i].ref, {util_fnv1a(rows[i].r.id), kev_ver_hash(rows[i].p[v], rows[i].k[v])}};
            }
        }
    }
    const int queued = send_parts(
        n, text, kTgOrigKev,
        [&](int part, int parts, char *b, size_t bs) {
            char pt[32] = "";
            if (parts > 1) {
                snprintf(pt, sizeof(pt), " · частина %d", part);
            }
            snprintf(b, bs, "<b>🔥 За даними американського агентства з кібербезпеки <a href=\"%s\">CISA</a>, ці вразливості вже "
                            "використовують у реальних атаках. (%d)%s</b>\n\n", cfg::kKevPageUrl, n, pt);
        },
        [&](int i, char *b, size_t bs) {
            const KevRow &w = rows[ord[i]];
            char t[sizeof(w.r.title) * 2];
            char d[16];
            util_html_escape(t, sizeof(t), w.r.title);
            util_fmt_date(w.hit.added, d, sizeof(d));
            snprintf(b, bs, "• %s <a href=\"%s%s\">%s</a> · %s — %s (у CISA KEV з %s)\n  ", sev_emoji(-1, w.r.sev), kArticlePrefix,
                     w.r.id, w.r.id, w.hit.cves, t, d);
            HwRes hw = {};
            uint16_t mask = 0;
            for (int v = 0; v < w.n; v++) {
                mask |= product_bit(w.p[v]);
                hw.yes[w.p[v]] |= static_cast<uint8_t>(1u << w.k[v]);
            }
            hw_lines(mask, hw, true, b, bs);
        },
        [&](int i) { return rows[ord[i]].ref; });
    {
        Guard g;
        for (int i = queued; i < n; i++) {
            kev_fly_end(rows[ord[i]].ref, false);
        }
    }
    free(ord);
    free(text);
    return queued == n;
}

// Списки версій завантажено, збіги надіслано. false — дані неповні або не все поставлено в чергу: повторити пізніше.
// Виконується, поки зайнято s_rep_busy: кеш списків — без м'ютекса
static bool kev_scan(uint16_t notify, uint8_t plat)
{
    ListScan *s = static_cast<ListScan *>(ps_alloc(sizeof(ListScan)));
    Recent *all = static_cast<Recent *>(ps_alloc(cfg::kRepMaxItems * sizeof(Recent)));
    KevRow *rows = static_cast<KevRow *>(ps_alloc(cfg::kPsirtMaxItems * sizeof(KevRow)));
    bool ok = s && all && rows;
    if (!ok) {
        ESP_LOGW(TAG, "Каталог CISA KEV: мало пам'яті для звірки");
    }
    int nr = 0, bad = 0;
    size_t pairs = 0;
    s_rep_run++;
    for (int p = 0; p < kProductCount && s && all && rows && bad < 2; p++) {
        for (int k = 0; k < s_hw->n[p] && (notify & product_bit(p)) && bad < 2; k++) {
            bool dup = false;   // ту саму версію введено двічі
            for (int j = 0; j < k; j++) {
                dup = dup || !strcmp(s_hw->s[p][j], s_hw->s[p][k]);
            }
            if (dup) {
                continue;
            }
            health_task_beat(kTaskFortios);
            bool partial = false;
            const int n = rep_collect_cached(p, plat, s_hw->s[p][k], s, all, cfg::kRepMaxItems, &partial);
            const bool full = n >= 0 && !partial;
            bad = full ? 0 : bad + 1;   // дві поспіль — FortiGuard недоступний, решту не чекати
            ok = ok && full;
            ok = kev_match(all, n, p, k, rows, &nr, &pairs) && ok;
        }
    }
    free(s);
    free(all);
    health_task_beat(kTaskFortios);
    if (nr) {
        ok = kev_send(rows, nr) && ok;
    }
    free(rows);
    ESP_LOGI(TAG, "Каталог CISA KEV: звірено з версіями обладнання, нових збігів — %d%s", nr, ok ? "" : " (решта — пізніше)");
    return ok;
}

void psirt_kev_check()
{
    hw_load();
    kev_sent_prune();
    if (!telegram_configured() || !kev_count()) {
        return;
    }
    PsirtSettings set;
    psirt_get_settings(&set);
    FosSettings fs;
    fortios_get_settings(&fs);
    const uint8_t plat = (fs.fct_plat & kFctPlatAll) ? (fs.fct_plat & kFctPlatAll) : kFctPlatAll;   // як у звіті
    const uint32_t key = kev_check_key(set.notify, plat);
    const int64_t now = esp_timer_get_time() / 1000;
    if (s_kev_retry_ms ? now < s_kev_retry_ms
                       : s_kev_done && key == s_kev_key && now - s_kev_done_ms < static_cast<int64_t>(cfg::kKevEveryMs)) {
        return;
    }
    if (s_rep_busy.exchange(true)) {
        return;   // формується звіт або виконується запит версії — наступна перевірка
    }
    s_ver_busy = true;   // на «Report» бот відповість, що виконується попередній запит
    const bool ok = kev_scan(set.notify, plat);
    health_task_done(kTaskReport);   // rep_collect() вмикає нагляд за звітом
    s_ver_busy = false;
    s_rep_busy = false;
    if (ok) {
        s_kev_done = true;
        s_kev_done_ms = now;
        s_kev_key = key;
        s_kev_retry_ms = 0;
    } else {
        s_kev_retry_ms = now + cfg::kKevRetryMs;
    }
}

// ---------------------------------------------------------------------------
// Останні 5 вразливостей продукту одного рівня (кнопки під останніми вразливостями продукту)
// ---------------------------------------------------------------------------
static std::atomic<bool> s_sev_busy{false};
static char s_sev_chat[cfg::kChatIdMaxLen + 1];
static int s_sev_prod = 0;
static int s_sev_lvl = 4;

// Веб: результат «Останні 5 <рівень>» для кожного продукту й рівня (PSRAM, kProductCount × 4) — замість Telegram
struct SevCache {
    int64_t ms;        // коли отримано (esp_timer, мс; 0 — ще ні)
    int16_t n;
    bool ok;           // хоча б один запит до FortiGuard вдався
    bool partial;      // частину платформ отримати не вдалося
    char err[64];
    Recent r[cfg::kSevListMax];
};
static SevCache *s_sev_cache = nullptr;
static bool s_sev_web = false;   // поточний запит — з веб-інтерфейсу (результат у кеш, не в Telegram)

static void sev_store(int p, int lvl, const Recent *all, int n, bool ok, bool partial, const char *err)
{
    if (!s_sev_cache) {
        return;
    }
    Guard g;
    SevCache &c = s_sev_cache[p * 4 + (lvl - 1)];
    c.n = static_cast<int16_t>(n);
    c.ok = ok;
    c.partial = partial;
    util_copy(c.err, sizeof(c.err), err && err[0] ? err : (ok ? "" : "немає відповіді"));
    if (n > 0 && all) {
        memcpy(c.r, all, n * sizeof(Recent));
    }
    c.ms = esp_timer_get_time() / 1000;
}

static void sev_task(void *)
{
    health_task_beat(kTaskCveSev);
    const int p = s_sev_prod;
    const int lvl = s_sev_lvl;
    const bool web = s_sev_web;
    char chat[sizeof(s_sev_chat)];
    util_copy(chat, sizeof(chat), s_sev_chat);
    FosSettings fs;
    fortios_get_settings(&fs);
    const uint8_t plat = (fs.fct_plat & kFctPlatAll) ? fs.fct_plat : kFctPlatAll;
    static const char *const kE[5] = {"", "🟢", "🟡", "🟠", "🔴"};

    ListScan *s = static_cast<ListScan *>(ps_alloc(sizeof(ListScan)));
    Recent *all = static_cast<Recent *>(ps_alloc(4 * cfg::kSevListMax * sizeof(Recent)));
    if (all) {
        memset(all, 0, 4 * cfg::kSevListMax * sizeof(Recent));
    }
    char *text = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    int n = 0;
    bool any_ok = false, partial = false;
    char err[96] = "";
    if (s && all && text) {
        bool first = true;
        for (int k = 0; k < 4 && kProducts[p].fgd[k]; k++) {
            if (p == kFortiClient && !(plat & (1u << k))) {
                continue;
            }
            if (!first) {
                vTaskDelay(pdMS_TO_TICKS(cfg::kSevListPauseMs));
            }
            first = false;
            char url[192];
            snprintf(url, sizeof(url), "%s%s&severity=%d", cfg::kPsirtListUrl, kProducts[p].fgd[k], lvl + 1);
            int st = -1;
            for (int attempt = 0; attempt < 2 && st != 200; attempt++) {
                if (attempt) {
                    vTaskDelay(pdMS_TO_TICKS(20000));   // 429 — повтор
                }
                memset(s, 0, offsetof(ListScan, own));
                s->out = all + n;
                s->max = cfg::kSevListMax;
                st = https_get(url, list_chunk, s, err, sizeof(err));
                if (st != 429 && st != -1) {
                    break;
                }
            }
            health_task_beat(kTaskCveSev);
            if (st != 200) {
                ESP_LOGW(TAG, "Останні %s %s: HTTP %d %s", kSevName[lvl], kProducts[p].fgd[k], st, err);
                list_health(kProducts[p].fgd[k], st, err, s);
                partial = true;
                continue;
            }
            any_ok = true;
            if (s->len && s->n < s->max) {
                list_row(s, s->buf);   // останній рядок сторінки
            }
            list_health(kProducts[p].fgd[k], st, err, s);
            // Без повторів (той самий FG-IR на кількох платформах FortiClient). Рядки сторінки лежать з all[base];
            // n не може рости під час обходу — інакше індекс зсувається і кожен другий рядок губиться
            const int base = n;
            for (int i = 0; i < s->n; i++) {
                const Recent r = all[base + i];
                bool dup = false;
                for (int j = 0; j < n && !dup; j++) {
                    dup = !strcmp(all[j].id, r.id);
                }
                if (!dup) {
                    all[n++] = r;
                }
            }
        }
        // Новіші першими
        for (int i = 1; i < n; i++) {
            Recent r = all[i];
            int j = i - 1;
            while (j >= 0 && all[j].ts < r.ts) {
                all[j + 1] = all[j];
                j--;
            }
            all[j + 1] = r;
        }
        if (n > cfg::kSevListMax) {
            n = cfg::kSevListMax;
        }
        if (web) {
            sev_store(p, lvl, all, n, any_ok, partial, err);
            ESP_LOGI(TAG, "Останні %s %s (веб): %d", kSevName[lvl], kProducts[p].name, n);
        } else {
            char name[80];
            if (p == kFortiClient && plat != kFctPlatAll) {
                char pl[48];
                fortios_fct_plat_text(pl, sizeof(pl));
                snprintf(name, sizeof(name), "%s (%s)", kProducts[p].name, pl);
            } else {
                util_copy(name, sizeof(name), kProducts[p].name);
            }
            snprintf(text, cfg::kTgMsgSize, "%s <b>Останні %d %s вразливостей %s</b>\n\n", kE[lvl], cfg::kSevListMax,
                     kSevName[lvl], name);
            if (!any_ok) {
                char e[120];
                util_html_escape(e, sizeof(e), err[0] ? err : "немає відповіді");
                util_append(text, cfg::kTgMsgSize, "❌ Не вдалося отримати дані з fortiguard.fortinet.com (%s). Спробуйте пізніше.", e);
            } else if (!n) {
                util_append(text, cfg::kTgMsgSize, "%s вразливостей %s на FortiGuard немає.", kSevName[lvl], name);
            } else {
                for (int i = 0; i < n; i++) {
                    const Recent &r = all[i];
                    char date[16];
                    char t[240];
                    util_fmt_date(r.ts, date, sizeof(date));
                    util_html_escape(t, sizeof(t), r.title);
                    util_append(text, cfg::kTgMsgSize, "%s <a href=\"%s%s\">%s</a>%s · %s\n%s%s%s\n\n", kE[lvl], kArticlePrefix,
                                r.id, r.id, rec_exploited_lock(r) ? " 🔥" : "", date, t, r.cve[0] ? "\n" : "", r.cve);
                }
                if (partial) {
                    util_append(text, cfg::kTgMsgSize, "⚠️ Частину даних отримати не вдалося — перелік може бути неповним.\n");
                }
                if (p != kFortiClient) {
                    util_append(text, cfg::kTgMsgSize, "<a href=\"%s%s&amp;severity=%d\">Усі %s вразливості %s на FortiGuard</a>",
                                cfg::kPsirtListUrl, kProducts[p].fgd[0], lvl + 1, kSevName[lvl], kProducts[p].name);
                }
            }
            telegram_send_chat(chat, text);
            ESP_LOGI(TAG, "Останні %s %s: %d", kSevName[lvl], kProducts[p].name, n);
        }
    } else if (web) {
        sev_store(p, lvl, nullptr, 0, false, false, "мало пам'яті");
    } else {
        telegram_send_chat(chat, "❌ Не вдалося сформувати перелік, причина: мало пам'яті. Спробуйте пізніше.");
    }
    free(s);
    free(all);
    health_task_done(kTaskCveSev);
    free(text);
    s_sev_busy = false;
    vTaskDelete(nullptr);
}

bool psirt_sev_request(const char *chat, int prod, int lvl)
{
    if (prod < 0 || prod >= kProductCount || lvl < 1 || lvl > 4) {
        return true;
    }
    if (s_sev_busy.exchange(true)) {
        return false;
    }
    util_copy(s_sev_chat, sizeof(s_sev_chat), chat);
    s_sev_prod = prod;
    s_sev_lvl = lvl;
    s_sev_web = false;
    if (xTaskCreate(sev_task, "cvesev", cfg::kSevListStack, nullptr, 3, nullptr) != pdPASS) {
        s_sev_busy = false;
        telegram_send_chat(chat, "❌ Не вдалося сформувати перелік, причина: мало пам'яті. Спробуйте пізніше.");
    }
    return true;
}

// Веб: «Останні 5 <рівень>» продукту. Є свіжий результат — віддати; інакше запустити завантаження (якщо
// FortiGuard зараз не опитується для іншого запиту) і відповісти "loading" — сторінка питає ще раз
bool psirt_sev_web(int prod, int lvl, char *buf, size_t size)
{
    if (prod < 0 || prod >= kProductCount || lvl < 1 || lvl > 4) {
        snprintf(buf, size, "{\"state\":\"error\",\"err\":\"Невідомий продукт або рівень\"}");
        return true;
    }
    if (!s_sev_cache) {
        s_sev_cache = static_cast<SevCache *>(heap_caps_calloc(kProductCount * 4, sizeof(SevCache),
                                                               MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
        if (!s_sev_cache) {
            snprintf(buf, size, "{\"state\":\"error\",\"err\":\"Мало пам'яті\"}");
            return true;
        }
    }
    const int64_t now = esp_timer_get_time() / 1000;
    {
        Guard g;
        const SevCache &c = s_sev_cache[prod * 4 + (lvl - 1)];
        const int64_t ttl = c.ok ? cfg::kSevWebCacheMs : cfg::kSevWebErrCacheMs;
        if (c.ms && now - c.ms < ttl) {
            char err[140];
            util_json_escape(err, sizeof(err), c.err);
            int w = snprintf(buf, size, "{\"state\":\"ready\",\"ok\":%s,\"partial\":%s,\"err\":\"%s\",\"age\":%lld,\"items\":[",
                             c.ok ? "true" : "false", c.partial ? "true" : "false", err, (long long)((now - c.ms) / 1000));
            if (w < 0 || static_cast<size_t>(w) >= size) {
                return false;
            }
            size_t o = static_cast<size_t>(w);
            for (int i = 0; i < c.n; i++) {
                const Recent &r = c.r[i];
                char date[24];
                char t[400];
                util_fmt_datetime(r.ts, date, sizeof(date));
                util_json_escape(t, sizeof(t), r.title);
                w = snprintf(buf + o, size - o,
                             "%s{\"id\":\"%s\",\"t\":\"%s\",\"cve\":\"%s\",\"cvss\":%d,\"sev\":%d,\"ex\":%s,\"d\":\"%s\","
                             "\"url\":\"%s%s\"}",
                             i ? "," : "", r.id, t, r.cve, r.cvss10, r.sev <= 4 ? r.sev : 0, rec_exploited(r) ? "true" : "false",
                             date, kArticlePrefix, r.id);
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
    }
    if (!s_sev_busy.exchange(true)) {
        s_sev_chat[0] = '\0';
        s_sev_prod = prod;
        s_sev_lvl = lvl;
        s_sev_web = true;
        if (xTaskCreate(sev_task, "cvesev", cfg::kSevListStack, nullptr, 3, nullptr) != pdPASS) {
            s_sev_busy = false;
            snprintf(buf, size, "{\"state\":\"error\",\"err\":\"Мало пам'яті\"}");
            return true;
        }
    }
    snprintf(buf, size, "{\"state\":\"loading\"}");
    return true;
}

void report_tick()
{
    ReportSettings r;
    uint32_t last;
    bool awaiting;
    uint8_t parts;
    {
        Guard g;
        r = s_rep;
        parts = s_rep_parts;
        last = s_rep_last_key;
        awaiting = s_rd.await && s_rd.sched;   // плановий звіт ще доставляється
    }
    if (awaiting) {
        return;
    }
    if (r.freq == kRepOff || !parts || !time_is_synced() || !g_have_ip || s_rep_busy || !auth_has_reppw() ||
        !telegram_configured()) {
        return;   // без пароля звіту, без Telegram або з обома версіями вимкненими плановий звіт не формується
    }
    if (s_rep_retry_ms && esp_timer_get_time() / 1000 < s_rep_retry_ms) {
        return;
    }
    const time_t now = time(nullptr);
    const time_t tg = rep_target(r, now, 0);
    if (now < tg || rep_key(r.freq, tg) == last) {
        return;
    }
    rep_start(nullptr, kRepFull, true);
}

void report_get_settings(ReportSettings *out)
{
    Guard g;
    *out = s_rep;
}

int report_split(const char *in, char out[][16], int max) { return rep_split(in, out, max); }

static bool rep_clear_ok(uint32_t min)
{
    return !min || (min >= cfg::kRepClearMinMin && min <= cfg::kRepClearMaxMin);
}

bool report_save_settings(const ReportSettings &in, char *err, size_t err_size, const char *clear, int parts)
{
    uint32_t clr = 0;
    if (clear) {   // лише цифри: порожнє поле — не нуль, а помилка
        bool ok = clear[0] && strlen(clear) <= 6;
        for (const char *c = clear; *c && ok; c++) {
            ok = isdigit(static_cast<unsigned char>(*c));
        }
        clr = ok ? static_cast<uint32_t>(atoi(clear)) : 0;
        if (!ok || !rep_clear_ok(clr)) {
            snprintf(err, err_size, "Автоочищення звіту — від %u до %u хвилин", (unsigned)cfg::kRepClearMinMin,
                     (unsigned)cfg::kRepClearMaxMin);
            return false;
        }
    }
    if (in.freq > kRepMonthly) {
        snprintf(err, err_size, "Невідома періодичність звіту");
        return false;
    }
    if (in.hour > 23 || in.minute > 59 || in.wday < 1 || in.wday > 7 || in.mday < 1 || in.mday > 31) {
        snprintf(err, err_size, "Неправильний час, день тижня або число місяця");
        return false;
    }
    for (int p = 0; p < kProductCount; p++) {
        char tmp[cfg::kRepMaxVersions][16];
        if (rep_split(in.ver[p], tmp, cfg::kRepMaxVersions) < 0) {
            snprintf(err, err_size, "%s: версії у форматі 7.4.8 через кому (до %d)", kProducts[p].name, cfg::kRepMaxVersions);
            return false;
        }
    }
    uint32_t clm;
    {
        Guard g;
        clm = clr ? clr : s_rep_clear_min;
    }
    if (storage_set_blob("rep_set", &in, sizeof(in)) != ESP_OK ||
        (clear && (storage_set_u32("rep_clr", clr) != ESP_OK || storage_set_u32("rep_clm", clm) != ESP_OK)) ||
        (parts >= 0 && storage_set_u32("rep_parts", static_cast<uint32_t>(parts)) != ESP_OK)) {
        snprintf(err, err_size, "Не вдалося зберегти");
        return false;
    }
    Guard g;
    if (clear) {
        s_rep_clear = clr;
        s_rep_clear_min = clm;
    }
    const bool was_off = !s_rep_parts;
    if (parts >= 0) {
        s_rep_parts = static_cast<uint8_t>(parts);
    }
    const bool sched_changed = in.freq != s_rep.freq || in.hour != s_rep.hour || in.minute != s_rep.minute ||
                               in.wday != s_rep.wday || in.mday != s_rep.mday || (was_off && s_rep_parts);
    if (sched_changed && in.freq != kRepOff && time_is_synced()) {
        // Якщо час звіту в поточному періоді вже минув — перший плановий звіт у наступному (не надсилати одразу)
        const time_t now = time(nullptr);
        const time_t tg = rep_target(in, now, 0);
        if (now >= tg) {
            s_rep_last_key = rep_key(in.freq, tg);
            storage_set_u32("rep_key", s_rep_last_key);
        }
    }
    s_rep = in;
    return true;
}

static void report_load()
{
    memset(&s_rep, 0, sizeof(s_rep));
    s_rep.hour = cfg::kRepHour;
    s_rep.wday = 1;
    s_rep.mday = 1;
    // Блоб: freq, ver[N][kRepVerLen], (hour, minute, wday, mday). Старі формати: N = 10 (до FortiSOAR), без часу звіту
    static_assert(offsetof(ReportSettings, ver) == 1 && offsetof(ReportSettings, hour) == 1 + sizeof(s_rep.ver),
                  "формат rep_set");
    uint8_t raw[sizeof(ReportSettings) + 8];
    size_t l = sizeof(raw);
    if (storage_get_blob("rep_set", raw, &l) == ESP_OK) {
        int nver = -1;
        bool has_time = false;
        static const int kNver[] = {static_cast<int>(kProductCount), 10};
        for (int n : kNver) {
            const size_t base = 1 + static_cast<size_t>(n) * cfg::kRepVerLen;
            if (l == base || l == base + 4) {
                nver = n;
                has_time = l == base + 4;
                break;
            }
        }
        if (nver > 0) {
            s_rep.freq = raw[0];
            memcpy(s_rep.ver, raw + 1, static_cast<size_t>(nver) * cfg::kRepVerLen);
            if (has_time) {
                const uint8_t *t = raw + 1 + static_cast<size_t>(nver) * cfg::kRepVerLen;
                s_rep.hour = t[0];
                s_rep.minute = t[1];
                s_rep.wday = t[2];
                s_rep.mday = t[3];
            }
        } else {
            ESP_LOGW(TAG, "Налаштування звіту: невідомий формат (%u байтів) — скинуто", (unsigned)l);
        }
    }
    if (s_rep.freq > kRepMonthly || s_rep.hour > 23 || s_rep.minute > 59 || s_rep.wday < 1 || s_rep.wday > 7 ||
        s_rep.mday < 1 || s_rep.mday > 31) {
        s_rep.freq = kRepOff;
        s_rep.hour = cfg::kRepHour;
        s_rep.minute = 0;
        s_rep.wday = 1;
        s_rep.mday = 1;
    }
    for (auto &v : s_rep.ver) {
        v[sizeof(v) - 1] = '\0';
    }
    uint32_t k = 0;
    s_rep_clear = storage_get_u32("rep_clr", &k) == ESP_OK && rep_clear_ok(k) ? k : cfg::kRepClearDefaultMin;
    k = 0;
    const bool has_clm = storage_get_u32("rep_clm", &k) == ESP_OK && k && rep_clear_ok(k);
    s_rep_clear_min = s_rep_clear ? s_rep_clear : has_clm ? k : cfg::kRepClearDefaultMin;
    k = 0;
    s_rep_parts = storage_get_u32("rep_parts", &k) == ESP_OK && k <= kRepPartAll ? static_cast<uint8_t>(k) : kRepPartAll;
    k = 0;
    if (storage_get_u32("rep_key", &k) == ESP_OK) {
        s_rep_last_key = k;
    }
    l = sizeof(s_rep_last_ts);
    if (storage_get_blob("rep_ts", &s_rep_last_ts, &l) != ESP_OK || l != sizeof(s_rep_last_ts)) {
        s_rep_last_ts = 0;
    }
}

static void rep_next_str(const ReportSettings &rs, char *next, size_t size);

bool report_json(char *buf, size_t size)
{
    ReportSettings rs;
    report_get_settings(&rs);
    char last[24];
    util_fmt_datetime(s_rep_last_ts, last, sizeof(last));
    char next[128];
    rep_next_str(rs, next, sizeof(next));
    uint32_t clear, clear_min;
    uint8_t parts;
    {
        Guard g;
        clear = s_rep_clear;
        clear_min = s_rep_clear_min;
        parts = s_rep_parts;
    }
    int w = snprintf(buf, size,
                     "{\"reppw\":%s,\"freq\":%u,\"hour\":%u,\"minute\":%u,\"wday\":%u,\"mday\":%u,\"clear\":%u,"
                     "\"clear_min\":%u,\"full\":%s,\"brief\":%s,\"busy\":%s,\"last\":\"%s\",\"next\":\"%s\",\"ver\":[",
                     auth_has_reppw() ? "true" : "false", (unsigned)rs.freq, (unsigned)rs.hour, (unsigned)rs.minute, (unsigned)rs.wday, (unsigned)rs.mday,
                     (unsigned)clear, (unsigned)clear_min, (parts & kRepPartFull) ? "true" : "false",
                     (parts & kRepPartBrief) ? "true" : "false",
                     s_rep_busy && !s_ver_busy ? "true" : "false", s_rep_last_ts ? last : "—", next);
    for (int p = 0; p < kProductCount && w > 0 && static_cast<size_t>(w) < size; p++) {
        char e[cfg::kRepVerLen * 2];
        util_json_escape(e, sizeof(e), rs.ver[p]);
        w += snprintf(buf + w, size - w, "%s\"%s\"", p ? "," : "", e);
    }
    if (w > 0 && static_cast<size_t>(w) + 3 < size) {
        snprintf(buf + w, size - w, "]}");
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// /cvestatus
// ---------------------------------------------------------------------------
void psirt_check_lines(char *buf, size_t size)
{
    char last[24], ok[24], next[64] = "—";
    const int64_t nx = fortios_ps_next_sec();
    if (nx >= 0) {
        char d[40];
        util_fmt_duration(nx, d, sizeof(d));
        snprintf(next, sizeof(next), "через %s", d);
    }
    Guard g;
    util_fmt_datetime(s_last_check_ts, last, sizeof(last));
    util_fmt_datetime(s_last_ok_ts, ok, sizeof(ok));
    char err[200] = "";
    if (s_last_err[0]) {
        char e[160];
        util_html_escape(e, sizeof(e), s_last_err);
        snprintf(err, sizeof(err), " ❌ %s", e);
    }
    char every[32];
    util_fmt_interval_min(s_set.interval_min, every, sizeof(every));
    snprintf(buf, size,
             "Остання перевірка PSIRT: %s%s\n"
             "Остання успішна перевірка PSIRT: %s\n"
             "Перевірка кожні: %s\n"
             "Наступна перевірка PSIRT: %s\n"
             "Відомих вразливостей: %u\n",
             s_last_check_ts ? last : "—", err, s_last_ok_ts ? ok : "—", every, next,
             s_seeded ? (unsigned)s_known_n : 0u);
}

void psirt_filter_text(char *buf, size_t size)
{
    char plat[48];
    fortios_fct_plat_text(plat, sizeof(plat));
    Guard g;
    snprintf(buf, size, "🚨 <b>Фільтр вразливостей</b>\n");
    for (int p = 0; p < kProductCount; p++) {
        util_append(buf, size, "%s — %s", kProducts[p].name, prod_on(s_set, p) ? "увімкнено" : "вимкнено");
        if (kProducts[p].nplat > 1) {
            util_append(buf, size, " (%s)", plat);
        }
        util_append(buf, size, "%s\n", kProducts[p].note);
    }
    if (s_set.min_cvss10) {
        util_append(buf, size, "Мінімальний CVSS для сповіщення: %u.%u", (unsigned)(s_set.min_cvss10 / 10),
                    (unsigned)(s_set.min_cvss10 % 10));
    } else {
        util_append(buf, size, "Мінімальний CVSS для сповіщення: усі");
    }
}

// /CVE: стан перевірки — у /System; тут останні оголошення кожного продукту і кнопки
void psirt_status_text(char *buf, size_t size)
{
    Guard g;
    snprintf(buf, size, "🚨 <b>Вразливості (FortiGuard PSIRT)</b>\n");
    // Як у веб-інтерфейсі: останні оголошення кожного продукту і скільки серед них якого рівня
    util_append(buf, size, "<b>Останні %u вразливостей за продуктами:</b>\n", (unsigned)cfg::kPsirtRecentMax);
    for (int p = 0; p < kProductCount; p++) {
        int c[5] = {};   // 0 — рівень невідомий, 1 — Low … 4 — Critical
        for (size_t i = 0; i < s_recent_n[p]; i++) {
            const Recent &r = s_recent[p][i];
            const int lv = r.cvss10 >= 90 ? 4 : r.cvss10 >= 70 ? 3 : r.cvss10 >= 40 ? 2 : r.cvss10 >= 0 ? 1
                                                                                                : (r.sev <= 4 ? r.sev : 0);
            c[lv]++;
        }
        util_append(buf, size, "%s — ", kProducts[p].name);
        if (!s_recent_n[p]) {
            util_append(buf, size, "немає");
        } else {
            util_append(buf, size, "%u: 🔴 %d · 🟠 %d · 🟡 %d · 🟢 %d", (unsigned)s_recent_n[p], c[4], c[3], c[2], c[1]);
            if (c[0]) {
                util_append(buf, size, " · ⚪ %d", c[0]);
            }
        }
        util_append(buf, size, "%s\n", prod_on(s_set, p) ? "" : " · сповіщення вимкнено");
    }
    util_append(buf, size, "<i>🔴 Critical · 🟠 High · 🟡 Medium · 🟢 Low\n🔥 Використовують у реальних атаках</i>");
}

// ---------------------------------------------------------------------------
// /reportstatus і рядки для /status
// ---------------------------------------------------------------------------
static void rep_next_str(const ReportSettings &rs, char *next, size_t size)
{
    util_copy(next, size, "—");
    if (rs.freq != kRepOff && !auth_has_reppw()) {
        util_copy(next, size, "⚠️ вимкнено — не задано пароль звіту (вкладка «Безпека»)");
        return;
    }
    uint32_t lk;
    uint8_t parts;
    {
        Guard g;
        lk = s_rep_last_key;
        parts = s_rep_parts;
    }
    if (rs.freq != kRepOff && !parts) {
        util_copy(next, size, "⚠️ вимкнено обидві версії звіту");
        return;
    }
    if (rs.freq == kRepOff || !time_is_synced()) {
        return;
    }
    const time_t now = time(nullptr);
    time_t tg = rep_target(rs, now, 0);
    if (rep_key(rs.freq, tg) == lk) {
        tg = rep_target(rs, now, 1);
    } else if (now >= tg) {
        tg = now;   // уже час — найближчим часом
    }
    util_fmt_datetime(static_cast<int64_t>(tg), next, size);
}

void report_filter_text(char *buf, size_t size)
{
    ReportSettings rs;
    report_get_settings(&rs);
    snprintf(buf, size, "📊 <b>Фільтр звіту</b>\n<b>Версії обладнання:</b>\n");
    bool any = false;
    for (int p = 0; p < kProductCount; p++) {
        if (rs.ver[p][0]) {
            any = true;
            char e[cfg::kRepVerLen * 2];
            util_html_escape(e, sizeof(e), rs.ver[p]);
            util_append(buf, size, "%s — %s\n", kProducts[p].name, e);
        }
    }
    if (!any) {
        util_append(buf, size, "не задано\n\nВерсії задаються у веб-інтерфейсі: «Звіт» → «Звіт вразливостей».");
    }
}

void report_status_text(char *buf, size_t size, bool brief)
{
    ReportSettings rs;
    report_get_settings(&rs);
    bool any = false;
    for (const auto &v : rs.ver) {
        any = any || v[0];
    }
    const bool on = rs.freq != kRepOff && any;
    char last[24] = "—", next[128];
    if (s_rep_last_ts) {
        util_fmt_datetime(s_rep_last_ts, last, sizeof(last));
    }
    rep_next_str(rs, next, sizeof(next));
    if (!brief) {
        // /Report: лише заголовок і кнопки звіту; версії обладнання — кнопка «Report фільтр» під /System
        snprintf(buf, size, "📊 <b>Звіт вразливостей</b>");
        if (!any) {
            util_append(buf, size, "\nВерсії обладнання не задано — вкажіть їх у веб-інтерфейсі: «Звіт» → «Звіт вразливостей».");
        }
        return;
    }
    static const char *const kWday[8] = {"", "понеділок", "вівторок", "середа", "четвер", "п'ятниця", "субота", "неділя"};
    char freq[96];
    switch (rs.freq) {
    case kRepDaily:
        snprintf(freq, sizeof(freq), "Щоденний звіт о %02u:%02u", rs.hour, rs.minute);
        break;
    case kRepWeekly:
        snprintf(freq, sizeof(freq), "Тижневий звіт — %s о %02u:%02u", kWday[rs.wday <= 7 ? rs.wday : 0], rs.hour,
                 rs.minute);
        break;
    case kRepMonthly:
        snprintf(freq, sizeof(freq), "Місячний звіт — %u-го числа о %02u:%02u", rs.mday, rs.hour, rs.minute);
        break;
    default:
        snprintf(freq, sizeof(freq), "Не надсилати");
        break;
    }
    // /System: стан і розклад (без заголовка)
    snprintf(buf, size,
             "Стан: %s%s\n"
             "Періодичність: %s\n"
             "Останній звіт: %s\n"
             "Наступний плановий звіт: %s\n",
             on ? "Налаштовано" : "Не налаштовано", s_rep_busy && !s_ver_busy ? " · формується…" : "", freq, last,
             rs.freq != kRepOff ? next : "—");
}
