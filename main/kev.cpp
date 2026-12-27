#include "kev.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "cJSON.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "config.h"
#include "health.h"
#include "https.h"
#include "storage.h"
#include "util.h"

static const char *TAG = "kev";

// Запис каталогу: числа замість рядків — уся таблиця (kKevMax) займає в NVS до 4 КБ
struct KevRec {
    uint32_t cve_n;    // CVE-РРРР-NNNN
    uint32_t fg_n;     // FG-IR-РР-NNN
    uint16_t cve_y;
    uint16_t fg_y;     // 0 — номера оголошення в записі немає (fg_n теж 0)
    uint32_t added;    // Unix-час; 0 — невідомо
};
static_assert(sizeof(KevRec) == 16, "kev");

static SemaphoreHandle_t s_mtx;
static KevRec *s_tab;             // PSRAM, kKevMax записів, порядок каталогу — новіші першими (під Guard)
static size_t s_n = 0;
static int64_t s_next_ms = 0;     // коли завантажувати знову (0 — ще не завантажували)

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

// Номер на початку p: "FG-IR-25-084", "CVE-2025-25249". Повертає, скільки символів зайняв (0 — не номер)
static size_t num_parse(const char *p, const char *prefix, uint16_t *year, uint32_t *num)
{
    const size_t pl = strlen(prefix);
    if (strncmp(p, prefix, pl) != 0) {
        return 0;
    }
    uint32_t v[2] = {};
    size_t i = pl;
    for (int k = 0; k < 2; k++) {
        const size_t from = i;
        for (; isdigit(static_cast<unsigned char>(p[i])); i++) {
            if (i - from >= 9) {
                return 0;
            }
            v[k] = v[k] * 10 + static_cast<uint32_t>(p[i] - '0');
        }
        if (i == from || (k == 0 && p[i++] != '-')) {
            return 0;
        }
    }
    if (!v[0] || v[0] > UINT16_MAX) {
        return 0;
    }
    *year = static_cast<uint16_t>(v[0]);
    *num = v[1];
    return i;
}

// "2026-09-09" -> полудень UTC (та сама дата за Києвом); 0 — не дата
static uint32_t date_parse(const char *s)
{
    static const char *const kMon[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    int y = 0, m = 0, d = 0;
    if (!s || sscanf(s, "%4d-%2d-%2d", &y, &m, &d) != 3 || y < 2000 || m < 1 || m > 12 || d < 1 || d > 31) {
        return 0;
    }
    char rfc[48];
    snprintf(rfc, sizeof(rfc), "%d %s %d 12:00:00 GMT", d, kMon[m - 1], y);
    return static_cast<uint32_t>(util_parse_rfc822(rfc));
}

// ---------------------------------------------------------------------------
// Потоковий розбір (2 МБ): у пам'яті — лише один запис
// ---------------------------------------------------------------------------
struct KevScan {
    char buf[cfg::kKevRecBuf];
    size_t len;
    int depth;       // вкладеність {} поза рядками: 1 — корінь, 2 — запис
    bool in_str;
    bool esc;
    bool lost;       // запис довший за буфер — пропустити
    bool closed;     // корінь закрито — документ повний
    int items;       // усіх записів
    int skipped;     // записів Fortinet, які не вдалося зберегти
    KevRec out[cfg::kKevMax];
    size_t n;
};

static const char *str_of(const cJSON *o, const char *key)
{
    const cJSON *v = cJSON_GetObjectItem(o, key);
    return cJSON_IsString(v) ? v->valuestring : nullptr;
}

// Запис s->buf зібрано повністю
static void record_done(KevScan *s)
{
    s->items++;
    if (s->lost) {
        ESP_LOGW(TAG, "Запис довший за %u Б — пропущено", (unsigned)sizeof(s->buf));
        return;
    }
    s->buf[s->len] = '\0';
    if (!strstr(s->buf, "Fortinet")) {
        return;
    }
    cJSON *o = cJSON_Parse(s->buf);
    const char *vendor = str_of(o, "vendorProject");
    if (o && (!vendor || strcmp(vendor, "Fortinet") != 0)) {
        cJSON_Delete(o);
        return;   // інший виробник лише згадує Fortinet
    }
    KevRec r = {};
    const char *cve = str_of(o, "cveID");
    if (!cve || !num_parse(cve, "CVE-", &r.cve_y, &r.cve_n) || s->n >= cfg::kKevMax) {
        s->skipped++;
        cJSON_Delete(o);
        return;
    }
    r.added = date_parse(str_of(o, "dateAdded"));
    const char *notes = str_of(o, "notes");
    for (const char *p = notes ? strstr(notes, "FG-IR-") : nullptr; p; p = strstr(p + 1, "FG-IR-")) {
        if (num_parse(p, "FG-IR-", &r.fg_y, &r.fg_n)) {
            break;
        }
    }
    s->out[s->n++] = r;
    cJSON_Delete(o);
}

static bool kev_chunk(const char *d, size_t n, void *ctx)
{
    KevScan *s = static_cast<KevScan *>(ctx);
    for (size_t i = 0; i < n && !s->closed; i++) {
        const char c = d[i];
        bool end = false;
        if (s->in_str) {
            if (s->esc) {
                s->esc = false;
            } else if (c == '\\') {
                s->esc = true;
            } else if (c == '"') {
                s->in_str = false;
            }
        } else if (c == '"') {
            s->in_str = true;
        } else if (c == '{') {
            if (++s->depth == 2) {
                s->len = 0;
                s->lost = false;
            }
        } else if (c == '}' && s->depth > 0) {
            s->depth--;
            end = s->depth == 1;
            s->closed = s->depth == 0;
        }
        if (s->depth >= 2 || end) {
            if (s->len + 1 < sizeof(s->buf)) {
                s->buf[s->len++] = c;
            } else {
                s->lost = true;
            }
        }
        if (end) {
            record_done(s);
        }
    }
    return true;   // дочитати до кінця: https_get помітить обірвану відповідь
}

// ---------------------------------------------------------------------------
void kev_init()
{
    if (!s_mtx) {
        s_mtx = xSemaphoreCreateMutex();
        s_tab = static_cast<KevRec *>(ps_alloc(cfg::kKevMax * sizeof(KevRec)));
        configASSERT(s_mtx && s_tab);
    }
    Guard g;
    s_n = 0;
    s_next_ms = 0;
    size_t len = cfg::kKevMax * sizeof(KevRec);
    if (storage_get_blob("kev", s_tab, &len) == ESP_OK && len % sizeof(KevRec) == 0) {
        s_n = len / sizeof(KevRec);
    }
    ESP_LOGI(TAG, "Каталог CISA KEV: збережено записів Fortinet %u", (unsigned)s_n);
}

void kev_update()
{
    const int64_t now = esp_timer_get_time() / 1000;
    if (s_next_ms && now < s_next_ms) {
        return;
    }
    s_next_ms = now + cfg::kKevRetryMs;   // вдалося — нижче буде доба
    KevScan *s = static_cast<KevScan *>(ps_alloc(sizeof(KevScan)));
    if (!s) {
        ESP_LOGW(TAG, "Каталог CISA KEV: мало пам'яті — повтор пізніше");
        return;
    }
    memset(s, 0, sizeof(*s));
    char err[96] = "";
    const int st = https_get(cfg::kKevUrl, kev_chunk, s, err, sizeof(err));
    char he[160] = "";
    if (st != 200) {
        snprintf(he, sizeof(he), "HTTP %d %s", st, err);
    } else if (!s->closed) {
        snprintf(he, sizeof(he), "документ незавершений (записів %d)", s->items);
    } else if (!s->n) {
        snprintf(he, sizeof(he), "у каталозі немає записів Fortinet (усього записів %d)", s->items);
    }
    if (he[0]) {
        ESP_LOGW(TAG, "Каталог CISA KEV: %s — повтор не раніше ніж за %u хв", he, (unsigned)(cfg::kKevRetryMs / 60000));
        health_report(kSrcKev, false, he, st == 200);
        free(s);
        return;
    }
    s_next_ms = now + cfg::kKevEveryMs;
    bool changed;
    {
        Guard g;
        changed = s->n != s_n || memcmp(s_tab, s->out, s->n * sizeof(KevRec)) != 0;
        if (changed) {
            memcpy(s_tab, s->out, s->n * sizeof(KevRec));
            s_n = s->n;
        }
    }
    if (changed && storage_set_blob("kev", s->out, s->n * sizeof(KevRec)) != ESP_OK) {
        ESP_LOGW(TAG, "Каталог CISA KEV не збережено — після перезапуску завантажиться знову");
    }
    health_report(kSrcKev, true, nullptr);
    ESP_LOGI(TAG, "Каталог CISA KEV: записів Fortinet %u з %d%s", (unsigned)s->n, s->items, changed ? " (оновлено)" : "");
    if (s->skipped) {
        ESP_LOGW(TAG, "Каталог CISA KEV: не збережено записів Fortinet: %d", s->skipped);
    }
    free(s);
}

bool kev_find(const char *id, const char *cves, KevHit *hit)
{
    uint16_t fy = 0;
    uint32_t fn = 0;
    if (id && !num_parse(id, "FG-IR-", &fy, &fn)) {
        fy = 0;
    }
    if (hit) {
        *hit = {};
    }
    bool found = false;
    Guard g;
    for (size_t i = 0; i < s_n; i++) {
        const KevRec &r = s_tab[i];
        bool is = fy && r.fg_y == fy && r.fg_n == fn;
        for (const char *p = cves ? strstr(cves, "CVE-") : nullptr; p && !is; p = strstr(p + 4, "CVE-")) {
            uint16_t y;
            uint32_t n;
            is = num_parse(p, "CVE-", &y, &n) && y == r.cve_y && n == r.cve_n;
        }
        if (!is) {
            continue;
        }
        found = true;
        if (!hit) {
            break;
        }
        char c[32];
        snprintf(c, sizeof(c), "%sCVE-%u-%04u", hit->cves[0] ? ", " : "", (unsigned)r.cve_y, (unsigned)r.cve_n);
        if (strlen(hit->cves) + strlen(c) < sizeof(hit->cves)) {
            util_append(hit->cves, sizeof(hit->cves), "%s", c);
        }
        if (r.added && (!hit->added || r.added < hit->added)) {
            hit->added = r.added;
        }
    }
    return found;
}

size_t kev_count()
{
    Guard g;
    return s_n;
}

uint32_t kev_version()
{
    Guard g;
    uint32_t h = 2166136261u;   // FNV-1a
    const uint8_t *b = reinterpret_cast<const uint8_t *>(s_tab);
    for (size_t i = 0; i < s_n * sizeof(KevRec); i++) {
        h = (h ^ b[i]) * 16777619u;
    }
    return h;
}
