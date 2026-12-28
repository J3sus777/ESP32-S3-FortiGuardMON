#include "health.h"

#include <atomic>
#include <cstdio>
#include <cstring>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "config.h"
#include "https.h"
#include "ota.h"
#include "storage.h"
#include "telegram.h"
#include "time_sync.h"
#include "util.h"

static const char *TAG = "health";

struct SrcDef {
    const char *id;       // у /api/status: за ним сторінка вибирає групу й пояснення
    const char *name;     // у веб-інтерфейсі й сповіщеннях
    const char *what;     // що не надходить
    const char *url;      // показується у сповіщеннях і підказці
    const char *test;     // «Перевірка синхронізації»: що завантажити (nullptr — не перевіряється окремо)
    const char *marker;   // і що порахувати у відповіді (записи)
    const char *site = nullptr;   // посилання на вкладці «Стан», якщо це не url
};
static const SrcDef kSrc[kSrcCount] = {
    {"fw", "Прошивки (Product Firmware)", "сповіщення про нові прошивки", cfg::kFwFeedUrl, cfg::kFwFeedUrl, "<item>"},
    {"ps", "Загальний список вразливостей (FortiGuard PSIRT)", "сповіщення про нові вразливості", cfg::kPsirtFeedUrl,
     cfg::kPsirtFeedUrl, "<item>"},
    {"lc", "Життєвий цикл (Product Lifecycle)", "дати кінця підтримки гілок", cfg::kLifecycleUrl, cfg::kLifecycleUrl,
     "<item>"},
    {"docs", "Документація (docs.fortinet.com)", "версії старіших гілок, дати Release Notes і FortiLink Compatibility",
     cfg::kDocsBaseUrl, cfg::kFswDocsUrl, "/document/fortiswitch/"},
    {"list", "Вразливості прошивок (FortiGuard)", "звіт вразливостей і списки «Останні 5 …»",
     "https://fortiguard.fortinet.com/psirt", "https://fortiguard.fortinet.com/psirt?product=FortiOS", "fwb_id_"},
    {"csaf", "Вразливості прошивок (CSAF)", "точні продукти, CVSS і CVE у сповіщеннях про вразливості",
     "https://filestore.fortinet.com/fortiguard/psirt/", nullptr, nullptr, cfg::kPsirtFeedUrl},
    {"kev", "Вразливості, які використовують в атаках (CISA KEV)", "сповіщення про експлуатовані вразливості",
     cfg::kKevUrl, cfg::kKevUrl, "\"Fortinet\"", cfg::kKevSiteUrl},
};

// Групи «Перевірки синхронізації» (картки у веб-інтерфейсі)
static const HealthSrc kGrp0[] = {kSrcFirmware, kSrcLifecycle, kSrcDocs};
static const HealthSrc kGrp1[] = {kSrcPsirt, kSrcPsirtList, kSrcCsaf, kSrcKev};
static const HealthSrc *grp_list(int grp, int *n)
{
    *n = grp == 0 ? static_cast<int>(sizeof(kGrp0) / sizeof(kGrp0[0])) : static_cast<int>(sizeof(kGrp1) / sizeof(kGrp1[0]));
    return grp == 0 ? kGrp0 : kGrp1;
}

struct SrcState {          // зберігається в NVS ("health") — тиждень відлічується і після перезапуску
    int64_t last_ok;       // остання вдала спроба (Unix-час; 0 — ще не було)
    int64_t fail_since;    // перша з поспіль невдалих спроб (0 — остання спроба вдала)
    uint8_t alerted;       // сповіщення про тиждень без даних уже надіслано
};

// Збої формату (лише в RAM): після перезапуску стан відновиться сам, якщо формат і далі не розпізнається
struct FmtState {
    uint8_t n;             // збоїв формату без перерви в kHealthFmtResetSec
    bool alerted;
    int64_t since;         // перший збій серії
    int64_t last;          // останній збій
    char err[96];
};

static SemaphoreHandle_t s_mtx;
static SrcState s_st[kSrcCount];
static FmtState s_fmt[kSrcCount];
static char s_err[kSrcCount][96];   // остання помилка (лише в RAM)
static bool s_tried[kSrcCount];     // була спроба після запуску
static char s_mem_why[200];         // з чим проблеми з пам'яттю ("" — у нормі)
static int64_t s_mem_bad_ms = 0;    // відколи проблема (0 — немає)
static bool s_mem_alerted = false;
static char s_wd_note[96];          // причина перезапуску наглядом за задачами

struct Guard {
    Guard() { xSemaphoreTake(s_mtx, portMAX_DELAY); }
    ~Guard() { xSemaphoreGive(s_mtx); }
};

static void save()
{
    storage_set_blob("health", s_st, sizeof(s_st));
}

// Під s_mtx: джерело з проблемою (немає даних або сповіщено про зміну формату)
static bool src_bad(int i) { return s_st[i].fail_since != 0 || s_fmt[i].alerted; }
static int64_t src_since(int i) { return s_st[i].fail_since ? s_st[i].fail_since : s_fmt[i].since; }
static const char *src_err(int i) { return s_fmt[i].alerted ? s_fmt[i].err : s_err[i]; }

void health_init()
{
    s_mtx = xSemaphoreCreateMutex();
    memset(s_st, 0, sizeof(s_st));
    size_t len = sizeof(s_st);
    // Старіші прошивки зберігали менше джерел — їхній стан лишається, нові починають з нуля
    if (storage_get_blob("health", s_st, &len) != ESP_OK || len > sizeof(s_st) || len % sizeof(SrcState) != 0) {
        memset(s_st, 0, sizeof(s_st));
    }
    if (storage_get_str("wd_task", s_wd_note, sizeof(s_wd_note)) == ESP_OK && s_wd_note[0]) {
        storage_erase("wd_task");
        ESP_LOGW(TAG, "Попередній перезапуск — нагляд за задачами: %s", s_wd_note);
    }
}

static void fmt_report(HealthSrc src, const char *err, int64_t now, char *text, size_t tsize)
{
    FmtState &f = s_fmt[src];
    if (f.n && now - f.last >= cfg::kHealthFmtResetSec) {
        f.n = 0;   // попередня серія давно минула
    }
    if (!f.n) {
        f.since = now;
    }
    if (f.n < 255) {
        f.n++;
    }
    f.last = now;
    util_copy(f.err, sizeof(f.err), err && err[0] ? err : "вміст не розпізнано");
    ESP_LOGW(TAG, "%s: вміст не розпізнано (%u поспіль): %s", kSrc[src].name, (unsigned)f.n, f.err);
    if (f.alerted || f.n < cfg::kHealthFmtAlertCount) {
        return;
    }
    f.alerted = true;
    char e[200];
    util_html_escape(e, sizeof(e), f.err);
    snprintf(text, tsize,
             "⚠️ <b>%s: схоже, змінився формат даних</b>\n"
             "Джерело: <b>%s</b>\n%s\n\n"
             "Сторінка завантажується (HTTP 200), але плата не може її розібрати: %s\n\n"
             "Поки це так, %s можуть не надходити або бути неповними. Мережа тут ні до чого — "
             "потрібне оновлення прошивки.",
             cfg::kDeviceName, kSrc[src].name, kSrc[src].url, e, kSrc[src].what);
}

void health_report(HealthSrc src, bool ok, const char *err, bool fmt)
{
    if (src < 0 || src >= kSrcCount) {
        return;
    }
    const int64_t now = time_now();
    if (now <= 0) {
        return;
    }
    char text[800] = "";
    {
        Guard g;
        SrcState &s = s_st[src];
        s_tried[src] = true;
        if (ok) {
            s_err[src][0] = '\0';
            FmtState &f = s_fmt[src];
            // Серію збоїв формату завершує лише kHealthFmtResetSec без них: одна вдала сторінка з кількох
            // (у джерела їх може бути багато) ще не означає, що решта розбирається
            if (f.n && now - f.last >= cfg::kHealthFmtResetSec) {
                if (f.alerted) {
                    snprintf(text, sizeof(text), "✅ <b>%s: формат даних знову розпізнається</b>\n%s — дані розбираються.",
                             cfg::kDeviceName, kSrc[src].name);
                }
                memset(&f, 0, sizeof(f));
            }
            const bool was_failing = s.fail_since != 0;
            if (s.alerted && !text[0]) {
                char dur[48];
                util_fmt_duration(now - s.fail_since, dur, sizeof(dur));
                snprintf(text, sizeof(text),
                         "✅ <b>%s: дані знову надходять</b>\n%s — з'єднання відновлено після %s без даних.",
                         cfg::kDeviceName, kSrc[src].name, dur);
            }
            s.last_ok = now;
            s.fail_since = 0;
            s.alerted = 0;
            if (was_failing || text[0]) {
                save();
            }
            // Вдалі спроби частіші за збої — last_ok у NVS оновлюємо раз на добу
            static int64_t s_saved_ok[kSrcCount];
            if (now - s_saved_ok[src] > 86400) {
                s_saved_ok[src] = now;
                save();
            }
        } else if (fmt) {
            // Відповідь є, отже мережа в порядку: last_ok не чіпаємо, тижневий відлік не запускаємо
            fmt_report(src, err, now, text, sizeof(text));
        } else {
            util_copy(s_err[src], sizeof(s_err[src]), err && err[0] ? err : "невідома помилка");
            if (!s.fail_since) {
                s.fail_since = now;
                save();
            }
            if (!s.alerted && now - s.fail_since >= cfg::kHealthAlertSec) {
                s.alerted = 1;
                save();
                char since[24];
                char last[24];
                char e[200];
                util_fmt_datetime(s.fail_since, since, sizeof(since));
                util_fmt_datetime(s.last_ok, last, sizeof(last));
                util_html_escape(e, sizeof(e), s_err[src]);
                snprintf(text, sizeof(text),
                         "⚠️ <b>%s: немає даних понад тиждень</b>\n"
                         "Плата не може отримати дані: <b>%s</b>\n%s\n\n"
                         "Збої з %s · останнє вдале отримання: %s\nОстання помилка: %s\n\n"
                         "Поки зв'язку немає, %s не надходять. Перевірте доступ плати до інтернету "
                         "(вебфільтр, DNS, фаєрвол).",
                         cfg::kDeviceName, kSrc[src].name, kSrc[src].url, since, last, e, kSrc[src].what);
            }
        }
    }
    if (text[0]) {
        ESP_LOGW(TAG, "Сповіщення про стан джерела «%s» надіслано", kSrc[src].name);
        telegram_send(text, kTgAll);
    }
}

// Поточний стан пам'яті: why — з чим проблеми ("" — у нормі)
static void mem_check(char *why, size_t wsize)
{
    why[0] = '\0';
    const size_t fi = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    const size_t bi = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
    const size_t tp = heap_caps_get_total_size(MALLOC_CAP_SPIRAM);
    const size_t fp = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    if (fi < cfg::kMemMinFreeInternal) {
        util_append(why, wsize, "%sвнутрішньою пам'яттю (вільно %u КБ, поріг %u КБ)", why[0] ? "; " : "",
                    (unsigned)(fi / 1024), (unsigned)(cfg::kMemMinFreeInternal / 1024));
    } else if (bi < cfg::kMemMinBlockInternal) {
        util_append(why, wsize, "%sфрагментацією внутрішньої пам'яті (найбільший блок %u КБ, поріг %u КБ)",
                    why[0] ? "; " : "", (unsigned)(bi / 1024), (unsigned)(cfg::kMemMinBlockInternal / 1024));
    }
    if (!tp) {
        util_append(why, wsize, "%sPSRAM (не знайдено)", why[0] ? "; " : "");
    } else if (fp < cfg::kMemMinFreePsram) {
        util_append(why, wsize, "%sPSRAM (вільно %u КБ, поріг %u КБ)", why[0] ? "; " : "", (unsigned)(fp / 1024),
                    (unsigned)(cfg::kMemMinFreePsram / 1024));
    }
}

void health_mem_tick()
{
    char why[sizeof(s_mem_why)];
    mem_check(why, sizeof(why));
    const int64_t now = esp_timer_get_time() / 1000;
    char text[640] = "";
    {
        Guard g;
        util_copy(s_mem_why, sizeof(s_mem_why), why);
        if (why[0]) {
            if (!s_mem_bad_ms) {
                s_mem_bad_ms = now;
                ESP_LOGW(TAG, "Проблеми з %s", why);
            }
            if (!s_mem_alerted && now - s_mem_bad_ms >= cfg::kMemAlertSec * 1000) {
                s_mem_alerted = true;
                snprintf(text, sizeof(text),
                         "⚠️ <b>%s: проблеми з пам'яттю</b>\nСпостерігаються проблеми з %s понад %u хв.\n"
                         "Перевірки релізів і вразливостей можуть не вдаватися. Якщо не мине — перезавантажте плату "
                         "(вкладка «Стан»).",
                         cfg::kDeviceName, why, (unsigned)(cfg::kMemAlertSec / 60));
            }
        } else {
            if (s_mem_alerted) {
                snprintf(text, sizeof(text), "✅ <b>%s: пам'ять у нормі</b>", cfg::kDeviceName);
            }
            s_mem_bad_ms = 0;
            s_mem_alerted = false;
        }
    }
    if (text[0]) {
        ESP_LOGW(TAG, "Сповіщення про пам'ять надіслано");
        telegram_send(text, kTgAll);
    }
}

void health_json(char *buf, size_t size)
{
    char why[sizeof(s_mem_why)];
    mem_check(why, sizeof(why));   // поточний стан, не чекаючи health_mem_tick
    Guard g;
    bool all_ok = true;
    snprintf(buf, size, "{\"src\":[");
    for (int i = 0; i < kSrcCount; i++) {
        const SrcState &s = s_st[i];
        const bool ok = !src_bad(i);
        all_ok = all_ok && ok;
        char last[24] = "";
        char since[24] = "";
        char e[200];
        if (s.last_ok) {
            util_fmt_datetime(s.last_ok, last, sizeof(last));
        }
        if (!ok) {
            util_fmt_datetime(src_since(i), since, sizeof(since));
        }
        util_json_escape(e, sizeof(e), src_err(i));
        util_append(buf, size,
                    "%s{\"id\":\"%s\",\"n\":\"%s\",\"url\":\"%s\",\"site\":\"%s\",\"ok\":%s,\"tried\":%s,"
                    "\"last_ok\":\"%s\",\"since\":\"%s\",\"err\":\"%s\",\"alerted\":%s,\"fmt\":%s}",
                    i ? "," : "", kSrc[i].id, kSrc[i].name, kSrc[i].url, kSrc[i].site ? kSrc[i].site : kSrc[i].url,
                    ok ? "true" : "false", s_tried[i] ? "true" : "false", last, since, e,
                    (s.alerted || s_fmt[i].alerted) ? "true" : "false",
                    s_fmt[i].alerted ? "true" : "false");
    }
    char we[sizeof(why) * 2];
    util_json_escape(we, sizeof(we), why);
    util_append(buf, size,
                "],\"rss_ok\":%s,\"mem\":{\"ok\":%s,\"why\":\"%s\",\"free\":%u,\"total\":%u,\"min\":%u,\"blk\":%u,"
                "\"ps\":%u,\"ps_total\":%u},\"ok\":%s}",
                all_ok ? "true" : "false", why[0] ? "false" : "true", we,
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                (unsigned)heap_caps_get_total_size(MALLOC_CAP_INTERNAL),
                (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
                (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM), (unsigned)heap_caps_get_total_size(MALLOC_CAP_SPIRAM),
                all_ok && !why[0] ? "true" : "false");
}

void health_rss_text(char *buf, size_t size)
{
    Guard g;
    bool all_ok = true;
    for (int i = 0; i < kSrcCount; i++) {
        all_ok = all_ok && !src_bad(i);
    }
    if (all_ok) {
        util_copy(buf, size, "В нормі");
        return;
    }
    util_copy(buf, size, "Спостерігаються проблеми з отриманням даних: ");
    bool first = true;
    for (int i = 0; i < kSrcCount; i++) {
        if (!src_bad(i)) {
            continue;
        }
        char e[200] = "";
        if (src_err(i)[0]) {
            util_html_escape(e, sizeof(e), src_err(i));
        }
        util_append(buf, size, "%s%s%s%s%s", first ? "" : "; ", kSrc[i].name, e[0] ? " (" : "", e, e[0] ? ")" : "");
        first = false;
    }
}

// Групи джерел у /system — ті самі й у тому ж порядку, що на вкладці «Стан» (SRC у web/app.html). Other — остання:
// рядок про прошивку плати дописує build_system
static const struct {
    const char *name;
    HealthSrc src[4];
    int n;
} kSumGrp[] = {
    {"Firmware", {kSrcFirmware, kSrcLifecycle}, 2},
    {"Vulnerability", {kSrcPsirt, kSrcPsirtList, kSrcCsaf, kSrcKev}, 4},
    {"Other", {kSrcDocs}, 1},
};
static_assert(kSrcCount == 7, "нове джерело — додати в kSumGrp");

static void summary_src(int i, char *buf, size_t size);

void health_summary_text(char *buf, size_t size)
{
    char why[sizeof(s_mem_why)];
    mem_check(why, sizeof(why));
    Guard g;
    bool src_ok = true;
    bool any = false;
    for (int i = 0; i < kSrcCount; i++) {
        src_ok = src_ok && !src_bad(i);
        any = any || s_tried[i] || s_st[i].last_ok || s_st[i].fail_since;
    }
    buf[0] = '\0';
    if (!any && !why[0]) {
        util_append(buf, size, "⏳ <b>Очікування першої перевірки</b>\nПеревірка почнеться після підключення до мережі та "
                               "синхронізації часу\n");
    } else if (src_ok && !why[0]) {
        util_append(buf, size, "✅ <b>Проблем не виявлено</b>\nДані з Fortinet надходять, пам'ять у нормі, %s\n", ota_state_text());
    } else {
        util_append(buf, size, "⚠️ <b>Спостерігаються проблеми</b>\n");
        if (!src_ok) {
            util_append(buf, size, "Плата не може отримати або розібрати дані з одного або кількох джерел.\n");
        }
        if (why[0]) {
            char we[sizeof(why) * 2];
            util_html_escape(we, sizeof(we), why);
            util_append(buf, size, "Проблеми з %s.\n", we);
        }
    }
    for (const auto &grp : kSumGrp) {
        util_append(buf, size, "\n<b>%s</b>\n", grp.name);
        for (int i = 0; i < grp.n; i++) {
            summary_src(grp.src[i], buf, size);
        }
    }
    const size_t n = strlen(buf);
    if (n && buf[n - 1] == '\n') {
        buf[n - 1] = '\0';
    }
}

// Рядок джерела (під Guard)
static void summary_src(int i, char *buf, size_t size)
{
    const SrcState &s = s_st[i];
    const char *site = kSrc[i].site ? kSrc[i].site : kSrc[i].url;   // назва — посилання, як на вкладці «Стан»
    char last[24] = "";
    if (s.last_ok) {
        util_fmt_datetime(s.last_ok, last, sizeof(last));
    }
    if (!src_bad(i)) {
        // Один рядок на джерело: джерел сім, а /system має вміститися в ліміт Telegram
        util_append(buf, size, "%s <a href=\"%s\">%s</a>%s%s\n", last[0] ? "✅" : "⏳", site, kSrc[i].name,
                    last[0] ? " · " : "", last);
    } else {
        char since[24];
        char e[200] = "";
        util_fmt_datetime(src_since(i), since, sizeof(since));
        if (src_err(i)[0]) {
            util_html_escape(e, sizeof(e), src_err(i));
        }
        util_append(buf, size, "<a href=\"%s\">%s</a>\n❌ %s з %s%s%s%s%s\n", site, kSrc[i].name,
                    s_fmt[i].alerted ? "формат не розпізнається" : "збій", since, e[0] ? " · " : "", e,
                    last[0] ? " · востаннє отримано " : "", last);
    }
}

// ---------------------------------------------------------------------------
// Перевірка синхронізації (кнопка у веб-інтерфейсі)
// ---------------------------------------------------------------------------
static volatile int s_test_state[2];
static char s_test_text[2][800];   // чотири джерела PSIRT, навіть коли всі недоступні

struct Count {
    const char *marker;
    size_t mlen;
    size_t bytes;
    int items;
    char tail[32];   // кінець попереднього шматка (mlen - 1 байтів) — щоб не пропустити маркер на межі
};

static bool count_chunk(const char *d, size_t n, void *ctx)
{
    Count *c = static_cast<Count *>(ctx);
    c->bytes += n;
    const size_t tl = strlen(c->tail);
    // Маркер, що перетинає межу шматків: хвіст попереднього + початок поточного
    if (tl) {
        char join[64];
        const size_t hn = n < c->mlen - 1 ? n : c->mlen - 1;
        memcpy(join, c->tail, tl);
        memcpy(join + tl, d, hn);
        join[tl + hn] = '\0';
        for (const char *p = join; (p = strstr(p, c->marker)) != nullptr; p++) {
            if (p < join + tl && p + c->mlen > join + tl) {
                c->items++;
            }
        }
    }
    for (size_t i = 0; i + c->mlen <= n; i++) {
        if (d[i] == c->marker[0] && !memcmp(d + i, c->marker, c->mlen)) {
            c->items++;
        }
    }
    const size_t k = n < c->mlen - 1 ? n : c->mlen - 1;
    memcpy(c->tail, d + n - k, k);
    c->tail[k] = '\0';
    return true;
}

static bool test_url(HealthSrc src, char *out, size_t size)
{
    Count c = {};
    c.marker = kSrc[src].marker;
    c.mlen = strlen(c.marker);
    char err[96] = "";
    const int64_t t0 = esp_timer_get_time();
    int st = https_get(kSrc[src].test, count_chunk, &c, err, sizeof(err));
    const unsigned ms = static_cast<unsigned>((esp_timer_get_time() - t0) / 1000);
    const bool ok = st == 200 && c.items > 0;
    if (ok) {
        util_append(out, size, "✅ %s: HTTP 200, %u КБ, записів %d, %u.%u с\n", kSrc[src].name,
                    (unsigned)((c.bytes + 1023) / 1024), c.items, ms / 1000, (ms % 1000) / 100);
    } else if (st == 200) {
        util_append(out, size, "❌ %s: HTTP 200, але записів немає (%u Б)\n", kSrc[src].name, (unsigned)c.bytes);
    } else {
        util_append(out, size, "❌ %s: HTTP %d %s\n", kSrc[src].name, st, err);
    }
    char he[128];
    snprintf(he, sizeof(he), st == 200 ? "у відповіді немає записів" : "HTTP %d %s", st, err);
    health_report(src, ok, ok ? nullptr : he, st == 200);
    return ok;
}

static void test_task(void *arg)
{
    const int grp = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    char text[sizeof(s_test_text[0])] = "";
    bool ok = true;
    int n = 0;
    const HealthSrc *list = grp_list(grp, &n);
    for (int i = 0; i < n; i++) {
        if (kSrc[list[i]].test) {
            ok = test_url(list[i], text, sizeof(text)) && ok;
        }
    }
    size_t l = strlen(text);
    if (l && text[l - 1] == '\n') {
        text[l - 1] = '\0';
    }
    {
        Guard g;
        util_copy(s_test_text[grp], sizeof(s_test_text[grp]), text);
        s_test_state[grp] = ok ? 2 : 3;
    }
    ESP_LOGI(TAG, "Перевірка синхронізації: %s", text);
    vTaskDelete(nullptr);
}

bool health_test_start(int grp)
{
    if (grp < 0 || grp > 1) {
        return false;
    }
    {
        Guard g;
        if (s_test_state[grp] == 1) {
            return false;
        }
        s_test_state[grp] = 1;
        s_test_text[grp][0] = '\0';
    }
    if (xTaskCreate(test_task, "synctest", cfg::kSyncTestStack, reinterpret_cast<void *>(static_cast<intptr_t>(grp)),
                    3, nullptr) != pdPASS) {
        Guard g;
        s_test_state[grp] = 3;
        util_copy(s_test_text[grp], sizeof(s_test_text[grp]), "не вдалося запустити (мало пам'яті)");
    }
    return true;
}

int health_test_result(int grp, char *text, size_t size)
{
    if (grp < 0 || grp > 1) {
        return 0;
    }
    Guard g;
    util_copy(text, size, s_test_text[grp]);
    return s_test_state[grp];
}

bool health_send_test(int grp)
{
    if (grp < 0 || grp > 1 || !telegram_configured()) {
        return false;
    }
    char text[1800];
    snprintf(text, sizeof(text), "🧪 <b>Тестове повідомлення · Синхронізація з %s</b>\n\n",
             grp == 0 ? "support.fortinet.com" : "FortiGuard PSIRT");
    int n = 0;
    const HealthSrc *list = grp_list(grp, &n);
    {
        Guard g;
        for (int i = 0; i < n; i++) {
            const int k = list[i];
            const SrcState &s = s_st[k];
            char last[24];
            util_fmt_datetime(s.last_ok, last, sizeof(last));
            if (!src_bad(k)) {
                util_append(text, sizeof(text), "✅ %s — в нормі, отримано %s\n", kSrc[k].name, s.last_ok ? last : "—");
            } else {
                char since[24];
                char e[200];
                util_fmt_datetime(src_since(k), since, sizeof(since));
                util_html_escape(e, sizeof(e), src_err(k));
                util_append(text, sizeof(text), "❌ %s — %s з %s (%s), востаннє отримано %s\n", kSrc[k].name,
                            s_fmt[k].alerted ? "формат не розпізнається" : "збій", since, e[0] ? e : "помилка",
                            s.last_ok ? last : "—");
            }
        }
    }
    util_append(text, sizeof(text), "\nСюди надходитимуть %s.",
                grp == 0 ? "сповіщення про нові прошивки й Release Notes" : "сповіщення про нові вразливості");
    return telegram_send(text, kTgAll);
}

// ---------------------------------------------------------------------------
// Нагляд за задачами
// ---------------------------------------------------------------------------
struct TaskDef {
    const char *name;
    uint32_t limit_sec;
};
static const TaskDef kTask[kTaskCount] = {
    {"перевірка релізів і вразливостей", cfg::kWdFortiosSec},
    {"Telegram", cfg::kWdTelegramSec},
    {"Telegram (отримання команд)", cfg::kWdTelegramSec},
    {"звіт вразливостей", cfg::kWdJobSec},
    {"«Останні 5 …» з FortiGuard", cfg::kWdJobSec},
    {"оновлення прошивки", cfg::kWdJobSec},
};
static std::atomic<int64_t> s_beat_ms[kTaskCount];   // 0 — нагляд вимкнено

void health_task_beat(HealthTask t)
{
    if (t >= 0 && t < kTaskCount) {
        const int64_t now = esp_timer_get_time() / 1000;
        s_beat_ms[t] = now ? now : 1;
    }
}

void health_task_done(HealthTask t)
{
    if (t >= 0 && t < kTaskCount) {
        s_beat_ms[t] = 0;
    }
}

void health_task_tick()
{
    const int64_t now = esp_timer_get_time() / 1000;
    for (int i = 0; i < kTaskCount; i++) {
        const int64_t b = s_beat_ms[i];
        if (!b || now - b < static_cast<int64_t>(kTask[i].limit_sec) * 1000) {
            continue;
        }
        char note[sizeof(s_wd_note)];
        snprintf(note, sizeof(note), "задача «%s» не відповідала %u хв", kTask[i].name,
                 (unsigned)((now - b) / 60000));
        ESP_LOGE(TAG, "Нагляд за задачами: %s — перезапуск", note);
        storage_set_str("wd_task", note);   // повідомлення про запуск після перезапуску покаже причину
        vTaskDelay(pdMS_TO_TICKS(500));     // дати логу вийти
        esp_restart();
    }
}

const char *health_watchdog_note() { return s_wd_note; }
