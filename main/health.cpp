#include "health.h"

#include <cstdio>
#include <cstring>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "config.h"
#include "https.h"
#include "storage.h"
#include "telegram.h"
#include "time_sync.h"
#include "util.h"

static const char *TAG = "health";

struct SrcDef {
    const char *name;   // у веб-інтерфейсі й сповіщеннях
    const char *what;   // що не надходить
    const char *url;
};
static const SrcDef kSrc[kSrcCount] = {
    {"Прошивки (support.fortinet.com)", "сповіщення про нові прошивки", cfg::kFwFeedUrl},
    {"Вразливості (FortiGuard PSIRT)", "сповіщення про нові вразливості", cfg::kPsirtFeedUrl},
    {"Життєвий цикл (Product Lifecycle)", "дати кінця підтримки гілок", cfg::kLifecycleUrl},
};

struct SrcState {          // зберігається в NVS ("health") — тиждень відлічується і після перезапуску
    int64_t last_ok;       // остання вдала спроба (Unix-час; 0 — ще не було)
    int64_t fail_since;    // перша з поспіль невдалих спроб (0 — остання спроба вдала)
    uint8_t alerted;       // сповіщення про тиждень без даних уже надіслано
};

static SemaphoreHandle_t s_mtx;
static SrcState s_st[kSrcCount];
static char s_err[kSrcCount][96];   // остання помилка (лише в RAM)
static bool s_tried[kSrcCount];     // була спроба після запуску
static char s_mem_why[200];         // з чим проблеми з пам'яттю ("" — у нормі)
static int64_t s_mem_bad_ms = 0;    // відколи проблема (0 — немає)
static bool s_mem_alerted = false;

struct Guard {
    Guard() { xSemaphoreTake(s_mtx, portMAX_DELAY); }
    ~Guard() { xSemaphoreGive(s_mtx); }
};

static void save()
{
    storage_set_blob("health", s_st, sizeof(s_st));
}

void health_init()
{
    s_mtx = xSemaphoreCreateMutex();
    size_t len = sizeof(s_st);
    if (storage_get_blob("health", s_st, &len) != ESP_OK || len != sizeof(s_st)) {
        memset(s_st, 0, sizeof(s_st));
    }
}

void health_report(HealthSrc src, bool ok, const char *err)
{
    if (src < 0 || src >= kSrcCount) {
        return;
    }
    const int64_t now = time_now();
    if (now <= 0) {
        return;
    }
    char text[700] = "";
    {
        Guard g;
        SrcState &s = s_st[src];
        s_tried[src] = true;
        if (ok) {
            s_err[src][0] = '\0';
            const bool was_failing = s.fail_since != 0;
            if (s.alerted) {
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
        ESP_LOGW(TAG, "%s", ok ? "Джерело даних відновилося — сповіщення надіслано"
                               : "Джерело даних недоступне тиждень — сповіщення надіслано");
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
        const bool ok = s.fail_since == 0;
        all_ok = all_ok && ok;
        char last[24] = "";
        char since[24] = "";
        char e[200];
        if (s.last_ok) {
            util_fmt_datetime(s.last_ok, last, sizeof(last));
        }
        if (s.fail_since) {
            util_fmt_datetime(s.fail_since, since, sizeof(since));
        }
        util_json_escape(e, sizeof(e), s_err[i]);
        util_append(buf, size,
                    "%s{\"n\":\"%s\",\"url\":\"%s\",\"ok\":%s,\"tried\":%s,\"last_ok\":\"%s\",\"since\":\"%s\","
                    "\"err\":\"%s\",\"alerted\":%s}",
                    i ? "," : "", kSrc[i].name, kSrc[i].url, ok ? "true" : "false", s_tried[i] ? "true" : "false",
                    last, since, e, s.alerted ? "true" : "false");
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
        all_ok = all_ok && s_st[i].fail_since == 0;
    }
    if (all_ok) {
        util_copy(buf, size, "В нормі");
        return;
    }
    util_copy(buf, size, "Спостерігаються проблеми з отриманням даних: ");
    bool first = true;
    for (int i = 0; i < kSrcCount; i++) {
        if (s_st[i].fail_since == 0) {
            continue;
        }
        char e[200] = "";
        if (s_err[i][0]) {
            util_html_escape(e, sizeof(e), s_err[i]);
        }
        util_append(buf, size, "%s%s%s%s%s", first ? "" : "; ", kSrc[i].name, e[0] ? " (" : "", e, e[0] ? ")" : "");
        first = false;
    }
}

void health_summary_text(char *buf, size_t size)
{
    char why[sizeof(s_mem_why)];
    mem_check(why, sizeof(why));
    Guard g;
    bool src_ok = true;
    bool any = false;
    for (int i = 0; i < kSrcCount; i++) {
        src_ok = src_ok && s_st[i].fail_since == 0;
        any = any || s_tried[i] || s_st[i].last_ok || s_st[i].fail_since;
    }
    buf[0] = '\0';
    if (!any && !why[0]) {
        util_append(buf, size, "⏳ <b>Очікування першої перевірки</b>\nПеревірка почнеться після підключення до мережі та "
                               "синхронізації часу\n");
    } else if (src_ok && !why[0]) {
        util_append(buf, size, "✅ <b>Проблем не виявлено</b>\nДані з Fortinet надходять, пам'ять у нормі\n");
    } else {
        util_append(buf, size, "⚠️ <b>Спостерігаються проблеми</b>\n");
        if (!src_ok) {
            util_append(buf, size, "Плата не може отримати дані з одного або кількох джерел.\n");
        }
        if (why[0]) {
            char we[sizeof(why) * 2];
            util_html_escape(we, sizeof(we), why);
            util_append(buf, size, "Проблеми з %s.\n", we);
        }
    }
    for (int i = 0; i < kSrcCount; i++) {
        const SrcState &s = s_st[i];
        char last[24] = "";
        if (s.last_ok) {
            util_fmt_datetime(s.last_ok, last, sizeof(last));
        }
        if (s.fail_since == 0) {
            util_append(buf, size, "%s\n%s%s\n", kSrc[i].name, last[0] ? "✅ отримано " : "—", last);
        } else {
            char since[24];
            char e[200] = "";
            util_fmt_datetime(s.fail_since, since, sizeof(since));
            if (s_err[i][0]) {
                util_html_escape(e, sizeof(e), s_err[i]);
            }
            util_append(buf, size, "%s\n❌ збій з %s%s%s%s%s\n", kSrc[i].name, since, e[0] ? " · " : "", e,
                        last[0] ? " · востаннє отримано " : "", last);
        }
    }
    const size_t n = strlen(buf);
    if (n && buf[n - 1] == '\n') {
        buf[n - 1] = '\0';
    }
}

// ---------------------------------------------------------------------------
// Перевірка синхронізації (кнопка у веб-інтерфейсі)
// ---------------------------------------------------------------------------
static volatile int s_test_state[2];
static char s_test_text[2][400];

struct Count {
    size_t bytes;
    int items;
    char tail[8];   // кінець попереднього шматка — щоб не пропустити "<item>" на межі
};

static bool count_chunk(const char *d, size_t n, void *ctx)
{
    Count *c = static_cast<Count *>(ctx);
    c->bytes += n;
    char join[16 + 1];
    // межа шматків: хвіст попереднього + початок поточного
    size_t tl = strlen(c->tail);
    size_t hn = n < 7 ? n : 7;
    memcpy(join, c->tail, tl);
    memcpy(join + tl, d, hn);
    join[tl + hn] = '\0';
    for (const char *p = join; (p = strstr(p, "<item>")) != nullptr; p++) {
        if (p < join + tl && p + 6 > join + tl) {
            c->items++;   // лише ті, що перетинають межу
        }
    }
    for (size_t i = 0; i + 6 <= n; i++) {
        if (d[i] == '<' && !memcmp(d + i, "<item>", 6)) {
            c->items++;
        }
    }
    size_t k = n < 5 ? n : 5;
    memcpy(c->tail, d + n - k, k);
    c->tail[k] = '\0';
    return true;
}

static bool test_url(HealthSrc src, char *out, size_t size)
{
    Count c = {};
    char err[96] = "";
    const int64_t t0 = esp_timer_get_time();
    int st = https_get(kSrc[src].url, count_chunk, &c, err, sizeof(err));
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
    health_report(src, ok, ok ? nullptr : he);
    return ok;
}

static void test_task(void *arg)
{
    const int grp = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    char text[sizeof(s_test_text[0])] = "";
    bool ok;
    if (grp == 0) {
        ok = test_url(kSrcFirmware, text, sizeof(text));
        ok = test_url(kSrcLifecycle, text, sizeof(text)) && ok;
    } else {
        ok = test_url(kSrcPsirt, text, sizeof(text));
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
    char text[900];
    snprintf(text, sizeof(text), "🧪 <b>Тестове повідомлення · Синхронізація з %s</b>\n\n",
             grp == 0 ? "support.fortinet.com" : "FortiGuard PSIRT");
    const HealthSrc list0[] = {kSrcFirmware, kSrcLifecycle};
    const HealthSrc list1[] = {kSrcPsirt};
    const HealthSrc *list = grp == 0 ? list0 : list1;
    const int n = grp == 0 ? 2 : 1;
    {
        Guard g;
        for (int i = 0; i < n; i++) {
            const SrcState &s = s_st[list[i]];
            char last[24];
            util_fmt_datetime(s.last_ok, last, sizeof(last));
            if (!s.fail_since) {
                util_append(text, sizeof(text), "✅ %s — в нормі, отримано %s\n", kSrc[list[i]].name,
                            s.last_ok ? last : "—");
            } else {
                char since[24];
                char e[200];
                util_fmt_datetime(s.fail_since, since, sizeof(since));
                util_html_escape(e, sizeof(e), s_err[list[i]]);
                util_append(text, sizeof(text), "❌ %s — збій з %s (%s), востаннє отримано %s\n", kSrc[list[i]].name,
                            since, e[0] ? e : "помилка", s.last_ok ? last : "—");
            }
        }
    }
    util_append(text, sizeof(text), "\nСюди надходитимуть %s.",
                grp == 0 ? "сповіщення про нові прошивки й Release Notes" : "сповіщення про нові вразливості");
    return telegram_send(text, kTgAll);
}
