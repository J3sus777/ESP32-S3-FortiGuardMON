#include "ota.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "config.h"
#include "health.h"
#include "https.h"
#include "net.h"
#include "storage.h"
#include "telegram.h"
#include "util.h"

static const char *TAG = "ota";

static std::atomic<int> s_state{kOtaIdle};
static std::atomic<int> s_progress{0};
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static char s_msg[200];
static char s_latest[24];                 // тег останнього релізу ("" — ще не перевіряли)
static bool s_latest_newer = false;       // він новіший за встановлену прошивку
static char s_reply[cfg::kChatIdMaxLen + 1];   // куди надіслати результат у Telegram ("" — нікуди)
static bool s_install = false;
static bool s_auto = false;               // автоматична перевірка (сповіщення про нову версію)
static std::atomic<bool> s_auto_failed{false};   // автоматична перевірка не вдалася — повтор раніше

static void set_status(int state, const char *msg)
{
    taskENTER_CRITICAL(&s_mux);
    util_copy(s_msg, sizeof(s_msg), msg);
    taskEXIT_CRITICAL(&s_mux);
    s_state = state;
    ESP_LOGI(TAG, "%s", msg);
}

static void set_latest(const char *v, bool newer)
{
    taskENTER_CRITICAL(&s_mux);
    util_copy(s_latest, sizeof(s_latest), v);
    s_latest_newer = newer;
    taskEXIT_CRITICAL(&s_mux);
}

// Результат у Telegram — у чат, звідки запит (з веб-інтерфейсу й автоматично — нікуди / власнику)
static void reply(const char *html)
{
    if (s_reply[0]) {
        telegram_send_chat(s_reply, html);
    }
}

static void fail(const char *why)
{
    char m[200];
    snprintf(m, sizeof(m), "%s: %s", s_install ? "Оновлення не вдалося" : "Не вдалося перевірити оновлення", why);
    set_status(kOtaError, m);
    if (s_auto) {
        s_auto_failed = true;
    }
    char tg[220];
    snprintf(tg, sizeof(tg), "❌ %s", m);
    reply(tg);
}

// "v1.2.3" / "1.2.3" → 1, 2, 3. false — не схоже на версію (наприклад, хеш коміту)
static bool parse_ver(const char *s, int v[3])
{
    if (*s == 'v' || *s == 'V') {
        s++;
    }
    for (int i = 0; i < 3; i++) {
        char *end = nullptr;
        long n = strtol(s, &end, 10);
        if (end == s || n < 0) {
            return false;
        }
        v[i] = static_cast<int>(n);
        s = end;
        if (i < 2) {
            if (*s != '.') {
                return false;
            }
            s++;
        }
    }
    return true;
}

// Реліз новіший за поточну прошивку? Поточна версія не схожа на X.Y.Z (зібрана не скриптом випуску) — так
static bool is_newer(const char *tag, const char *cur)
{
    int a[3], b[3];
    if (!parse_ver(tag, a)) {
        return false;
    }
    if (!parse_ver(cur, b)) {
        return true;
    }
    for (int i = 0; i < 3; i++) {
        if (a[i] != b[i]) {
            return a[i] > b[i];
        }
    }
    return false;
}

struct Body {
    char *buf;
    size_t len;
    size_t cap;
    bool overflow;
};

static bool body_cb(const char *data, size_t len, void *ctx)
{
    Body *b = static_cast<Body *>(ctx);
    if (b->len + len + 1 > b->cap) {
        b->overflow = true;
        return false;
    }
    memcpy(b->buf + b->len, data, len);
    b->len += len;
    b->buf[b->len] = '\0';
    return true;
}

// Останній реліз на GitHub: tag і адреса файлу прошивки. false — помилку вже записано в стан
static bool fetch_latest(char *tag, size_t tag_size, char *url, size_t url_size, char *notes, size_t notes_size)
{
    Body b = {static_cast<char *>(heap_caps_malloc(cfg::kOtaJsonMax, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)), 0,
              cfg::kOtaJsonMax, false};
    if (!b.buf) {
        fail("мало пам'яті");
        return false;
    }
    b.buf[0] = '\0';
    notes[0] = '\0';
    char api[160];
    snprintf(api, sizeof(api), cfg::kOtaApiFmt, cfg::kOtaRepo);
    char err[64] = "";
    int st = https_get(api, body_cb, &b, err, sizeof(err));
    bool ok = false;
    char m[200];
    if (st == 404) {
        fail("на GitHub ще немає випусків прошивки");
    } else if (st != 200) {
        snprintf(m, sizeof(m), "GitHub недоступний (%s)", err[0] ? err : "немає відповіді");
        fail(m);
    } else if (b.overflow) {
        fail("завелика відповідь GitHub");
    } else {
        cJSON *root = cJSON_Parse(b.buf);
        cJSON *t = cJSON_GetObjectItem(root, "tag_name");
        cJSON *assets = cJSON_GetObjectItem(root, "assets");
        url[0] = '\0';
        cJSON *a;
        cJSON_ArrayForEach(a, assets)
        {
            cJSON *n = cJSON_GetObjectItem(a, "name");
            cJSON *u = cJSON_GetObjectItem(a, "browser_download_url");
            if (cJSON_IsString(n) && cJSON_IsString(u) && !strcmp(n->valuestring, cfg::kOtaAsset)) {
                util_copy(url, url_size, u->valuestring);
                break;
            }
        }
        cJSON *body = cJSON_GetObjectItem(root, "body");
        if (cJSON_IsString(body)) {
            util_copy(notes, notes_size, body->valuestring);
        }
        if (!cJSON_IsString(t)) {
            fail("не вдалося розібрати відповідь GitHub");
        } else {
            util_copy(tag, tag_size, t->valuestring);
            ok = true;
        }
        cJSON_Delete(root);
    }
    free(b.buf);
    return ok;
}

// Завантажити й записати прошивку в неактивний розділ. true — записано й перевірено
static bool download(const char *url)
{
    esp_http_client_config_t hc = {};
    hc.url = url;
    hc.crt_bundle_attach = esp_crt_bundle_attach;
    hc.timeout_ms = cfg::kHttpTimeoutMs;
    hc.user_agent = cfg::kUserAgent;
    hc.buffer_size = 4096;      // заголовки відповіді сховища GitHub
    hc.buffer_size_tx = 4096;   // довга підписана адреса після переадресації
    hc.max_redirection_count = 5;
    hc.addr_type = HTTP_ADDR_TYPE_INET;
    hc.keep_alive_enable = true;
    esp_https_ota_config_t oc = {};
    oc.http_config = &hc;

    char m[200];
    esp_https_ota_handle_t h = nullptr;
    esp_err_t e = esp_https_ota_begin(&oc, &h);
    if (e != ESP_OK) {
        snprintf(m, sizeof(m), "не вдалося почати завантаження (%s)", esp_err_to_name(e));
        fail(m);
        return false;
    }
    // Чи це прошивка саме цього проєкту
    esp_app_desc_t d = {};
    if (esp_https_ota_get_img_desc(h, &d) != ESP_OK ||
        strncmp(d.project_name, esp_app_get_description()->project_name, sizeof(d.project_name)) != 0) {
        esp_https_ota_abort(h);
        fail("файл на GitHub — не прошивка FortiGuard Monitor");
        return false;
    }
    for (;;) {
        e = esp_https_ota_perform(h);
        if (e != ESP_ERR_HTTPS_OTA_IN_PROGRESS) {
            break;
        }
        health_task_beat(kTaskOta);
        const int total = esp_https_ota_get_image_size(h);
        const int got = esp_https_ota_get_image_len_read(h);
        if (total > 0) {
            s_progress = static_cast<int>(static_cast<int64_t>(got) * 100 / total);
        }
    }
    if (e != ESP_OK || !esp_https_ota_is_complete_data_received(h)) {
        esp_https_ota_abort(h);
        snprintf(m, sizeof(m), "завантаження обірвалося (%s)", esp_err_to_name(e));
        fail(m);
        return false;
    }
    e = esp_https_ota_finish(h);
    if (e != ESP_OK) {
        fail(e == ESP_ERR_OTA_VALIDATE_FAILED ? "прошивка пошкоджена — не встановлено" : "не вдалося записати прошивку");
        return false;
    }
    s_progress = 100;
    return true;
}

// Нова версія: сповіщення власнику один раз на тег (автоматична перевірка)
static void notify_new(const char *tag, const char *cur, const char *notes)
{
    char seen[24] = "";
    storage_get_str("ota_ntf", seen, sizeof(seen));
    if (!strcmp(seen, tag)) {
        return;
    }
    char esc[400] = "";
    if (notes[0]) {
        char cut[300];
        util_copy(cut, sizeof(cut), notes);
        util_html_escape(esc, sizeof(esc), cut);
    }
    char tg[700];
    snprintf(tg, sizeof(tg),
             "🆕 <b>Вийшла нова версія прошивки %s</b>\nВстановлено: %s%s%s\n\nОновити — /system → «Оновитись» "
             "або вкладка «Стан» у веб-інтерфейсі",
             tag, cur, esc[0] ? "\n\n" : "", esc);
    if (telegram_send(tg, kTgOwner)) {
        storage_set_str("ota_ntf", tag);
    }
}

static void ota_task(void *)
{
    health_task_beat(kTaskOta);
    const char *cur = esp_app_get_description()->version;
    char tag[24] = "";
    char *url = static_cast<char *>(heap_caps_malloc(cfg::kOtaUrlMax, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    char *notes = static_cast<char *>(heap_caps_malloc(cfg::kOtaNotesMax, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    char m[200];
    if (!url || !notes) {
        fail("мало пам'яті");
    } else if (!g_have_ip) {
        fail("немає підключення до мережі");
    } else if (fetch_latest(tag, sizeof(tag), url, cfg::kOtaUrlMax, notes, cfg::kOtaNotesMax)) {
        const bool newer = is_newer(tag, cur);
        set_latest(tag, newer);
        char tg[300];
        if (!newer) {
            snprintf(m, sizeof(m), "Встановлено найновішу версію (%s)", cur);
            set_status(kOtaLatest, m);
            snprintf(tg, sizeof(tg), "✅ %s", m);
            reply(tg);
        } else if (s_auto) {
            snprintf(m, sizeof(m), "Доступна нова версія %s (встановлено %s)", tag, cur);
            set_status(kOtaAvailable, m);
            notify_new(tag, cur, notes);
        } else if (!s_install) {
            snprintf(m, sizeof(m), "Доступна нова версія %s (встановлено %s)", tag, cur);
            set_status(kOtaAvailable, m);
            snprintf(tg, sizeof(tg), "🆕 %s", m);
            reply(tg);
        } else if (!url[0]) {
            snprintf(m, sizeof(m), "у випуску %s немає файлу %s", tag, cfg::kOtaAsset);
            fail(m);
        } else {
            snprintf(m, sizeof(m), "Завантажую %s…", tag);
            s_progress = 0;
            set_status(kOtaDownloading, m);
            snprintf(tg, sizeof(tg), "⬇️ Завантажую прошивку %s…", tag);
            reply(tg);
            tls_lock();   // одне TLS-з'єднання за раз (задача перевірки чекає)
            const bool ok = download(url);
            tls_unlock();
            if (ok) {
                snprintf(m, sizeof(m), "Встановлено %s. Перезапуск…", tag);
                set_status(kOtaDone, m);
                snprintf(tg, sizeof(tg), "⬆️ <b>Прошивку оновлено</b>: %s → %s. Перезапуск…", cur, tag);
                if (s_reply[0]) {
                    telegram_send_chat(s_reply, tg);
                } else {
                    telegram_send(tg, kTgOwner);
                }
                vTaskDelay(pdMS_TO_TICKS(cfg::kOtaRestartDelayMs));   // веб-інтерфейс і Telegram встигають
                esp_restart();
            }
        }
    }
    health_task_done(kTaskOta);
    free(url);
    free(notes);
    vTaskDelete(nullptr);
}

static bool start(bool install, bool automatic, const char *reply_chat)
{
    const int st = s_state;
    if (st == kOtaChecking || st == kOtaDownloading || st == kOtaDone) {
        return false;
    }
    s_install = install;
    s_auto = automatic;
    util_copy(s_reply, sizeof(s_reply), reply_chat ? reply_chat : "");
    s_progress = 0;
    set_status(kOtaChecking, "Перевіряю наявність оновлення…");
    if (xTaskCreate(ota_task, "ota", cfg::kOtaStack, nullptr, 3, nullptr) != pdPASS) {
        set_status(kOtaError, "Не вдалося запустити: мало пам'яті");
        return false;
    }
    return true;
}

bool ota_start(bool install, const char *reply_chat) { return start(install, false, reply_chat); }

void ota_version_text(char *buf, size_t size)
{
    char latest[sizeof(s_latest)];
    bool newer;
    taskENTER_CRITICAL(&s_mux);
    memcpy(latest, s_latest, sizeof(latest));
    newer = s_latest_newer;
    taskEXIT_CRITICAL(&s_mux);
    const char *cur = esp_app_get_description()->version;
    if (newer) {
        snprintf(buf, size, "%s (доступна %s)", cur, latest);
    } else if (latest[0]) {
        snprintf(buf, size, "%s (найновіша)", cur);
    } else {
        snprintf(buf, size, "%s", cur);
    }
}

void ota_status_line(char *buf, size_t size)
{
    char latest[sizeof(s_latest)];
    bool newer;
    taskENTER_CRITICAL(&s_mux);
    memcpy(latest, s_latest, sizeof(latest));
    newer = s_latest_newer;
    taskEXIT_CRITICAL(&s_mux);
    if (newer) {
        snprintf(buf, size, "⚠️ Рекомендовано оновити прошивку (доступна %s)", latest);
    } else if (latest[0]) {
        snprintf(buf, size, "✅ Актуальна прошивка");
    } else {
        snprintf(buf, size, "❔ Актуальність прошивки ще не перевірено (GitHub не відповідав)");
    }
}

void ota_health_line(char *buf, size_t size)
{
    char st[128];
    ota_status_line(st, sizeof(st));
    const char *sp = strchr(st, ' ');   // «✅ Актуальна прошивка»: знак — на початок рядка, як у джерел
    const int n = sp ? static_cast<int>(sp - st) : 0;
    char url[128];
    snprintf(url, sizeof(url), cfg::kOtaSiteFmt, cfg::kOtaRepo);
    snprintf(buf, size, "%.*s <a href=\"%s\">Прошивка плати %s</a> · %s", n, st, url, esp_app_get_description()->version,
             sp ? sp + 1 : st);
}

const char *ota_state_text()
{
    taskENTER_CRITICAL(&s_mux);
    const bool newer = s_latest_newer;
    const bool known = s_latest[0] != '\0';
    taskEXIT_CRITICAL(&s_mux);
    return newer ? "доступна нова прошивка" : known ? "прошивка актуальна" : "прошивку ще не перевірено";
}

void ota_json(char *buf, size_t size)
{
    char msg[sizeof(s_msg)];
    char latest[sizeof(s_latest)];
    taskENTER_CRITICAL(&s_mux);
    memcpy(msg, s_msg, sizeof(msg));
    memcpy(latest, s_latest, sizeof(latest));
    taskEXIT_CRITICAL(&s_mux);
    char esc[sizeof(msg) * 2];
    char cur[64];
    char lat[sizeof(latest) * 2];
    util_json_escape(esc, sizeof(esc), msg);
    util_json_escape(cur, sizeof(cur), esp_app_get_description()->version);
    util_json_escape(lat, sizeof(lat), latest);
    snprintf(buf, size, "{\"state\":%d,\"msg\":\"%s\",\"progress\":%d,\"cur\":\"%s\",\"latest\":\"%s\"}", (int)s_state, esc,
             (int)s_progress, cur, lat);
}

// Автоматична перевірка нової версії: перша — через kOtaFirstCheckSec після запуску, далі — раз на kOtaCheckEverySec
static void auto_check_tick()
{
    static int64_t s_next = cfg::kOtaFirstCheckSec;
    const int64_t up = esp_timer_get_time() / 1000000;
    if (s_auto_failed.exchange(false)) {
        s_next = up + cfg::kOtaRetrySec;   // GitHub недоступний тощо — повтор через годину, а не через добу
    }
    if (!g_have_ip || up < s_next) {
        return;
    }
    s_next = up + (start(false, true, nullptr) ? cfg::kOtaCheckEverySec : 60);
}

void ota_tick()
{
    auto_check_tick();
    static bool s_done = false;
    if (s_done) {
        return;
    }
    esp_ota_img_states_t st;
    if (esp_ota_get_state_partition(esp_ota_get_running_partition(), &st) != ESP_OK || st != ESP_OTA_IMG_PENDING_VERIFY) {
        s_done = true;   // звичайний запуск або вже підтверджена прошивка
        return;
    }
    if (!g_have_ip || esp_timer_get_time() / 1000000 < cfg::kOtaValidAfterSec) {
        return;          // ще перевіряємо: аварійний перезапуск зараз — відкат на попередню прошивку
    }
    s_done = true;
    if (esp_ota_mark_app_valid_cancel_rollback() == ESP_OK) {
        char tg[120];
        snprintf(tg, sizeof(tg), "✅ Нова прошивка %s працює — підтверджено", esp_app_get_description()->version);
        telegram_send(tg, kTgOwner);
        ESP_LOGI(TAG, "Прошивку підтверджено, відкат скасовано");
    }
}
