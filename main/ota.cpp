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
#include "https.h"
#include "net.h"
#include "telegram.h"
#include "util.h"

static const char *TAG = "ota";

static std::atomic<int> s_state{kOtaIdle};
static std::atomic<int> s_progress{0};
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static char s_msg[200];
static char s_latest[24];

static void set_status(int state, const char *msg)
{
    taskENTER_CRITICAL(&s_mux);
    util_copy(s_msg, sizeof(s_msg), msg);
    taskEXIT_CRITICAL(&s_mux);
    s_state = state;
    ESP_LOGI(TAG, "%s", msg);
}

static void set_latest(const char *v)
{
    taskENTER_CRITICAL(&s_mux);
    util_copy(s_latest, sizeof(s_latest), v);
    taskEXIT_CRITICAL(&s_mux);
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
static bool fetch_latest(char *tag, size_t tag_size, char *url, size_t url_size)
{
    Body b = {static_cast<char *>(heap_caps_malloc(cfg::kOtaJsonMax, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)), 0,
              cfg::kOtaJsonMax, false};
    if (!b.buf) {
        set_status(kOtaError, "Мало пам'яті");
        return false;
    }
    b.buf[0] = '\0';
    char api[160];
    snprintf(api, sizeof(api), "https://api.github.com/repos/%s/releases/latest", cfg::kOtaRepo);
    char err[64] = "";
    int st = https_get(api, body_cb, &b, err, sizeof(err));
    bool ok = false;
    char m[200];
    if (st == 404) {
        set_status(kOtaError, "На GitHub ще немає випусків прошивки");
    } else if (st != 200) {
        snprintf(m, sizeof(m), "GitHub недоступний: %s", err[0] ? err : "немає відповіді");
        set_status(kOtaError, m);
    } else if (b.overflow) {
        set_status(kOtaError, "Завелика відповідь GitHub");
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
        if (!cJSON_IsString(t)) {
            set_status(kOtaError, "Не вдалося розібрати відповідь GitHub");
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
        snprintf(m, sizeof(m), "Не вдалося почати завантаження: %s", esp_err_to_name(e));
        set_status(kOtaError, m);
        return false;
    }
    // Чи це прошивка саме цього проєкту
    esp_app_desc_t d = {};
    if (esp_https_ota_get_img_desc(h, &d) != ESP_OK ||
        strncmp(d.project_name, esp_app_get_description()->project_name, sizeof(d.project_name)) != 0) {
        esp_https_ota_abort(h);
        set_status(kOtaError, "Файл на GitHub — не прошивка FortiGuard Monitor");
        return false;
    }
    for (;;) {
        e = esp_https_ota_perform(h);
        if (e != ESP_ERR_HTTPS_OTA_IN_PROGRESS) {
            break;
        }
        const int total = esp_https_ota_get_image_size(h);
        const int got = esp_https_ota_get_image_len_read(h);
        if (total > 0) {
            s_progress = static_cast<int>(static_cast<int64_t>(got) * 100 / total);
        }
    }
    if (e != ESP_OK || !esp_https_ota_is_complete_data_received(h)) {
        esp_https_ota_abort(h);
        snprintf(m, sizeof(m), "Завантаження обірвалося: %s", esp_err_to_name(e));
        set_status(kOtaError, m);
        return false;
    }
    e = esp_https_ota_finish(h);
    if (e != ESP_OK) {
        snprintf(m, sizeof(m), "%s", e == ESP_ERR_OTA_VALIDATE_FAILED ? "Прошивка пошкоджена — не встановлено"
                                                                        : "Не вдалося записати прошивку");
        set_status(kOtaError, m);
        return false;
    }
    s_progress = 100;
    return true;
}

static void ota_task(void *)
{
    const char *cur = esp_app_get_description()->version;
    char tag[24] = "";
    char *url = static_cast<char *>(heap_caps_malloc(cfg::kOtaUrlMax, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    char m[200];
    if (!url) {
        set_status(kOtaError, "Мало пам'яті");
    } else if (!g_have_ip) {
        set_status(kOtaError, "Немає підключення до мережі");
    } else if (fetch_latest(tag, sizeof(tag), url, cfg::kOtaUrlMax)) {
        set_latest(tag);
        if (!is_newer(tag, cur)) {
            snprintf(m, sizeof(m), "Встановлено найновішу версію (%s)", cur);
            set_status(kOtaLatest, m);
        } else if (!url[0]) {
            snprintf(m, sizeof(m), "У випуску %s немає файлу %s", tag, cfg::kOtaAsset);
            set_status(kOtaError, m);
        } else {
            snprintf(m, sizeof(m), "Завантажую %s…", tag);
            s_progress = 0;
            set_status(kOtaDownloading, m);
            tls_lock();   // одне TLS-з'єднання за раз (задача перевірки чекає)
            const bool ok = download(url);
            tls_unlock();
            if (ok) {
                snprintf(m, sizeof(m), "Встановлено %s. Перезапуск…", tag);
                set_status(kOtaDone, m);
                char tg[160];
                snprintf(tg, sizeof(tg), "⬆️ <b>Прошивку оновлено</b>: %s → %s. Перезапуск…", cur, tag);
                telegram_send(tg, kTgOwner);
                vTaskDelay(pdMS_TO_TICKS(cfg::kOtaRestartDelayMs));   // веб-інтерфейс і Telegram встигають
                esp_restart();
            }
        }
    }
    free(url);
    vTaskDelete(nullptr);
}

bool ota_start()
{
    const int st = s_state;
    if (st == kOtaChecking || st == kOtaDownloading || st == kOtaDone) {
        return false;
    }
    s_progress = 0;
    set_status(kOtaChecking, "Перевіряю наявність оновлення…");
    if (xTaskCreate(ota_task, "ota", cfg::kOtaStack, nullptr, 3, nullptr) != pdPASS) {
        set_status(kOtaError, "Не вдалося запустити оновлення: мало пам'яті");
        return false;
    }
    return true;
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

void ota_tick()
{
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
