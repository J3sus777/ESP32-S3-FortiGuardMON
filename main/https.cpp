#include "https.h"

#include <cstdio>
#include <cstdlib>

#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "config.h"

static const char *TAG = "https";
static SemaphoreHandle_t s_tls;

void https_init()
{
    s_tls = xSemaphoreCreateMutex();
    configASSERT(s_tls);
}

// Послідовні завантаження задачі перевірки (Telegram має власне з'єднання і цей м'ютекс не використовує)
void tls_lock() { xSemaphoreTake(s_tls, portMAX_DELAY); }
void tls_unlock() { xSemaphoreGive(s_tls); }

static void set_err(char *err, size_t size, const char *fmt, const char *arg)
{
    if (err && size) {
        snprintf(err, size, fmt, arg);
    }
}

int https_get(const char *url, HttpsChunkCb cb, void *ctx, char *err, size_t err_size)
{
    constexpr size_t kBuf = 2048;
    char *buf = static_cast<char *>(heap_caps_malloc(kBuf, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!buf) {
        set_err(err, err_size, "%s", "мало пам'яті");
        return -1;
    }
    esp_http_client_config_t c = {};
    c.url = url;
    c.timeout_ms = cfg::kHttpTimeoutMs;
    c.crt_bundle_attach = esp_crt_bundle_attach;
    c.user_agent = cfg::kUserAgent;
    c.buffer_size = 2048;
    c.buffer_size_tx = 1024;
    c.disable_auto_redirect = true;   // переадресації — вручну нижче (потоковий режим)
    // Лише IPv4: у мережі без IPv6 спроба з'єднатися на AAAA-адресу (endoflife.date) зависає до таймауту
    c.addr_type = HTTP_ADDR_TYPE_INET;

    tls_lock();
    esp_http_client_handle_t h = esp_http_client_init(&c);
    int status = -1;
    if (!h) {
        set_err(err, err_size, "%s", "esp_http_client_init: мало пам'яті");
    }
    for (int redirect = 0; h && redirect < 4; redirect++) {
        esp_err_t e = esp_http_client_open(h, 0);
        if (e != ESP_OK) {
            set_err(err, err_size, "з'єднання: %s", esp_err_to_name(e));
            break;
        }
        if (esp_http_client_fetch_headers(h) < 0) {
            set_err(err, err_size, "%s", "немає відповіді сервера");
            esp_http_client_close(h);
            break;
        }
        status = esp_http_client_get_status_code(h);
        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            // Тіло переадресації не потрібне
            while (esp_http_client_read(h, buf, kBuf) > 0) {
            }
            esp_http_client_set_redirection(h);
            esp_http_client_close(h);
            status = -1;
            continue;
        }
        if (status == 200) {
            for (;;) {
                int r = esp_http_client_read(h, buf, kBuf);
                if (r < 0) {
                    set_err(err, err_size, "%s", "обрив під час читання");
                    status = -1;
                    break;
                }
                if (r == 0) {
                    // 0 — і кінець тіла, і закрите сервером з'єднання (FIN) посеред нього. Обірвану сторінку
                    // не можна віддавати як цілу: у ній просто немає частини рядків (довжину видно з
                    // Content-Length або chunked; без них — читаємо до закриття, як і раніше)
                    if ((esp_http_client_is_chunked_response(h) || esp_http_client_get_content_length(h) >= 0) &&
                        !esp_http_client_is_complete_data_received(h)) {
                        set_err(err, err_size, "%s", "сервер обірвав відповідь");
                        status = -1;
                    }
                    break;   // кінець тіла
                }
                if (!cb(buf, static_cast<size_t>(r), ctx)) {
                    break;
                }
            }
        } else {
            char s[8];
            snprintf(s, sizeof(s), "%d", status);
            set_err(err, err_size, "HTTP %s", s);
        }
        esp_http_client_close(h);
        break;
    }
    if (h) {
        esp_http_client_cleanup(h);
    }
    tls_unlock();
    free(buf);
    ESP_LOGI(TAG, "GET %s -> %d (internal heap: %u, мін. %u)", url, status,
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
    return status;
}
