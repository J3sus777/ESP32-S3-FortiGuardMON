// FortiGuard Monitor: сповіщення в Telegram про нові релізи FortiOS (FortiGate)
#include <cstdio>
#include <cstdlib>

#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_task_wdt.h"
#include "sdkconfig.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "auth.h"
#include "button.h"
#include "config.h"
#include "fortios.h"
#include "health.h"
#include "https.h"
#include "led.h"
#include "net.h"
#include "ota.h"
#include "products.h"
#include "psirt.h"
#include "storage.h"
#include "telegram.h"
#include "time_sync.h"
#include "util.h"
#include "web_server.h"

static const char *TAG = "main";

// cJSON (розбір CSAF до 256 КБ, getUpdates) — у PSRAM, щоб не витрачати внутрішню пам'ять
static void *cjson_malloc(size_t n)
{
    void *p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : malloc(n);
}

static void log_heap()
{
    ESP_LOGI(TAG, "Пам'ять: internal %u КБ (мін. %u, блок %u), PSRAM %u КБ",
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
             (unsigned)(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL) / 1024),
             (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL) / 1024),
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024));
}

// Апаратний сторожовий таймер для головного циклу: якщо зависне він (а з ним і нагляд за іншими задачами),
// Task WDT перезапустить плату (паніка → coredump → перезапуск, причина — «сторожовий таймер задач»)
static void main_wdt_start()
{
    esp_task_wdt_config_t c = {};
    c.timeout_ms = cfg::kMainWdtSec * 1000;
#if CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU0
    c.idle_core_mask |= 1u << 0;
#endif
#if CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU1
    c.idle_core_mask |= 1u << 1;
#endif
    c.trigger_panic = true;
    esp_err_t e = esp_task_wdt_reconfigure(&c);
    if (e == ESP_OK) {
        e = esp_task_wdt_add(nullptr);
    }
    if (e != ESP_OK) {
        ESP_LOGW(TAG, "Task WDT для головного циклу не ввімкнено: %s", esp_err_to_name(e));
    }
}

extern "C" void app_main()
{
    const esp_app_desc_t *app = esp_app_get_description();
    ESP_LOGI(TAG, "%s %s (ESP-IDF %s), запуск: %s", cfg::kDeviceName, app->version, app->idf_ver,
             util_reset_reason_text());

    configASSERT(products_valid());   // таблиці продуктів узгоджені (products.cpp)
    ESP_ERROR_CHECK(storage_init());
    health_init();
    time_sync_init_tz();
    https_init();
    auth_init();
    telegram_init();
    cJSON_Hooks hooks = {cjson_malloc, free};
    cJSON_InitHooks(&hooks);
    fortios_init();
    psirt_init();

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    net_start();
    time_sync_start();
    web_server_start();
    button_start();
    led_start();
    telegram_start();
    fortios_start();

    char text[520];
    snprintf(text, sizeof(text),
             "⚡ <b>%s запущено</b>\nПрошивка %s · причина запуску: %s\nВеб-інтерфейс: http://%s.local",
             cfg::kDeviceName, app->version, util_reset_reason_text(), cfg::kMdnsHost);
    if (health_watchdog_note()[0]) {
        util_append(text, sizeof(text), "\n⚠️ Автоматичний перезапуск: %s", health_watchdog_note());
    }
    telegram_send(text, kTgOwner);
    log_heap();
    main_wdt_start();

    for (uint32_t ms = 0;; ms += cfg::kMemCheckMs) {
        vTaskDelay(pdMS_TO_TICKS(cfg::kMemCheckMs));
        esp_task_wdt_reset();
        health_task_tick();
        health_mem_tick();
        report_tick();
        ota_tick();
        web_server_idle_tick();
        if (ms % cfg::kHeapLogPeriodMs == 0) {
            log_heap();
        }
    }
}
