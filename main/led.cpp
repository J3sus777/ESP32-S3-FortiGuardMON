#include "led.h"

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "led_strip.h"

#include "config.h"
#include "net.h"

static const char *TAG = "led";
static led_strip_handle_t s_strip;
static volatile bool s_resetting = false;

void led_signal_reset() { s_resetting = true; }

// Зелений — повне скидання, синій — працює точка доступу
static void set_led(bool on)
{
    if (on) {
        if (s_resetting) {
            led_strip_set_pixel(s_strip, 0, 0, cfg::kLedBrightness, 0);
        } else {
            led_strip_set_pixel(s_strip, 0, 0, 0, cfg::kLedBrightness);
        }
        led_strip_refresh(s_strip);
    } else {
        led_strip_clear(s_strip);
    }
}

static void led_task(void *)
{
    bool lit = false;
    for (;;) {
        // Перемикаємо кожні kLedBlinkMs, поки точка доступу працює; під час скидання — швидко
        bool want = (s_resetting || net_ap_active()) && !lit;
        if (want != lit) {
            set_led(want);
            lit = want;
        }
        vTaskDelay(pdMS_TO_TICKS(s_resetting ? cfg::kLedResetBlinkMs : cfg::kLedBlinkMs));
    }
}

void led_start()
{
    led_strip_config_t sc = {};
    sc.strip_gpio_num = cfg::kRgbLedPin;
    sc.max_leds = 1;
    sc.led_model = LED_MODEL_WS2812;
    sc.color_component_format = LED_STRIP_COLOR_COMPONENT_FMT_GRB;
    led_strip_rmt_config_t rc = {};
    rc.clk_src = RMT_CLK_SRC_DEFAULT;
    rc.resolution_hz = 10 * 1000 * 1000;
    esp_err_t err = led_strip_new_rmt_device(&sc, &rc, &s_strip);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Світлодіод на GPIO%d не ініціалізовано: %s", cfg::kRgbLedPin, esp_err_to_name(err));
        return;
    }
    led_strip_clear(s_strip);
    xTaskCreate(led_task, "led", cfg::kLedTaskStack, nullptr, cfg::kLedTaskPrio, nullptr);
}
