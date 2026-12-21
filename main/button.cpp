#include "button.h"

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "config.h"
#include "esp_system.h"
#include "led.h"
#include "storage.h"

static const char *TAG = "button";

static void button_task(void *)
{
    int64_t pressed_ms = -1;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(cfg::kButtonPollMs));
        bool down = gpio_get_level(cfg::kBootButtonPin) == 0;
        int64_t now = esp_timer_get_time() / 1000;
        if (!down) {
            pressed_ms = -1;
            continue;
        }
        if (pressed_ms < 0) {
            pressed_ms = now;
        }
        // Спрацьовує під час утримання, відпускати не обов'язково
        if (now - pressed_ms >= cfg::kFactoryHoldMs) {
            // Повне скидання: Wi-Fi, пароль, PIN-код, Telegram, налаштування й історія — і перезапуск
            ESP_LOGW(TAG, "Кнопка BOOT утримується %u с: повне скидання налаштувань", (unsigned)(cfg::kFactoryHoldMs / 1000));
            led_signal_reset();
            storage_erase_all();
            vTaskDelay(pdMS_TO_TICKS(cfg::kResetBlinkShowMs));
            esp_restart();
        }
    }
}

void button_start()
{
    gpio_config_t io = {};
    io.pin_bit_mask = 1ULL << cfg::kBootButtonPin;
    io.mode = GPIO_MODE_INPUT;
    io.pull_up_en = GPIO_PULLUP_ENABLE;
    gpio_config(&io);
    xTaskCreate(button_task, "button", cfg::kButtonTaskStack, nullptr, cfg::kButtonTaskPrio, nullptr);
}
