// Заглушка ESP-IDF для host-тестів: час від запуску задає тест
#pragma once

#include <cstdint>

extern int64_t g_timer_us;
inline int64_t esp_timer_get_time() { return g_timer_us; }
