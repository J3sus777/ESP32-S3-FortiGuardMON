// Заглушка ESP-IDF для host-тестів: щоразу інше число, однакове від запуску до запуску
#pragma once

#include <cstdint>

inline uint32_t esp_random()
{
    static uint32_t x = 0x1a2b3c4d;
    x = x * 1664525u + 1013904223u;
    return x;
}
