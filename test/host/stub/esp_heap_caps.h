// Заглушка ESP-IDF для host-тестів: PSRAM — звичайний malloc; тест може «забрати» великі блоки
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>

#define MALLOC_CAP_SPIRAM (1 << 10)
#define MALLOC_CAP_8BIT (1 << 2)
#define MALLOC_CAP_INTERNAL (1 << 11)

inline void *heap_caps_malloc(size_t n, uint32_t) { return malloc(n); }
inline void *heap_caps_calloc(size_t n, size_t size, uint32_t) { return calloc(n, size); }
inline size_t heap_caps_get_free_size(uint32_t) { return 1024 * 1024; }
