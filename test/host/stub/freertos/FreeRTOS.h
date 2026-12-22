// Заглушка FreeRTOS для host-тестів: одна «задача», тож м'ютекс лише перевіряє, що його не беруть двічі
#pragma once

#include <cstdint>
#include <cstdlib>

typedef int BaseType_t;
typedef unsigned UBaseType_t;
typedef uint32_t TickType_t;
#define pdTRUE 1
#define pdFALSE 0
#define pdPASS 1
#define portMAX_DELAY 0xffffffffu
#define pdMS_TO_TICKS(ms) (ms)
#define configASSERT(x)                                                                                                \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            abort();                                                                                                   \
        }                                                                                                              \
    } while (0)
