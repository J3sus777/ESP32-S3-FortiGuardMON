// Заглушка FreeRTOS для host-тестів: повторне взяття м'ютекса на платі — взаємне блокування, тут — abort
#pragma once

#include <deque>

#include "freertos/FreeRTOS.h"

typedef int *SemaphoreHandle_t;
inline SemaphoreHandle_t xSemaphoreCreateMutex()
{
    static std::deque<int> all;   // окремий стан кожного м'ютекса; адреси в deque не змінюються
    all.push_back(0);
    return &all.back();
}
inline BaseType_t xSemaphoreTake(SemaphoreHandle_t m, TickType_t)
{
    configASSERT(*m == 0);
    *m = 1;
    return pdTRUE;
}
inline BaseType_t xSemaphoreGive(SemaphoreHandle_t m)
{
    configASSERT(*m == 1);
    *m = 0;
    return pdTRUE;
}
