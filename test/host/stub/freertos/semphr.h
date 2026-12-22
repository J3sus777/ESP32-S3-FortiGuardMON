// Заглушка FreeRTOS для host-тестів: повторне взяття м'ютекса на платі — взаємне блокування, тут — abort
#pragma once

#include "freertos/FreeRTOS.h"

typedef int *SemaphoreHandle_t;
inline SemaphoreHandle_t xSemaphoreCreateMutex()
{
    static int taken = 0;
    return &taken;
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
