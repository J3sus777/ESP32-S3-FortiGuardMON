// Заглушка FreeRTOS для host-тестів: задача виконується одразу, у виклику xTaskCreate
#pragma once

#include "freertos/FreeRTOS.h"

typedef void *TaskHandle_t;
inline BaseType_t xTaskCreate(void (*fn)(void *), const char *, uint32_t, void *arg, UBaseType_t, TaskHandle_t *)
{
    fn(arg);
    return pdPASS;
}
inline void vTaskDelete(TaskHandle_t) {}
inline void vTaskDelay(TickType_t) {}
