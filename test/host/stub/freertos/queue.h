// Заглушка FreeRTOS для host-тестів: черга в пам'яті; повна — одразу pdFALSE, без очікування
#pragma once

#include <deque>
#include <vector>

#include "freertos/FreeRTOS.h"

struct StubQueue {
    size_t cap;
    size_t item;
    std::deque<std::vector<unsigned char>> q;
};
typedef StubQueue *QueueHandle_t;
inline QueueHandle_t xQueueCreate(UBaseType_t cap, UBaseType_t item)
{
    static std::deque<StubQueue> all;
    all.push_back({cap, item, {}});
    return &all.back();
}
inline BaseType_t xQueueSend(QueueHandle_t q, const void *p, TickType_t)
{
    if (q->q.size() >= q->cap) {
        return pdFALSE;
    }
    const unsigned char *b = static_cast<const unsigned char *>(p);
    q->q.emplace_back(b, b + q->item);
    return pdTRUE;
}
inline BaseType_t xQueueReceive(QueueHandle_t q, void *p, TickType_t)
{
    if (q->q.empty()) {
        return pdFALSE;
    }
    std::vector<unsigned char> &f = q->q.front();
    unsigned char *o = static_cast<unsigned char *>(p);
    for (size_t i = 0; i < f.size(); i++) {
        o[i] = f[i];
    }
    q->q.pop_front();
    return pdTRUE;
}
inline UBaseType_t uxQueueMessagesWaiting(QueueHandle_t q) { return static_cast<UBaseType_t>(q->q.size()); }
