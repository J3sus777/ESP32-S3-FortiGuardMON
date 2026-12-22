// Заглушка ESP-IDF для host-тестів: журнал вимкнено, але аргументи перевіряє компілятор
#pragma once

#include <cstdio>

#define FG_LOG_STUB(tag, ...)                                                                                          \
    do {                                                                                                               \
        (void)(tag);                                                                                                   \
        if (false) {                                                                                                   \
            printf(__VA_ARGS__);                                                                                       \
        }                                                                                                              \
    } while (0)
#define ESP_LOGE(tag, ...) FG_LOG_STUB(tag, __VA_ARGS__)
#define ESP_LOGW(tag, ...) FG_LOG_STUB(tag, __VA_ARGS__)
#define ESP_LOGI(tag, ...) FG_LOG_STUB(tag, __VA_ARGS__)
#define ESP_LOGD(tag, ...) FG_LOG_STUB(tag, __VA_ARGS__)
