// Час: SNTP і часовий пояс Києва
#pragma once

#include <cstddef>
#include <cstdint>

void time_sync_init_tz();   // до старту мережі
void time_sync_start();     // після створення netif
bool time_is_synced();
int64_t time_now();         // Unix-час або 0, якщо ще не синхронізовано
// NTP-сервер, що відповідає ("pool.ntp.org"; якщо жоден — список і "немає відповіді")
void time_sync_server(char *buf, size_t size);
