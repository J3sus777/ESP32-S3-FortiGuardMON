// HTTPS GET з потоковим читанням. Одночасно — лише одне TLS-рукостискання (м'ютекс tls_lock).
#pragma once

#include <cstddef>

// Порція тіла відповіді; повернути false — зупинити читання (не помилка)
typedef bool (*HttpsChunkCb)(const char *data, size_t len, void *ctx);

void https_init();
void tls_lock();
void tls_unlock();

// Повертає HTTP-статус (після переадресацій) або -1 при мережевій помилці.
// err (необов'язково) — короткий опис помилки.
int https_get(const char *url, HttpsChunkCb cb, void *ctx, char *err = nullptr, size_t err_size = 0);
