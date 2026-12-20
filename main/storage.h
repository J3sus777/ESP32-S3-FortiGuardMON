// Збереження в NVS (namespace cfg::kNvsNamespace). Безпечно з будь-якої задачі.
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

esp_err_t storage_init();
esp_err_t storage_erase_all();   // повне скидання: стирає весь розділ NVS (зокрема Wi-Fi)   // nvs_flash_init (зі стиранням, якщо формат змінився)

esp_err_t storage_get_str(const char *key, char *buf, size_t size);   // ESP_ERR_NVS_NOT_FOUND — немає
esp_err_t storage_set_str(const char *key, const char *v);
esp_err_t storage_get_i64(const char *key, int64_t *v);
esp_err_t storage_set_i64(const char *key, int64_t v);
esp_err_t storage_get_u32(const char *key, uint32_t *v);
esp_err_t storage_set_u32(const char *key, uint32_t v);
// size: на вході — розмір буфера, на виході — прочитано
esp_err_t storage_get_blob(const char *key, void *buf, size_t *size);
esp_err_t storage_set_blob(const char *key, const void *buf, size_t size);
esp_err_t storage_erase(const char *key);
