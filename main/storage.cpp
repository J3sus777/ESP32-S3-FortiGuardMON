#include "storage.h"

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "config.h"

static const char *TAG = "storage";
static SemaphoreHandle_t s_mtx;

namespace {
// Відкритий дескриптор NVS під м'ютексом; закривається в деструкторі
class Nvs {
public:
    explicit Nvs(nvs_open_mode_t mode)
    {
        xSemaphoreTake(s_mtx, portMAX_DELAY);
        err_ = nvs_open(cfg::kNvsNamespace, mode, &h_);
    }
    ~Nvs()
    {
        if (err_ == ESP_OK) {
            nvs_close(h_);
        }
        xSemaphoreGive(s_mtx);
    }
    Nvs(const Nvs &) = delete;
    Nvs &operator=(const Nvs &) = delete;
    bool ok() const { return err_ == ESP_OK; }
    esp_err_t err() const { return err_ == ESP_ERR_NVS_NOT_FOUND ? ESP_ERR_NVS_NOT_FOUND : err_; }
    nvs_handle_t h() const { return h_; }

private:
    nvs_handle_t h_ = 0;
    esp_err_t err_;
};
} // namespace

esp_err_t storage_init()
{
    s_mtx = xSemaphoreCreateMutex();
    configASSERT(s_mtx);
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "NVS має інший формат — стираю (%s)", esp_err_to_name(err));
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    return err;
}

esp_err_t storage_erase_all()
{
    xSemaphoreTake(s_mtx, portMAX_DELAY);   // не відпускаємо: після стирання — лише перезапуск
    esp_err_t err = nvs_flash_erase();      // сам деініціалізує розділ
    ESP_LOGW(TAG, "NVS стерто: %s", esp_err_to_name(err));
    return err;
}

esp_err_t storage_get_str(const char *key, char *buf, size_t size)
{
    buf[0] = '\0';
    Nvs n(NVS_READONLY);
    if (!n.ok()) {
        return n.err();
    }
    size_t len = size;
    esp_err_t err = nvs_get_str(n.h(), key, buf, &len);
    if (err != ESP_OK) {
        buf[0] = '\0';
    }
    return err;
}

esp_err_t storage_set_str(const char *key, const char *v)
{
    Nvs n(NVS_READWRITE);
    if (!n.ok()) {
        return n.err();
    }
    esp_err_t err = nvs_set_str(n.h(), key, v);
    return err == ESP_OK ? nvs_commit(n.h()) : err;
}

esp_err_t storage_get_i64(const char *key, int64_t *v)
{
    Nvs n(NVS_READONLY);
    return n.ok() ? nvs_get_i64(n.h(), key, v) : n.err();
}

esp_err_t storage_set_i64(const char *key, int64_t v)
{
    Nvs n(NVS_READWRITE);
    if (!n.ok()) {
        return n.err();
    }
    esp_err_t err = nvs_set_i64(n.h(), key, v);
    return err == ESP_OK ? nvs_commit(n.h()) : err;
}

esp_err_t storage_get_u32(const char *key, uint32_t *v)
{
    Nvs n(NVS_READONLY);
    return n.ok() ? nvs_get_u32(n.h(), key, v) : n.err();
}

esp_err_t storage_set_u32(const char *key, uint32_t v)
{
    Nvs n(NVS_READWRITE);
    if (!n.ok()) {
        return n.err();
    }
    esp_err_t err = nvs_set_u32(n.h(), key, v);
    return err == ESP_OK ? nvs_commit(n.h()) : err;
}

esp_err_t storage_get_blob(const char *key, void *buf, size_t *size)
{
    Nvs n(NVS_READONLY);
    return n.ok() ? nvs_get_blob(n.h(), key, buf, size) : n.err();
}

esp_err_t storage_set_blob(const char *key, const void *buf, size_t size)
{
    Nvs n(NVS_READWRITE);
    if (!n.ok()) {
        return n.err();
    }
    esp_err_t err = nvs_set_blob(n.h(), key, buf, size);
    return err == ESP_OK ? nvs_commit(n.h()) : err;
}

esp_err_t storage_erase(const char *key)
{
    Nvs n(NVS_READWRITE);
    if (!n.ok()) {
        return n.err() == ESP_ERR_NVS_NOT_FOUND ? ESP_OK : n.err();
    }
    esp_err_t err = nvs_erase_key(n.h(), key);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    return err == ESP_OK ? nvs_commit(n.h()) : err;
}
