// Заглушка ESP-IDF для host-тестів: запит виконує імітація сервера в самому тесті (esp_http_client_perform)
#pragma once

#include "esp_err.h"

typedef enum { HTTP_EVENT_ERROR, HTTP_EVENT_ON_DATA } esp_http_client_event_id_t;
typedef enum { HTTP_METHOD_GET, HTTP_METHOD_POST } esp_http_client_method_t;

typedef struct {
    esp_http_client_event_id_t event_id;
    void *data;
    int data_len;
} esp_http_client_event_t;

typedef struct {
    const char *url;
    int timeout_ms;
    esp_err_t (*crt_bundle_attach)(void *conf);
    esp_err_t (*event_handler)(esp_http_client_event_t *evt);
    int buffer_size;
    int buffer_size_tx;
    bool disable_auto_redirect;
    bool keep_alive_enable;
} esp_http_client_config_t;

typedef struct esp_http_client *esp_http_client_handle_t;

esp_http_client_handle_t esp_http_client_init(const esp_http_client_config_t *config);
esp_err_t esp_http_client_cleanup(esp_http_client_handle_t client);
esp_err_t esp_http_client_set_url(esp_http_client_handle_t client, const char *url);
esp_err_t esp_http_client_set_method(esp_http_client_handle_t client, esp_http_client_method_t method);
esp_err_t esp_http_client_set_header(esp_http_client_handle_t client, const char *key, const char *value);
esp_err_t esp_http_client_delete_header(esp_http_client_handle_t client, const char *key);
esp_err_t esp_http_client_set_post_field(esp_http_client_handle_t client, const char *data, int len);
esp_err_t esp_http_client_perform(esp_http_client_handle_t client);
int esp_http_client_get_status_code(esp_http_client_handle_t client);
inline const char *esp_err_to_name(esp_err_t) { return "ESP_FAIL"; }
