#include "net.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "mdns.h"

#include "config.h"
#include "storage.h"
#include "util.h"

static const char *TAG = "net";

std::atomic<bool> g_have_ip{false};

static SemaphoreHandle_t s_mtx;
static esp_netif_t *s_sta_netif;
static esp_netif_t *s_ap_netif;
static char s_ssid[cfg::kSsidMaxLen + 1];
static char s_pass[cfg::kWifiPassMaxLen + 1];
static char s_ap_ssid[33];
static char s_ap_pass[cfg::kWifiPassMaxLen + 1];

static std::atomic<uint32_t> s_ip4{0};
static std::atomic<bool> s_ever_connected{false};
static std::atomic<bool> s_connecting{false};
static std::atomic<int> s_ap_req{0};      // 1 — увімкнути, -1 — вимкнути
static std::atomic<bool> s_ap_on{false};
static std::atomic<int64_t> s_ap_start_ms{0};
static std::atomic<int> s_ap_clients{0};
static bool s_dns_started = false;

static int64_t now_ms() { return esp_timer_get_time() / 1000; }

namespace {
class Lock {
public:
    Lock() { xSemaphoreTake(s_mtx, portMAX_DELAY); }
    ~Lock() { xSemaphoreGive(s_mtx); }
    Lock(const Lock &) = delete;
    Lock &operator=(const Lock &) = delete;
};
} // namespace

// ---------------------------------------------------------------------------
// Captive DNS: на будь-який запит типу A відповідаємо 192.168.4.1 (лише поки працює точка доступу)
// ---------------------------------------------------------------------------
static void dns_task(void *)
{
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        ESP_LOGE(TAG, "DNS: socket не створено");
        vTaskDelete(nullptr);
        return;
    }
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(sock, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        ESP_LOGE(TAG, "DNS: bind не вдався");
        close(sock);
        vTaskDelete(nullptr);
        return;
    }
    uint8_t pkt[512];
    for (;;) {
        struct sockaddr_in from = {};
        socklen_t flen = sizeof(from);
        int n = recvfrom(sock, pkt, sizeof(pkt) - 16, 0, reinterpret_cast<struct sockaddr *>(&from), &flen);
        if (n < 12 || !s_ap_on) {
            continue;
        }
        uint16_t qd = static_cast<uint16_t>((pkt[4] << 8) | pkt[5]);
        if ((pkt[2] & 0x80) || qd != 1) {
            continue;   // не запит або кілька запитань
        }
        // Кінець імені в запитанні
        int p = 12;
        while (p < n && pkt[p] != 0) {
            p += pkt[p] + 1;
        }
        if (p + 5 > n) {
            continue;
        }
        uint16_t qtype = static_cast<uint16_t>((pkt[p + 1] << 8) | pkt[p + 2]);
        int qend = p + 5;
        pkt[2] = 0x81;   // відповідь, рекурсія бажана
        pkt[3] = 0x80;   // рекурсія доступна, без помилок
        pkt[6] = 0;
        pkt[7] = 0;      // ANCOUNT
        pkt[8] = pkt[9] = pkt[10] = pkt[11] = 0;
        int len = qend;
        if (qtype == 1) {
            esp_netif_ip_info_t ip = {};
            esp_netif_get_ip_info(s_ap_netif, &ip);
            const uint8_t ans[] = {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04};
            memcpy(pkt + len, ans, sizeof(ans));
            len += sizeof(ans);
            memcpy(pkt + len, &ip.ip.addr, 4);
            len += 4;
            pkt[7] = 1;
        }
        sendto(sock, pkt, len, 0, reinterpret_cast<struct sockaddr *>(&from), flen);
    }
}

// ---------------------------------------------------------------------------
static void on_wifi_event(void *, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT) {
        switch (id) {
        case WIFI_EVENT_STA_DISCONNECTED: {
            auto *d = static_cast<wifi_event_sta_disconnected_t *>(data);
            if (g_have_ip) {
                ESP_LOGW(TAG, "Wi-Fi: з'єднання втрачено (причина %u) — перепідключення", d->reason);
            } else {
                ESP_LOGW(TAG, "Wi-Fi: не вдалося підключитися (причина %u, RSSI %d)", d->reason, d->rssi);
            }
            g_have_ip = false;
            s_ip4 = 0;
            s_connecting = false;
            break;
        }
        case WIFI_EVENT_AP_STACONNECTED:
            s_ap_clients++;
            ESP_LOGI(TAG, "До точки доступу під'єдналися (клієнтів: %d)", s_ap_clients.load());
            break;
        case WIFI_EVENT_AP_STADISCONNECTED:
            if (s_ap_clients > 0) {
                s_ap_clients--;
            }
            break;
        default:
            break;
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        auto *e = static_cast<ip_event_got_ip_t *>(data);
        s_ip4 = e->ip_info.ip.addr;
        g_have_ip = true;
        s_ever_connected = true;
        s_connecting = false;
        char ip[16];
        esp_ip4addr_ntoa(&e->ip_info.ip, ip, sizeof(ip));
        ESP_LOGI(TAG, "Отримано IP: %s", ip);
        ESP_LOGI(TAG, "Веб-інтерфейс: http://%s.local або http://%s", cfg::kMdnsHost, ip);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_LOST_IP) {
        ESP_LOGW(TAG, "IP-адресу втрачено");
        g_have_ip = false;
        s_ip4 = 0;
    }
}

static void sta_apply_config()
{
    wifi_config_t wc = {};
    memcpy(wc.sta.ssid, s_ssid, strnlen(s_ssid, sizeof(wc.sta.ssid)));   // 32 байти — без '\0'
    util_copy(reinterpret_cast<char *>(wc.sta.password), sizeof(wc.sta.password), s_pass);
    wc.sta.threshold.authmode = s_pass[0] ? WIFI_AUTH_WPA_PSK : WIFI_AUTH_OPEN;
    wc.sta.pmf_cfg.capable = true;
    wc.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    wc.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    esp_wifi_set_config(WIFI_IF_STA, &wc);
}

static void sta_connect()
{
    if (!s_ssid[0] || s_connecting) {
        return;
    }
    s_connecting = true;
    esp_err_t err = esp_wifi_connect();
    if (err != ESP_OK) {
        s_connecting = false;
        ESP_LOGW(TAG, "esp_wifi_connect: %s", esp_err_to_name(err));
    }
}

static void load_ap_password()
{
    if (storage_get_str("ap_pass", s_ap_pass, sizeof(s_ap_pass)) == ESP_OK && strlen(s_ap_pass) >= cfg::kWifiPassMinLen) {
        return;
    }
    util_copy(s_ap_pass, sizeof(s_ap_pass), cfg::kApPassword);
}

static void ap_start(const char *reason)
{
    if (s_ap_on) {
        s_ap_start_ms = now_ms();
        ESP_LOGI(TAG, "Точку доступу продовжено ще на %u хв", (unsigned)(cfg::kApTimeoutMs / 60000));
        return;
    }
    {
        Lock l;
        wifi_config_t ac = {};
        util_copy(reinterpret_cast<char *>(ac.ap.ssid), sizeof(ac.ap.ssid), s_ap_ssid);
        ac.ap.ssid_len = static_cast<uint8_t>(strlen(s_ap_ssid));
        util_copy(reinterpret_cast<char *>(ac.ap.password), sizeof(ac.ap.password), s_ap_pass);
        ac.ap.max_connection = cfg::kApMaxClients;
        ac.ap.authmode = WIFI_AUTH_WPA2_PSK;
        ac.ap.pmf_cfg.required = false;
        uint8_t ch = 1;
        wifi_second_chan_t sec;
        if (g_have_ip) {
            esp_wifi_get_channel(&ch, &sec);   // з підключеною мережею — той самий канал
        }
        ac.ap.channel = ch;
        esp_wifi_set_mode(WIFI_MODE_APSTA);
        if (esp_wifi_set_config(WIFI_IF_AP, &ac) != ESP_OK) {
            ESP_LOGE(TAG, "Не вдалося запустити точку доступу");
            esp_wifi_set_mode(WIFI_MODE_STA);
            return;
        }
    }
    if (!s_dns_started) {
        s_dns_started = true;
        xTaskCreate(dns_task, "dns", cfg::kDnsTaskStack, nullptr, cfg::kDnsTaskPrio, nullptr);
    }
    s_ap_clients = 0;
    s_ap_start_ms = now_ms();
    s_ap_on = true;
    ESP_LOGW(TAG, "Точка доступу для налаштування увімкнена (%s) на %u хв:", reason,
             (unsigned)(cfg::kApTimeoutMs / 60000));
    ESP_LOGW(TAG, "  мережа «%s», пароль: %s", s_ap_ssid, s_ap_pass);
    ESP_LOGW(TAG, "  після під'єднання відкрийте http://192.168.4.1");
}

static void ap_stop(const char *reason)
{
    if (!s_ap_on) {
        return;
    }
    s_ap_on = false;
    {
        Lock l;
        esp_wifi_set_mode(WIFI_MODE_STA);
    }
    s_ap_clients = 0;
    ESP_LOGI(TAG, "Точку доступу вимкнено (%s)", reason);
}

static void net_task(void *)
{
    int64_t boot_ms = now_ms();
    int64_t last_try_ms = now_ms();
    bool fallback_done = false;
    bool mdns_on = false;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(250));
        int64_t now = now_ms();

        int req = s_ap_req.exchange(0);
        if (req > 0) {
            ap_start("запит користувача");
        } else if (req < 0) {
            ap_stop("запит користувача");
        }

        bool have_ssid;
        {
            Lock l;
            have_ssid = s_ssid[0] != '\0';
        }
        // Після запуску жодного разу не підключилися — один раз вмикаємо точку доступу
        if (have_ssid && !s_ever_connected && !fallback_done && now - boot_ms >= cfg::kWifiFallbackMs) {
            fallback_done = true;
            ap_start("не вдалося підключитися до Wi-Fi");
        }

        // Вимикаємо за таймером і без збереженої мережі: після скидання на налаштування — 5 хв
        // (поки хтось під'єднаний — довше, до 30 хв); не встигли — перезапуск плати або BOOT 10 с
        if (s_ap_on) {
            int64_t elapsed = now_ms() - s_ap_start_ms;
            if ((elapsed >= cfg::kApTimeoutMs && s_ap_clients == 0) || elapsed >= cfg::kApMaxMs) {
                ap_stop("спрацював таймер");
            }
        }

        if (have_ssid && !g_have_ip && !s_connecting) {
            uint32_t interval = s_ap_on ? cfg::kWifiRetryApMs : cfg::kWifiRetryMs;
            if (now - last_try_ms >= interval) {
                last_try_ms = now;
                Lock l;
                sta_connect();
            }
        }

        if (g_have_ip && !mdns_on) {
            if (mdns_init() == ESP_OK) {
                mdns_hostname_set(cfg::kMdnsHost);
                mdns_instance_name_set(cfg::kDeviceName);
                mdns_service_add(nullptr, "_http", "_tcp", cfg::kHttpPort, nullptr, 0);
                mdns_on = true;
                ESP_LOGI(TAG, "mDNS: %s.local зареєстровано", cfg::kMdnsHost);
            }
        }
    }
}

void net_start()
{
    s_mtx = xSemaphoreCreateMutex();
    configASSERT(s_mtx);
    storage_get_str("wifi_ssid", s_ssid, sizeof(s_ssid));
    storage_get_str("wifi_pass", s_pass, sizeof(s_pass));
    load_ap_password();
    uint8_t mac[6] = {};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(s_ap_ssid, sizeof(s_ap_ssid), "%s-%02X%02X", cfg::kApSsidPrefix, mac[4], mac[5]);

    s_sta_netif = esp_netif_create_default_wifi_sta();
    s_ap_netif = esp_netif_create_default_wifi_ap();
    esp_netif_set_hostname(s_sta_netif, cfg::kMdnsHost);

    wifi_init_config_t wcfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&wcfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));   // власне збереження в NVS
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi_event, nullptr, nullptr));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, ESP_EVENT_ANY_ID, on_wifi_event, nullptr, nullptr));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    sta_apply_config();
    ESP_ERROR_CHECK(esp_wifi_start());

    if (s_ssid[0]) {
        ESP_LOGI(TAG, "Підключення до Wi-Fi «%s»…", s_ssid);
        Lock l;
        sta_connect();
    } else {
        ESP_LOGW(TAG, "Мережу Wi-Fi ще не задано");
        ap_start("мережу Wi-Fi не задано");
    }
    xTaskCreate(net_task, "net", cfg::kNetTaskStack, nullptr, cfg::kNetTaskPrio, nullptr);
}

void net_get_ip(char *buf, size_t size)
{
    uint32_t ip = s_ip4;
    if (!ip) {
        buf[0] = '\0';
        return;
    }
    snprintf(buf, size, "%u.%u.%u.%u", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
             (unsigned)((ip >> 16) & 0xFF), (unsigned)(ip >> 24));
}

void net_get_mac(char *buf, size_t size)
{
    uint8_t m[6] = {};
    esp_read_mac(m, ESP_MAC_WIFI_STA);
    snprintf(buf, size, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

int net_get_rssi()
{
    if (!g_have_ip) {
        return 0;
    }
    int rssi = 0;
    return esp_wifi_sta_get_rssi(&rssi) == ESP_OK ? rssi : 0;
}

void net_get_ssid(char *buf, size_t size)
{
    Lock l;
    util_copy(buf, size, s_ssid);
}

bool net_save_credentials(const char *ssid, const char *pass)
{
    Lock l;
    if (storage_set_str("wifi_ssid", ssid) != ESP_OK || storage_set_str("wifi_pass", pass) != ESP_OK) {
        return false;
    }
    util_copy(s_ssid, sizeof(s_ssid), ssid);
    util_copy(s_pass, sizeof(s_pass), pass);
    ESP_LOGI(TAG, "Мережу Wi-Fi «%s» збережено", ssid);
    return true;
}

bool net_clear_credentials()
{
    Lock l;
    s_ssid[0] = '\0';
    s_pass[0] = '\0';
    return storage_erase("wifi_ssid") == ESP_OK && storage_erase("wifi_pass") == ESP_OK;
}

void net_request_ap(bool on) { s_ap_req = on ? 1 : -1; }
bool net_ap_active() { return s_ap_on; }

uint32_t net_ap_left_s()
{
    if (!s_ap_on) {
        return 0;
    }
    int64_t elapsed = now_ms() - s_ap_start_ms;
    return elapsed >= static_cast<int64_t>(cfg::kApTimeoutMs) ? 0
                                                              : static_cast<uint32_t>((cfg::kApTimeoutMs - elapsed) / 1000);
}

int net_ap_clients() { return s_ap_on ? s_ap_clients.load() : 0; }
void net_ap_ssid(char *buf, size_t size) { util_copy(buf, size, s_ap_ssid); }

void net_ap_password(char *buf, size_t size)
{
    Lock l;
    util_copy(buf, size, s_ap_pass);
}

bool net_ap_set_password(const char *pw)
{
    size_t len = strlen(pw);
    if (len < cfg::kWifiPassMinLen || len > cfg::kWifiPassMaxLen - 1) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (pw[i] < 0x20 || pw[i] > 0x7E) {
            return false;
        }
    }
    Lock l;
    if (storage_set_str("ap_pass", pw) != ESP_OK) {
        return false;
    }
    util_copy(s_ap_pass, sizeof(s_ap_pass), pw);
    ESP_LOGI(TAG, "Пароль точки доступу змінено (діятиме з наступного ввімкнення)");
    return true;
}

void net_ap_reset_password()
{
    Lock l;
    storage_erase("ap_pass");
    load_ap_password();
}

bool net_scan_json(char *buf, size_t size)
{
    Lock l;
    // Поки триває спроба підключення, пошук недоступний — перериваємо її (повториться сама)
    if (!g_have_ip && s_connecting) {
        esp_wifi_disconnect();
        s_connecting = false;
        vTaskDelay(pdMS_TO_TICKS(200));
    }
    wifi_scan_config_t sc = {};
    sc.show_hidden = false;
    esp_err_t err = esp_wifi_scan_start(&sc, true);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Пошук мереж: %s", esp_err_to_name(err));
        return false;
    }
    uint16_t n = 0;
    esp_wifi_scan_get_ap_num(&n);
    if (n > 40) {
        n = 40;
    }
    wifi_ap_record_t *recs = static_cast<wifi_ap_record_t *>(calloc(n ? n : 1, sizeof(wifi_ap_record_t)));
    if (!recs) {
        esp_wifi_clear_ap_list();
        return false;
    }
    esp_wifi_scan_get_ap_records(&n, recs);
    size_t o = static_cast<size_t>(snprintf(buf, size, "["));
    int shown = 0;
    for (int i = 0; i < n && shown < cfg::kScanMaxNetworks; i++) {
        const char *name = reinterpret_cast<const char *>(recs[i].ssid);
        if (!name[0]) {
            continue;
        }
        bool dup = false;
        for (int j = 0; j < i; j++) {
            if (strcmp(name, reinterpret_cast<const char *>(recs[j].ssid)) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) {
            continue;
        }
        char esc[cfg::kSsidMaxLen * 6 + 1];
        util_json_escape(esc, sizeof(esc), name);
        int w = snprintf(buf + o, size - o, "%s{\"s\":\"%s\",\"r\":%d,\"l\":%d}", shown ? "," : "", esc,
                         recs[i].rssi, recs[i].authmode != WIFI_AUTH_OPEN ? 1 : 0);
        if (w < 0 || o + static_cast<size_t>(w) + 2 >= size) {
            buf[o] = '\0';
            break;
        }
        o += static_cast<size_t>(w);
        shown++;
    }
    snprintf(buf + o, size - o, "]");
    free(recs);
    return true;
}
