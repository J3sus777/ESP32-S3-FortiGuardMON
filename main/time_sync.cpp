#include "time_sync.h"

#include <atomic>
#include <cstdlib>
#include <ctime>

#include "esp_log.h"
#include "esp_netif_sntp.h"
#include "esp_sntp.h"

#include "config.h"
#include "util.h"

static const char *TAG = "time";
static std::atomic<bool> s_synced{false};

static void on_sync(struct timeval *tv)
{
    bool first = !s_synced.exchange(true);
    if (first) {
        char buf[32];
        time_t t = tv->tv_sec;
        struct tm tm;
        localtime_r(&t, &tm);
        strftime(buf, sizeof(buf), "%d.%m.%Y %H:%M:%S", &tm);
        ESP_LOGI(TAG, "Час синхронізовано: %s", buf);
    }
}

void time_sync_init_tz()
{
    setenv("TZ", cfg::kTimezone, 1);
    tzset();
}

void time_sync_start()
{
    esp_sntp_config_t config = ESP_NETIF_SNTP_DEFAULT_CONFIG_MULTIPLE(
        3, ESP_SNTP_SERVER_LIST("pool.ntp.org", "time.google.com", "time.cloudflare.com"));
    config.sync_cb = on_sync;
    esp_err_t err = esp_netif_sntp_init(&config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "SNTP не запущено: %s", esp_err_to_name(err));
    }
}

bool time_is_synced()
{
    if (s_synced) {
        return true;
    }
    time_t t = time(nullptr);
    struct tm tm;
    gmtime_r(&t, &tm);
    return tm.tm_year + 1900 >= cfg::kMinValidYear;
}

void time_sync_server(char *buf, size_t size)
{
    buf[0] = '\0';
    for (uint8_t i = 0; i < SNTP_MAX_SERVERS; i++) {
        const char *n = esp_sntp_getservername(i);
        if (n && n[0] && esp_sntp_getreachability(i)) {
            util_copy(buf, size, n);
            return;
        }
    }
    for (uint8_t i = 0; i < SNTP_MAX_SERVERS; i++) {
        const char *n = esp_sntp_getservername(i);
        if (n && n[0]) {
            util_append(buf, size, "%s%s", buf[0] ? ", " : "", n);
        }
    }
    util_append(buf, size, "%s", buf[0] ? " — немає відповіді" : "—");
}

int64_t time_now()
{
    return time_is_synced() ? static_cast<int64_t>(time(nullptr)) : 0;
}
