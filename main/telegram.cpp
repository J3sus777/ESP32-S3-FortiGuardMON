#include "telegram.h"

#include <atomic>
#include <cinttypes>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <strings.h>

#include "cJSON.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "fortios.h"
#include "web_server.h"
#include "auth.h"
#include "health.h"
#include "https.h"
#include "net.h"
#include "ota.h"
#include "psirt.h"
#include "storage.h"
#include "time_sync.h"
#include "util.h"

static const char *TAG = "telegram";

static SemaphoreHandle_t s_mtx;          // s_cfg
static TelegramSettings s_cfg;
static TelegramSettings s_tg;            // копія для задачі
static std::atomic<bool> s_cfg_changed{true};

static QueueHandle_t s_queue;
static TaskHandle_t s_task;
static esp_http_client_handle_t s_client;
static char *s_rx;
static size_t s_rx_len;
static bool s_rx_trunc;
static char *s_tx;
static char s_url[200];
static char s_bot_name[48];
static bool s_commands_set = false;
// offset і limit пише задача telegram (обробка оновлень), читає задача tgpoll (наступний getUpdates) —
// по черзі: tgpoll чекає, поки s_poll_ready не скинуто
static std::atomic<int64_t> s_offset{0};
static std::atomic<int> s_upd_limit{cfg::kTgUpdatesLimit};   // 1 — після обрізаної відповіді: по одному оновленню
static std::atomic<bool> s_offset_synced{false};

// Long polling (задача tgpoll, власне з'єднання): відповідь getUpdates лежить у s_poll_rx, поки задача telegram
// її не обробить (s_poll_ready). s_poll_gen змінюється разом із налаштуваннями — відповідь зі старим токеном
// відкидається, а з'єднання перевідкривається
static TaskHandle_t s_poll_task;
static esp_http_client_handle_t s_poll_client;
static char *s_poll_rx;
static size_t s_poll_len;
static bool s_poll_trunc;
static std::atomic<bool> s_poll_ready{false};
static std::atomic<uint32_t> s_poll_gen{0};
static uint32_t s_poll_resp_gen = 0;   // покоління відповіді в s_poll_rx

static std::atomic<bool> s_test_req{false};
static std::atomic<int> s_test_result{0};
static std::atomic<bool> s_check_req{false};
// Остання панель /system: після вмикання / вимикання веб-інтерфейсу її текст і кнопки оновлюються
static char s_panel_chat[cfg::kChatIdMaxLen + 1];
static int64_t s_panel_msg = 0;
static std::atomic<bool> s_panel_refresh{false};
static std::atomic<int> s_check_state{0};
static char s_check_text[340];

static int64_t mono_ms() { return esp_timer_get_time() / 1000; }

static void *ps_alloc(size_t n)
{
    void *p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : malloc(n);
}

// ---------------------------------------------------------------------------
// Налаштування
// ---------------------------------------------------------------------------
void telegram_get_settings(TelegramSettings *out)
{
    xSemaphoreTake(s_mtx, portMAX_DELAY);
    *out = s_cfg;
    xSemaphoreGive(s_mtx);
}

esp_err_t telegram_save_settings(const TelegramSettings &in)
{
    if (storage_set_str("tg_token", in.token) != ESP_OK || storage_set_str("tg_chat", in.chat_id) != ESP_OK ||
        storage_set_str("tg_group", in.group_id) != ESP_OK) {
        return ESP_FAIL;
    }
    xSemaphoreTake(s_mtx, portMAX_DELAY);
    s_cfg = in;
    xSemaphoreGive(s_mtx);
    s_cfg_changed = true;
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
    ESP_LOGI(TAG, "Налаштування Telegram оновлено");
    return ESP_OK;
}

esp_err_t telegram_clear_settings()
{
    storage_erase("tg_token");
    storage_erase("tg_chat");
    storage_erase("tg_group");
    xSemaphoreTake(s_mtx, portMAX_DELAY);
    memset(&s_cfg, 0, sizeof(s_cfg));
    xSemaphoreGive(s_mtx);
    s_cfg_changed = true;
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
    ESP_LOGW(TAG, "Налаштування Telegram скинуто");
    return ESP_OK;
}

bool telegram_configured()
{
    xSemaphoreTake(s_mtx, portMAX_DELAY);
    bool ok = s_cfg.token[0] && s_cfg.chat_id[0];
    xSemaphoreGive(s_mtx);
    return ok;
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------
static esp_err_t http_event(esp_http_client_event_t *evt)
{
    if (evt->event_id == HTTP_EVENT_ON_DATA && evt->data_len > 0) {
        size_t room = cfg::kTgRxBufSize - 1 - s_rx_len;
        size_t n = static_cast<size_t>(evt->data_len);
        if (n > room) {
            n = room;
            s_rx_trunc = true;
        }
        memcpy(s_rx + s_rx_len, evt->data, n);
        s_rx_len += n;
        s_rx[s_rx_len] = '\0';
    }
    return ESP_OK;
}

static void close_client()
{
    if (s_client) {
        esp_http_client_cleanup(s_client);
        s_client = nullptr;
    }
}

static bool ensure_client()
{
    if (s_client) {
        return true;
    }
    esp_http_client_config_t c = {};
    c.url = cfg::kTgHost;
    c.timeout_ms = cfg::kTgHttpTimeoutMs;
    c.crt_bundle_attach = esp_crt_bundle_attach;
    c.event_handler = http_event;
    c.buffer_size = 2048;
    c.buffer_size_tx = 1024;
    c.disable_auto_redirect = true;
    c.keep_alive_enable = true;
    s_client = esp_http_client_init(&c);
    if (!s_client) {
        ESP_LOGE(TAG, "esp_http_client_init не вдалося");
        return false;
    }
    return true;
}

static void json_str_field(const char *key, char *out, size_t size);

// HTTP-статус або -1 при мережевій помилці. Відповідь — у s_rx
static int http_call(const char *method_and_query, const char *json_body)
{
    snprintf(s_url, sizeof(s_url), "%s/bot%s/%s", cfg::kTgHost, s_tg.token, method_and_query);
    int status = -1;
    for (int attempt = 0; attempt < 2; attempt++) {
        bool reused = s_client != nullptr;
        if (!ensure_client()) {
            break;
        }
        esp_http_client_set_url(s_client, s_url);
        if (json_body) {
            esp_http_client_set_method(s_client, HTTP_METHOD_POST);
            esp_http_client_set_header(s_client, "Content-Type", "application/json");
            esp_http_client_set_post_field(s_client, json_body, static_cast<int>(strlen(json_body)));
        } else {
            esp_http_client_set_method(s_client, HTTP_METHOD_GET);
            esp_http_client_delete_header(s_client, "Content-Type");
            esp_http_client_set_post_field(s_client, nullptr, 0);
        }
        s_rx_len = 0;
        s_rx_trunc = false;
        s_rx[0] = '\0';
        // Без спільного TLS-м'ютекса: бот не повинен чекати, поки задача перевірки завантажує сторінки
        // docs.fortinet.com і CSAF (на повільному Wi-Fi — хвилини). Буфери TLS — у PSRAM, два з'єднання вміщуються.
        esp_err_t err = esp_http_client_perform(s_client);
        if (err == ESP_OK) {
            status = esp_http_client_get_status_code(s_client);
            break;
        }
        ESP_LOGW(TAG, "Запит не вдався: %s", esp_err_to_name(err));
        close_client();
        if (!reused || !g_have_ip) {
            break;   // повтор — лише якщо обірвалося повторно використане з'єднання
        }
    }
    return status;
}

// Продукти в боті: порядок показу (меню, довідка, кнопки) — kProductOrder (як у веб-інтерфейсі), назви й команди —
// kProducts. Мітки кнопок містять номер Product ("f:N", "c:N"), тож кнопки під старими повідомленнями працюють і далі.

// ---------------------------------------------------------------------------
// Inline-кнопки під відповідями
// ---------------------------------------------------------------------------
enum TgKeyboard : uint8_t {
    kKbNone = 0,
    kKbFirmware,    // під /Firmware: кнопки продуктів → актуальні релізи ("f:N")
    kKbCve,         // під /CVE: кнопки продуктів → останні вразливості ("c:N")
    kKbReport,      // під /Report: повний звіт, Critical/High і Medium/Low
    kKbReportLow,   // під звітом Critical/High: лише Medium/Low
    kKbSystem,      // під /System: адмін-кнопки (лише власник, діють kAdminSessionSec після PIN-коду)
    kKbResetFw,     // підтвердження «Обнулити Firmware»
    kKbResetCve,    // підтвердження «Обнулити CVE»
    kKbOtaConfirm,  // підтвердження «Оновитись»
    kKbClearGroup,  // підтвердження «Очистити груповий чат»
    kKbClearAdmin,  // підтвердження «Очистити адмін чат»
    kKbAutoClrGroup, // вибір періоду автоочищення групового чату
    kKbAutoClrAdmin, // вибір періоду автоочищення адмін чату
    kKbCveSev = 32, // + продукт (Product): «Останні 5 Critical / High / Medium / Low» під вразливостями продукту
};

// Періоди автоочищення (год; 0 — вимкнено). Не довше 24 год: Telegram видаляє лише повідомлення за останні 48 год
static const uint8_t kAutoClrHours[] = {0, 1, 3, 6, 12, 24};

struct TgBtn {
    const char *text;
    const char *data;   // callback_data — див. parse_callback()
};
// Ім'я бота (для посилань https://t.me/<ім'я>) — один запит getMe, якщо ще невідоме
static void ensure_bot_name()
{
    if (!s_bot_name[0] && http_call("getMe", nullptr) == 200) {
        json_str_field("username", s_bot_name, sizeof(s_bot_name));
        ESP_LOGI(TAG, "Бот @%s", s_bot_name);
    }
}

static const TgBtn kBtnReportFull = {"Report", "r:f"};
static const TgBtn kBtnReportHigh = {"Report (Critical/High)", "r:h"};
static const TgBtn kBtnReportLow = {"Report (Medium/Low)", "r:l"};

static void kb_button(cJSON *row, const char *text, const char *data)
{
    cJSON *b = cJSON_CreateObject();
    if (!b) {
        return;
    }
    cJSON_AddStringToObject(b, "text", text);
    cJSON_AddStringToObject(b, "callback_data", data);
    cJSON_AddItemToArray(row, b);
}

static cJSON *kb_row(cJSON *rows)
{
    cJSON *r = cJSON_CreateArray();
    cJSON_AddItemToArray(rows, r);
    return r;
}

static void add_keyboard(cJSON *root, int kb)
{
    cJSON *rm = cJSON_AddObjectToObject(root, "reply_markup");
    cJSON *rows = rm ? cJSON_AddArrayToObject(rm, "inline_keyboard") : nullptr;
    if (!rows) {
        return;
    }
    if (kb >= kKbCveSev && kb < static_cast<int>(kKbCveSev) + static_cast<int>(kProductCount)) {
        static const char *const kTxt[4] = {"🔴 Останні 5 Critical", "🟠 Останні 5 High", "🟡 Останні 5 Medium",
                                            "🟢 Останні 5 Low"};
        cJSON *row = nullptr;
        for (int i = 0; i < 4; i++) {
            if (i % 2 == 0) {
                row = kb_row(rows);
            }
            char data[16];
            snprintf(data, sizeof(data), "v:%d:%d", kb - kKbCveSev, 4 - i);
            kb_button(row, kTxt[i], data);
        }
        return;
    }
    switch (kb) {
    case kKbFirmware:
    case kKbCve: {
        // Продукти — по 2 в ряд
        const char prefix = kb == kKbFirmware ? 'f' : 'c';
        cJSON *row = nullptr;
        for (int i = 0; i < kProductCount; i++) {
            if (i % 2 == 0) {
                row = kb_row(rows);
            }
            const int g = kProductOrder[i];
            char data[8];
            snprintf(data, sizeof(data), "%c:%d", prefix, g);
            kb_button(row, kProducts[g].name, data);
        }
        break;
    }
    case kKbReport:
        kb_button(kb_row(rows), kBtnReportFull.text, kBtnReportFull.data);
        kb_button(kb_row(rows), kBtnReportHigh.text, kBtnReportHigh.data);
        kb_button(kb_row(rows), kBtnReportLow.text, kBtnReportLow.data);
        break;
    case kKbReportLow:
        kb_button(kb_row(rows), kBtnReportLow.text, kBtnReportLow.data);
        break;
    case kKbSystem: {
        cJSON *row = kb_row(rows);
        kb_button(row, "🔄 Перевірити релізи", "a:f");
        kb_button(row, "🔄 Перевірити CVE", "a:c");
        row = kb_row(rows);
        kb_button(row, "🛡 Firmware фільтр", "s:ff");
        kb_button(row, "🚨 CVE фільтр", "s:cf");
        kb_button(kb_row(rows), "📊 Report фільтр", "s:rf");
        row = kb_row(rows);
        kb_button(row, "🗑 Обнулити Firmware", "a:rf");
        kb_button(row, "🗑 Обнулити CVE", "a:rc");
        row = kb_row(rows);
        if (s_tg.group_id[0]) {
            kb_button(row, "🧹 Очистити груповий чат", "a:cg");
        }
        kb_button(row, "🧹 Очистити адмін чат", "a:ca");
        row = kb_row(rows);
        if (s_tg.group_id[0]) {
            kb_button(row, "⏱ Автоочищення групового чату", "a:ag");
        }
        kb_button(row, "⏱ Автоочищення адмін чату", "a:aa");
        // Вмикач — за поточним станом
        if (web_server_enabled()) {
            kb_button(kb_row(rows), "🔒 Вимкнути веб-інтерфейс", "a:w0");
        } else {
            kb_button(kb_row(rows), "🔓 Увімкнути веб-інтерфейс", "a:w1");
        }
        kb_button(kb_row(rows), "⬆️ Оновитись", "a:ou");
        break;
    }
    case kKbResetFw:
    case kKbResetCve: {
        cJSON *row = kb_row(rows);
        kb_button(row, "✅ Так, обнулити", kb == kKbResetFw ? "a:xf" : "a:xc");
        kb_button(row, "✖️ Скасувати", "a:n");
        break;
    }
    case kKbOtaConfirm: {
        cJSON *row = kb_row(rows);
        kb_button(row, "✅ Так, оновити", "a:xu");
        kb_button(row, "✖️ Скасувати", "a:n");
        break;
    }
    case kKbClearGroup:
    case kKbClearAdmin: {
        cJSON *row = kb_row(rows);
        kb_button(row, "✅ Так, очистити", kb == kKbClearGroup ? "a:xg" : "a:xa");
        kb_button(row, "✖️ Скасувати", "a:n");
        break;
    }
    case kKbAutoClrGroup:
    case kKbAutoClrAdmin: {
        const char k = kb == kKbAutoClrGroup ? 'g' : 'a';
        cJSON *row = nullptr;
        for (size_t i = 0; i < sizeof(kAutoClrHours) / sizeof(kAutoClrHours[0]); i++) {
            if (i % 3 == 0) {
                row = kb_row(rows);
            }
            char d[12], t[24];
            snprintf(d, sizeof(d), "a:t%c%u", k, (unsigned)kAutoClrHours[i]);
            if (kAutoClrHours[i]) {
                snprintf(t, sizeof(t), "%u год", (unsigned)kAutoClrHours[i]);
            } else {
                snprintf(t, sizeof(t), "Вимкнути");
            }
            kb_button(row, t, d);
        }
        break;
    }
    default:
        break;
    }
}
static void note_msg_id(const char *chat, int64_t id);
static int64_t sent_message_id();
static void temp_add_last(const char *chat);

// ---------------------------------------------------------------------------
// Надсилання: розбір помилок Telegram, темп, повтори (лише задача telegram)
// ---------------------------------------------------------------------------
static TgErr s_err;                     // помилка останнього sendMessage (розібрана з s_rx одразу після запиту)
static int64_t s_rl_until_ms = 0;       // 429: до цього часу (mono_ms) — нічого з черги і жодних deleteMessage(s)
static std::atomic<int64_t> s_rl_until_unix{0};   // те саме Unix-часом — для стану доставки (читає веб-сервер)
static int64_t s_backoff_ms = 0;        // мережа / 5xx: поточна затримка (0 — немає)
static int64_t s_backoff_until_ms = 0;
static int64_t s_token_until_ms = 0;    // 401 / 404: доставка з черги призупинена до
static int64_t s_del_pause_until_ms = 0;   // deleteMessage(s) після тимчасового збою — не раніше
static int64_t s_last_sent_ms[2];       // останнє надсилання: [0] — власник (і інші чати), [1] — група
static char *s_part;                    // частина повідомлення (PSRAM, kTgMsgSize)
static char *s_plain;                   // простий текст / робочий буфер розбиття (PSRAM, kTgMsgSize)

// Слот темпу: група чи решта (власник)
static int chat_slot(const char *chat) { return s_tg.group_id[0] && !strcmp(chat, s_tg.group_id) ? 1 : 0; }
static int64_t gap_ms(int slot) { return slot ? cfg::kTgGapGroupMs : cfg::kTgGapChatMs; }

// 429: глобальна позначка «Telegram обмежив до …»
static void set_rate_limit(int retry_after)
{
    int ra = retry_after > 0 ? retry_after : 5;
    if (ra > cfg::kTgRetryAfterMaxSec) {
        ra = cfg::kTgRetryAfterMaxSec;
    }
    s_rl_until_ms = mono_ms() + static_cast<int64_t>(ra) * 1000 + 250;
    s_rl_until_unix = time_now() + ra + 1;
    ESP_LOGW(TAG, "Telegram обмежив надсилання (429): наступна спроба через %d с", ra);
}

// ---------------------------------------------------------------------------
// Стан доставки: окремо власник і група (веб-інтерфейс, /System, сповіщення власнику про групу). Пише задача
// telegram, читає й веб-сервер — під s_st_mtx
// ---------------------------------------------------------------------------
struct ChatState {
    int64_t last_ok;      // Unix-час останнього успіху (0 — ще не було)
    int64_t fail_since;   // Unix-час першої невдачі поточної серії (0 — у нормі)
    int code;             // останній HTTP-код невдачі (-1 — мережа)
    uint32_t fails;       // невдач поспіль
    bool permanent;       // остаточна (403, chat not found, токен) — сама не мине
    char err[120];        // опис людською мовою
};
static SemaphoreHandle_t s_st_mtx;
static ChatState s_st[2];                      // [0] — власник, [1] — група
static std::atomic<int64_t> s_cur_enq_ms{0};   // повідомлення, що доставляється зараз: коли поставлено (0 — немає)
static bool s_grp_alerted = false;             // власнику вже повідомлено про збій групи (задача telegram)
static int64_t s_probe_ms[2];                  // остання перевірка чату зі збоєм (mono_ms)

// "21.12 10:00"
static void fmt_short(int64_t ts, char *buf, size_t size)
{
    time_t t = static_cast<time_t>(ts);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, size, "%d.%m %H:%M", &tm);
}

// Опис помилки людською мовою (k: 0 — власник, 1 — група)
static void err_text(int k, int status, char *buf, size_t size)
{
    if (status == 401 || status == 404) {
        snprintf(buf, size, "неправильний токен бота");
    } else if (status == 403) {
        snprintf(buf, size, "%s", k ? "бота видалено з групи або він не має права писати"
                                     : "власник заблокував бота або не натиснув Start");
    } else if (status == 400 && s_err.chat_not_found) {
        snprintf(buf, size, "неправильний Chat ID / Group ID");
    } else if (status == 429) {
        char at[16];
        const int64_t until = s_rl_until_unix.load();
        fmt_short(until, at, sizeof(at));
        snprintf(buf, size, "обмеження Telegram, повтор о %s", until > 0 ? at + 6 : "—");
    } else if (status < 0) {
        snprintf(buf, size, "немає з'єднання з api.telegram.org");
    } else if (status >= 500) {
        snprintf(buf, size, "помилка сервера Telegram (HTTP %d)", status);
    } else {
        snprintf(buf, size, "Telegram відхилив повідомлення (HTTP %d: %.60s)", status, s_err.desc);
    }
}

// Слот стану для чату: 0 — власник, 1 — група, -1 — інший чат
static int state_slot(const char *chat)
{
    if (s_tg.group_id[0] && !strcmp(chat, s_tg.group_id)) {
        return 1;
    }
    return s_tg.chat_id[0] && !strcmp(chat, s_tg.chat_id) ? 0 : -1;
}

// Записати результат надсилання в стан доставки (s_err — розібрана помилка)
static void state_note(const char *chat, int status)
{
    const int k = state_slot(chat);
    // 400, які транспорт виправляє сам (HTML, довжина, супергрупа), — не проблема чату
    if (k < 0 || (status == 400 && (s_err.bad_html || s_err.too_long || s_err.migrate_to))) {
        return;
    }
    const int64_t now = time_now();
    char err[sizeof(ChatState::err)] = "";
    if (status != 200) {
        err_text(k, status, err, sizeof(err));
    }
    xSemaphoreTake(s_st_mtx, portMAX_DELAY);
    ChatState &c = s_st[k];
    if (status == 200) {
        c.last_ok = now;
        c.fail_since = 0;
        c.fails = 0;
        c.code = 0;
        c.permanent = false;
        c.err[0] = '\0';
    } else {
        if (!c.fail_since) {
            c.fail_since = now;
        }
        c.fails++;
        c.code = status;
        c.permanent = status == 401 || status == 403 || status == 404 || (status == 400 && s_err.chat_not_found);
        util_copy(c.err, sizeof(c.err), err);
    }
    xSemaphoreGive(s_st_mtx);
}

// Тимчасові помилки — паузи для черги
static void note_send_failure(int status)
{
    const int64_t now = mono_ms();
    if (status == 429) {
        set_rate_limit(s_err.retry_after);
    } else if (status == 401 || status == 404) {
        s_token_until_ms = now + cfg::kTgTokenRetryMs;
        ESP_LOGW(TAG, "Telegram: HTTP %d — перевірте токен бота; доставку призупинено на %u хв", status,
                 (unsigned)(cfg::kTgTokenRetryMs / 60000));
    } else if (status < 0 || status >= 500) {
        s_backoff_ms = s_backoff_ms ? s_backoff_ms * 2 : cfg::kTgRetryMinMs;
        if (s_backoff_ms > cfg::kTgRetryMaxMs) {
            s_backoff_ms = cfg::kTgRetryMaxMs;
        }
        s_backoff_until_ms = now + s_backoff_ms;
        ESP_LOGW(TAG, "Telegram недоступний (HTTP %d): повтор через %u с", status, (unsigned)(s_backoff_ms / 1000));
    }
}

// Одне sendMessage (plain — без parse_mode). HTTP-статус або -1; помилка — у s_err
static int send_one(const char *chat_id, const char *text, int kb, bool plain)
{
    s_err = {};
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        s_err.code = -1;
        return -1;
    }
    cJSON_AddStringToObject(root, "chat_id", chat_id);
    cJSON_AddStringToObject(root, "text", text);
    if (!plain) {
        cJSON_AddStringToObject(root, "parse_mode", "HTML");
    }
    if (kb != kKbNone) {
        add_keyboard(root, kb);
    }
    cJSON *lp = cJSON_AddObjectToObject(root, "link_preview_options");
    if (lp) {
        cJSON_AddTrueToObject(lp, "is_disabled");
    }
    bool ok = cJSON_PrintPreallocated(root, s_tx, cfg::kTgTxBufSize, false);
    cJSON_Delete(root);
    if (!ok) {
        // JSON не вміщується в буфер — як «задовге»: надіслати частинами
        ESP_LOGE(TAG, "Повідомлення завелике для буфера");
        s_err.code = 400;
        s_err.too_long = true;
        return 400;
    }
    const int status = http_call("sendMessage", s_tx);
    s_last_sent_ms[chat_slot(chat_id)] = mono_ms();
    if (status == 200) {
        note_msg_id(chat_id, sent_message_id());
        s_backoff_ms = 0;
        s_backoff_until_ms = 0;
        s_token_until_ms = 0;
    } else {
        s_err = tg_parse_error(status, s_rx);
        ESP_LOGW(TAG, "sendMessage(%s) -> HTTP %d %.200s", chat_id, status, s_rx);
        note_send_failure(status);
    }
    state_note(chat_id, status);
    return status;
}

// Частина idx повідомлення — у s_part (plain — простий текст); повертає кількість частин
struct PartPick {
    int want;
    int idx;
    bool plain;
};

static bool pick_part(const char *text, size_t len, bool plain, void *ctx)
{
    PartPick *pp = static_cast<PartPick *>(ctx);
    if (pp->idx++ == pp->want) {
        const size_t n = len < cfg::kTgMsgSize - 1 ? len : cfg::kTgMsgSize - 1;
        memcpy(s_part, text, n);
        s_part[n] = '\0';
        pp->plain = plain;
    }
    return true;   // дорахувати всі частини
}

static int msg_part(const char *text, size_t vis_max, int idx, bool *plain)
{
    PartPick pp = {idx, 0, false};
    s_part[0] = '\0';
    const size_t n = util_tg_split(text, vis_max, cfg::kTgMsgSize - 1, s_plain, cfg::kTgMsgSize, pick_part, &pp);
    *plain = pp.plain;
    return static_cast<int>(n);
}

// Стан доставки одного повідомлення одному адресату
struct TgDeliv {
    uint8_t part;       // скільки частин уже доставлено
    uint8_t plain;      // 1 — Telegram не розібрав HTML: далі простим текстом
    uint16_t vis_max;   // 0 — цілим повідомленням; інакше — частинами не більше стількох видимих символів
};

enum StepRes : uint8_t {
    kStepDone,      // доставлено повністю
    kStepMore,      // частину доставлено (або вирішено ділити) — є ще
    kStepRetry,     // тимчасова помилка (мережа, 5xx, 429, 401/404) — повторити пізніше
    kStepFail,      // остаточна помилка (403, chat not found, інші 400)
    kStepMigrate,   // група стала супергрупою (s_err.migrate_to)
};

// Надіслати наступну частину повідомлення: клавіатура — лише під останньою, temp — для кожної
static StepRes send_step(const char *chat, const char *text, int kb, bool temp, TgDeliv &d)
{
    const char *body = text;
    bool plain_part = false;
    int nparts = 1;
    // Страховка для будь-якого повідомлення (і відповідей на команди): довше ліміту Telegram — одразу частинами
    if (!d.vis_max && d.part == 0 && util_tg_visible_len(text) > cfg::kTgVisibleMax) {
        d.vis_max = static_cast<uint16_t>(cfg::kTgVisibleMax);
    }
    if (d.vis_max) {
        nparts = msg_part(text, d.vis_max, d.part, &plain_part);
        if (d.part >= nparts) {
            return kStepDone;
        }
        body = s_part;
    }
    const bool last = d.part + 1 >= nparts;
    const int part_kb = last ? kb : kKbNone;
    int st;
    if (d.plain && !plain_part) {
        util_html_to_plain(body, s_plain, cfg::kTgMsgSize);
        st = send_one(chat, s_plain, part_kb, true);
    } else {
        st = send_one(chat, body, part_kb, plain_part);
        if (st == 400 && s_err.bad_html && !plain_part) {
            // HTML не розібрано — одразу ще раз простим текстом, клавіатура та сама
            ESP_LOGW(TAG, "HTML не розібрано (%s) — надсилаю в %s простим текстом", s_err.desc, chat);
            d.plain = 1;
            util_html_to_plain(body, s_plain, cfg::kTgMsgSize);
            st = send_one(chat, s_plain, part_kb, true);
        }
    }
    if (st == 200) {
        if (temp) {
            temp_add_last(chat);
        }
        d.part++;
        if (nparts > 1) {
            ESP_LOGI(TAG, "Частину %d/%d доставлено в %s", d.part, nparts, chat);
        }
        return last ? kStepDone : kStepMore;
    }
    if (st == 400 && s_err.too_long) {
        // Ділити (або ділити дрібніше) можна, поки жодної частини не доставлено — інакше зсунулися б межі частин
        if (d.part == 0 && (!d.vis_max || d.vis_max / 2 >= cfg::kTgSplitMinVis)) {
            d.vis_max = static_cast<uint16_t>(d.vis_max ? d.vis_max / 2 : cfg::kTgVisibleMax);
            ESP_LOGW(TAG, "Повідомлення задовге — надсилаю частинами (до %u символів)", (unsigned)d.vis_max);
            return kStepMore;
        }
        return kStepFail;
    }
    if (st == 400 && s_err.migrate_to) {
        return kStepMigrate;
    }
    if (st == 400 || st == 403) {
        return kStepFail;
    }
    return kStepRetry;
}

// Відповідь одразу (команди, кнопки, тест): частинами, якщо треба, з тими самими запасними варіантами; між
// частинами — пауза kTgGapChatMs / kTgGapGroupMs. 200 — доставлено повністю, інакше — останній HTTP-статус
static int send_text(const char *chat_id, const char *text, int kb = kKbNone, bool temp = false)
{
    TgDeliv d = {};
    for (int guard = 0; guard < 64; guard++) {
        const StepRes r = send_step(chat_id, text, kb, temp, d);
        if (r == kStepDone) {
            return 200;
        }
        if (r != kStepMore) {
            return s_err.code ? s_err.code : -1;
        }
        const int slot = chat_slot(chat_id);
        const int64_t wait = s_last_sent_ms[slot] + gap_ms(slot) - mono_ms();
        if (wait > 0) {
            vTaskDelay(pdMS_TO_TICKS(wait));
        }
    }
    return -1;
}

// ---------------------------------------------------------------------------
// Черга
// ---------------------------------------------------------------------------
struct TgMsg {
    char chat[cfg::kChatIdMaxLen + 1];   // "" — за targets
    uint8_t targets;
    uint8_t sent;                        // оброблено (біти kTgOwner/kTgGroup): доставлено або остаточна помилка
    uint8_t ok;                          // з них доставлено
    uint8_t kb;                          // TgKeyboard
    uint8_t temp;                        // 1 — видалити через kTempMsgTtlSec (звіт)
    TgDeliv d[2];                        // стан доставки: [0] — власник (або chat), [1] — група
    int64_t enq_ms;                      // коли поставлено в чергу (mono_ms)
    char *text;                          // у PSRAM, звільняє задача
    char *text_group;                    // окремий текст для групи (PSRAM); nullptr — спільний text
    uint32_t *refs;                      // посилання на записи (PSRAM) — для колбека завершення
    uint16_t nrefs;
    uint8_t origin;                      // TgOrigin
};

// Копія тексту в PSRAM (не довше kTgMsgSize); nullptr — мало пам'яті
static char *text_dup(const char *s)
{
    const size_t len = strnlen(s, cfg::kTgMsgSize - 1);
    char *p = static_cast<char *>(ps_alloc(len + 1));
    if (p) {
        memcpy(p, s, len);
        p[len] = '\0';
    }
    return p;
}

static void msg_free(TgMsg &m)
{
    free(m.text);
    free(m.text_group);
    free(m.refs);
    m.text = nullptr;
    m.text_group = nullptr;
    m.refs = nullptr;
}

static TgDoneCb s_done_cb[kTgOrigCount];
static std::atomic<uint32_t> s_dropped{0};   // відкинуто (черга повна, wait_ms = 0) з моменту запуску

void telegram_set_done_cb(uint8_t origin, TgDoneCb cb)
{
    if (origin < kTgOrigCount) {
        s_done_cb[origin] = cb;
    }
}

bool telegram_send_ex(const TgSendOpts &o)
{
    if (!s_queue || !o.html) {
        return false;
    }
    if (!telegram_configured()) {
        ESP_LOGD(TAG, "Telegram не налаштовано — повідомлення не ставиться в чергу");
        return false;
    }
    TgMsg m = {};
    util_copy(m.chat, sizeof(m.chat), o.chat ? o.chat : "");
    m.targets = o.chat && o.chat[0] ? kTgOwner : o.targets;   // конкретний чат — біт kTgOwner як позначка «оброблено»
    m.kb = o.kb == kTgKbReportLow ? kKbReportLow : kKbNone;   // публічні kTgKb… -> TgKeyboard
    m.temp = o.temp ? 1 : 0;
    m.origin = o.origin < kTgOrigCount ? o.origin : static_cast<uint8_t>(kTgOrigNone);
    m.enq_ms = mono_ms();
    m.text = text_dup(o.html);
    m.text_group = o.html_group ? text_dup(o.html_group) : nullptr;
    if (!m.text || (o.html_group && !m.text_group)) {   // без тексту групи не надсилати: у спільному — версії обладнання
        msg_free(m);
        return false;
    }
    if (o.refs && o.nrefs) {
        const size_t n = o.nrefs < UINT16_MAX ? o.nrefs : UINT16_MAX;
        m.refs = static_cast<uint32_t *>(ps_alloc(n * sizeof(uint32_t)));
        if (!m.refs) {
            msg_free(m);
            return false;
        }
        memcpy(m.refs, o.refs, n * sizeof(uint32_t));
        m.nrefs = static_cast<uint16_t>(n);
    }
    // Повна черга: нічого не викидаємо — сповіщення чекає місця (wait_ms), решта повертає false
    if (xQueueSend(s_queue, &m, o.wait_ms ? pdMS_TO_TICKS(o.wait_ms) : 0) != pdTRUE) {
        msg_free(m);
        if (!o.wait_ms) {
            s_dropped++;
            ESP_LOGW(TAG, "Черга повна — повідомлення відкинуто (усього з запуску: %u)", (unsigned)s_dropped.load());
        } else {
            ESP_LOGW(TAG, "Черга повна %u с — сповіщення не поставлено, наступна перевірка спробує знову",
                     (unsigned)(o.wait_ms / 1000));
        }
        return false;
    }
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
    return true;
}

static bool enqueue(const char *chat, uint8_t targets, const char *html, uint8_t kb = kKbNone, bool temp = false)
{
    TgSendOpts o;
    o.chat = chat;
    o.targets = targets;
    o.html = html;
    o.kb = kb;
    o.temp = temp;
    return telegram_send_ex(o);
}

bool telegram_send(const char *html, uint8_t targets) { return enqueue(nullptr, targets, html); }
bool telegram_send_chat(const char *chat_id, const char *html) { return enqueue(chat_id, 0, html); }
bool telegram_send_kb(const char *chat_id, uint8_t targets, const char *html, uint8_t kb, bool temp)
{
    return enqueue(chat_id, chat_id ? 0 : targets, html, kb, temp);
}

// true — повідомлення оброблено (доставлено або остаточно відхилено)
// ---------------------------------------------------------------------------
// Тимчасові повідомлення (звіт): бот видаляє їх через kTempMsgTtlSec — і в групі, і у власника. Перелік — у NVS
// "tg_tmp", щоб видалити й після перезапуску; час — настінний (потрібен NTP)
// ---------------------------------------------------------------------------
struct TempMsg {
    char chat[cfg::kChatIdMaxLen + 1];
    int64_t msg_id;
    int64_t del_at;   // Unix-час
};
static TempMsg *s_temp;   // kTempMsgMax записів (PSRAM)
static size_t s_temp_n = 0;
static bool s_temp_loaded = false;

static void temp_save()
{
    const esp_err_t err = storage_set_blob("tg_tmp", s_temp, s_temp_n * sizeof(TempMsg));
    if (err != ESP_OK) {   // видаляться й так, але не після перезапуску
        ESP_LOGW(TAG, "Перелік тимчасових повідомлень (%u) не збережено: %s", (unsigned)s_temp_n, esp_err_to_name(err));
    }
}

static void temp_load()
{
    size_t len = cfg::kTempMsgMax * sizeof(TempMsg);
    if (storage_get_blob("tg_tmp", s_temp, &len) == ESP_OK && len % sizeof(TempMsg) == 0) {
        s_temp_n = len / sizeof(TempMsg);
    } else {
        s_temp_n = 0;
    }
    s_temp_loaded = true;
}

// Додати повідомлення в перелік (уже є — лише змінити час видалення)
static void temp_add(const char *chat, int64_t id, int64_t del_at)
{
    if (id <= 0) {
        return;
    }
    if (!s_temp_loaded) {
        temp_load();
    }
    for (size_t i = 0; i < s_temp_n; i++) {
        if (s_temp[i].msg_id == id && !strcmp(s_temp[i].chat, chat)) {
            s_temp[i].del_at = del_at;
            temp_save();
            return;
        }
    }
    if (s_temp_n >= cfg::kTempMsgMax) {   // переповнено — забути найстаріше
        memmove(&s_temp[0], &s_temp[1], (s_temp_n - 1) * sizeof(TempMsg));
        s_temp_n--;
    }
    TempMsg &t = s_temp[s_temp_n++];
    util_copy(t.chat, sizeof(t.chat), chat);
    t.msg_id = id;
    t.del_at = del_at;
    temp_save();
}

// Запам'ятати щойно надіслане повідомлення (message_id — з відповіді sendMessage у s_rx)
static void temp_add_last(const char *chat)
{
    // Без NTP — від приблизного часу: видалиться, щойно час синхронізується й мине kTempMsgTtlSec
    temp_add(chat, sent_message_id(), (time_is_synced() ? time_now() : 0) + cfg::kTempMsgTtlSec);
}

static void temp_erase(size_t i)
{
    memmove(&s_temp[i], &s_temp[i + 1], (s_temp_n - i - 1) * sizeof(TempMsg));
    s_temp_n--;
}

// deleteMessage(s): 400 (уже видалено, старше 48 год, немає прав) і 403 — остаточно, повторювати не треба
static bool del_permanent(int status) { return status == 400 || status == 403; }

// deleteMessage(s) не вдалося тимчасово — пауза kTgDelPauseMs (429 — ще й глобальна позначка за retry_after)
static void del_pause(int status)
{
    if (status == 429) {
        set_rate_limit(tg_parse_error(status, s_rx).retry_after);
    }
    s_del_pause_until_ms = mono_ms() + cfg::kTgDelPauseMs;
    ESP_LOGW(TAG, "Видалення повідомлень: HTTP %d — пауза %u с", status, (unsigned)(cfg::kTgDelPauseMs / 1000));
}

// Чи можна зараз видаляти (немає паузи після збою і обмеження 429)
static bool del_allowed()
{
    const int64_t now = mono_ms();
    return now >= s_del_pause_until_ms && now >= s_rl_until_ms;
}

// ---------------------------------------------------------------------------
// Надійне видалення (пароль звіту, PIN-код, запити): тимчасовий збій — повтор за kTgDelFastMs, а не за kTgDelPauseMs:
// увесь цей час пароль видно. Повідомлення водночас є в s_temp (NVS), тож видалиться й після перезапуску
// ---------------------------------------------------------------------------
enum DelRes : uint8_t {
    kDelOk,        // видалено (або вже немає)
    kDelRefused,   // Telegram відмовив: немає прав, старше 48 год
    kDelLater,     // мережа, 429, 5xx — видалення повторюється
};
struct FastDel {
    char chat[cfg::kChatIdMaxLen + 1];
    int64_t msg_id;     // 0 — вільно
    int64_t next_ms;    // коли повторити (mono_ms)
    uint32_t pause_ms;
    bool leak;          // пароль звіту в групі: про результат повідомити (leak_result)
};
static FastDel s_fast[cfg::kTgDelFastMax];

static void leak_result(DelRes r);

static DelRes del_call(const char *chat, int64_t msg_id, int *retry_after)
{
    char body[96];
    snprintf(body, sizeof(body), "{\"chat_id\":%s,\"message_id\":%lld}", chat, (long long)msg_id);
    const int st = http_call("deleteMessage", body);
    const TgErr e = st == 200 ? TgErr{} : tg_parse_error(st, s_rx);
    *retry_after = 0;
    if (st == 200 || (st == 400 && strstr(e.desc, "message to delete not found"))) {
        ESP_LOGI(TAG, "Повідомлення %lld у чаті %s видалено", (long long)msg_id, chat);
        return kDelOk;
    }
    if (del_permanent(st)) {
        ESP_LOGW(TAG, "Повідомлення %lld у чаті %s не видалено: Telegram відмовив (HTTP %d %s)", (long long)msg_id, chat, st,
                 e.desc);
        return kDelRefused;
    }
    if (st == 429) {
        set_rate_limit(e.retry_after);
        *retry_after = e.retry_after;
    }
    ESP_LOGW(TAG, "Повідомлення %lld у чаті %s ще не видалено (HTTP %d) — спроба повториться", (long long)msg_id, chat, st);
    return kDelLater;
}

static DelRes delete_message(const char *chat, int64_t msg_id, bool leak = false)
{
    int ra;
    const DelRes r = del_call(chat, msg_id, &ra);
    if (r != kDelLater) {
        return r;
    }
    temp_add(chat, msg_id, time_now());
    FastDel *slot = nullptr;
    for (FastDel &f : s_fast) {
        if (!f.msg_id || (f.msg_id == msg_id && !strcmp(f.chat, chat))) {
            slot = &f;
            break;
        }
    }
    if (slot) {   // немає місця — видалить temp_tick(), лише не так швидко
        util_copy(slot->chat, sizeof(slot->chat), chat);
        slot->msg_id = msg_id;
        slot->pause_ms = cfg::kTgDelFastMs;
        slot->next_ms = ra ? s_rl_until_ms : mono_ms() + slot->pause_ms;
        slot->leak = leak;
    }
    return r;
}

static bool fast_pending(const TempMsg &t)
{
    for (const FastDel &f : s_fast) {
        if (f.msg_id == t.msg_id && !strcmp(f.chat, t.chat)) {
            return true;
        }
    }
    return false;
}

// Повторити термінові видалення; не більше одного за виклик
static void fast_tick()
{
    const int64_t now = mono_ms();
    if (now < s_rl_until_ms) {
        return;
    }
    for (FastDel &f : s_fast) {
        if (!f.msg_id || now < f.next_ms) {
            continue;
        }
        int ra;
        const DelRes r = del_call(f.chat, f.msg_id, &ra);
        if (r == kDelLater) {
            f.pause_ms = f.pause_ms * 2 < cfg::kTgDelPauseMs ? f.pause_ms * 2 : cfg::kTgDelPauseMs;
            f.next_ms = ra ? s_rl_until_ms : mono_ms() + f.pause_ms;
            return;
        }
        for (size_t i = 0; i < s_temp_n; i++) {
            if (s_temp[i].msg_id == f.msg_id && !strcmp(s_temp[i].chat, f.chat)) {
                temp_erase(i);
                temp_save();
                break;
            }
        }
        const bool leak = f.leak;
        f = {};
        if (leak) {
            leak_result(r);
        }
        return;
    }
}

// Видалити повідомлення, чий час настав (з задачі Telegram)
static void temp_tick()
{
    if (!s_temp_loaded) {
        temp_load();
    }
    if (!s_temp_n || !time_is_synced() || !del_allowed()) {
        return;
    }
    const int64_t now = time_now();
    bool changed = false;
    int calls = 0;
    for (size_t i = 0; i < s_temp_n && calls < cfg::kTempDelPerPass;) {   // решта — наступної секунди
        TempMsg &t = s_temp[i];
        if (t.del_at < cfg::kTempMsgTtlSec * 2) {
            t.del_at += now;   // збережено без NTP — відлік від зараз
            changed = true;
        }
        if (t.del_at > now || fast_pending(t)) {   // термінові — у fast_tick()
            i++;
            continue;
        }
        char body[96];
        snprintf(body, sizeof(body), "{\"chat_id\":%s,\"message_id\":%lld}", t.chat, (long long)t.msg_id);
        calls++;
        const int st = http_call("deleteMessage", body);
        // 400 — уже видалено або старше 48 год; інші помилки — повтор, але не довше доби
        if (st == 200 || del_permanent(st) || now - t.del_at > 24 * 3600) {
            ESP_LOGI(TAG, "Тимчасове повідомлення %lld у чаті %s видалено: HTTP %d", (long long)t.msg_id, t.chat, st);
            temp_erase(i);
            changed = true;
        } else {
            del_pause(st);   // мережа, 429, 5xx — спробуємо пізніше
            break;
        }
    }
    if (changed) {
        temp_save();
    }
}

// ---------------------------------------------------------------------------
// Очищення чату (кнопки під /System). Бот не отримує списку повідомлень, тож перебирає останні kClearSpanIds
// message_id від найбільшого побаченого: deleteMessages по 100 (відсутні Telegram пропускає); не вдалося — по одному.
// Працює крок за кроком у циклі задачі, щоб бот і далі відповідав. Telegram: у приватному чаті й без прав адміна
// видаляються лише повідомлення до 48 год; в групі чужі — лише якщо бот адмін з правом видаляти
// ---------------------------------------------------------------------------
static int64_t s_max_id_owner = 0;
static int64_t s_max_id_group = 0;

static void note_msg_id(const char *chat, int64_t id)
{
    if (id <= 0) {
        return;
    }
    if (s_tg.chat_id[0] && !strcmp(chat, s_tg.chat_id) && id > s_max_id_owner) {
        s_max_id_owner = id;
    } else if (s_tg.group_id[0] && !strcmp(chat, s_tg.group_id) && id > s_max_id_group) {
        s_max_id_group = id;
    }
}

struct ClearJob {
    bool active;
    bool group;
    char chat[cfg::kChatIdMaxLen + 1];
    char reply[cfg::kChatIdMaxLen + 1];
    int64_t lo;
    int64_t cur;        // наступний (найбільший) id ще не оброблений
    int64_t single_to;  // > 0 — пакет не видалився цілим: по одному до цього id (включно, вниз)
    bool silent;        // автоочищення — без повідомлення про результат
};
static ClearJob s_clear;

// Автоочищення: [0] — груповий чат, [1] — адмін чат; період у годинах (NVS "clr_g" / "clr_a"), наступний запуск — за
// часом роботи плати (після перезапуску відлік починається знову)
static uint32_t s_aclr_h[2];
static int64_t s_aclr_next_ms[2];
static const char *const kAclrKey[2] = {"clr_g", "clr_a"};

static void aclr_schedule(int k)
{
    s_aclr_next_ms[k] = s_aclr_h[k] ? esp_timer_get_time() / 1000 + static_cast<int64_t>(s_aclr_h[k]) * 3600 * 1000 : 0;
}

static void aclr_load()
{
    for (int k = 0; k < 2; k++) {
        uint32_t h = 0;
        storage_get_u32(kAclrKey[k], &h);
        s_aclr_h[k] = h <= 24 ? h : 0;
        aclr_schedule(k);
    }
}

static void aclr_text(int k, char *buf, size_t size)
{
    if (!s_aclr_h[k]) {
        util_copy(buf, size, "вимкнено");
        return;
    }
    const int64_t left_min = (s_aclr_next_ms[k] - esp_timer_get_time() / 1000) / 60000;
    char iv[32];
    util_fmt_interval_min(left_min > 0 ? static_cast<uint32_t>(left_min) : 0, iv, sizeof(iv));
    snprintf(buf, size, "кожні %u год (наступне через %s)", (unsigned)s_aclr_h[k], iv);
}

static void send_temp(const char *chat, const char *text);

static void clear_step()
{
    if (!s_clear.active || !del_allowed()) {
        return;
    }
    char body[1100];
    if (s_clear.single_to > 0) {
        // По одному, до 10 за крок; тимчасовий збій — пауза і повтор того самого id
        for (int k = 0; k < 10 && s_clear.cur >= s_clear.single_to; k++) {
            snprintf(body, sizeof(body), "{\"chat_id\":%s,\"message_id\":%lld}", s_clear.chat, (long long)s_clear.cur);
            const int st = http_call("deleteMessage", body);
            if (st != 200 && !del_permanent(st)) {
                del_pause(st);
                return;
            }
            s_clear.cur--;
        }
        if (s_clear.cur < s_clear.single_to) {
            s_clear.single_to = 0;
        }
    } else if (s_clear.cur >= s_clear.lo) {
        const int64_t from = s_clear.cur - 99 > s_clear.lo ? s_clear.cur - 99 : s_clear.lo;
        int o = snprintf(body, sizeof(body), "{\"chat_id\":%s,\"message_ids\":[", s_clear.chat);
        for (int64_t id = s_clear.cur; id >= from && o > 0 && o < static_cast<int>(sizeof(body)) - 24; id--) {
            o += snprintf(body + o, sizeof(body) - o, "%s%lld", id == s_clear.cur ? "" : ",", (long long)id);
        }
        snprintf(body + o, sizeof(body) - o, "]}");
        const int st = http_call("deleteMessages", body);
        if (st == 200) {
            s_clear.cur = from - 1;
        } else if (del_permanent(st)) {
            ESP_LOGW(TAG, "deleteMessages %lld…%lld -> HTTP %d, далі по одному", (long long)from, (long long)s_clear.cur, st);
            s_clear.single_to = from;
        } else {
            del_pause(st);   // мережа, 429, 5xx — той самий пакет пізніше
            return;
        }
    }
    if (s_clear.single_to == 0 && s_clear.cur < s_clear.lo) {
        s_clear.active = false;
        // Тимчасові повідомлення цього чату вже видалено — забути
        for (size_t i = 0; i < s_temp_n;) {
            if (!strcmp(s_temp[i].chat, s_clear.chat)) {
                temp_erase(i);
            } else {
                i++;
            }
        }
        temp_save();
        if (s_clear.silent) {
            ESP_LOGI(TAG, "Автоочищення чату %s завершено", s_clear.chat);
            return;
        }
        char text[400];
        snprintf(text, sizeof(text), "🧹 <b>%s очищено</b>\nTelegram дозволяє видалити повідомлення за останні 48 год.",
                 s_clear.group ? "Груповий чат" : "Адмін чат");
        ESP_LOGI(TAG, "Очищення чату %s завершено", s_clear.chat);
        send_temp(s_clear.reply, text);
    }
}

// Почати очищення; false — уже триває або чат невідомий
static bool clear_start(bool group, const char *reply_chat, char *buf, size_t size)
{
    if (s_clear.active) {
        snprintf(buf, size, "⏳ Очищення вже триває — зачекайте.");
        return false;
    }
    const char *chat = group ? s_tg.group_id : s_tg.chat_id;
    const int64_t hi = group ? s_max_id_group : s_max_id_owner;
    if (!chat[0] || hi <= 0) {
        snprintf(buf, size, "❌ Не вдалося очистити, причина: %s.", !chat[0] ? "груповий чат не задано"
                                                                           : "бот ще не бачив повідомлень цього чату");
        return false;
    }
    s_clear = {};
    s_clear.group = group;
    util_copy(s_clear.chat, sizeof(s_clear.chat), chat);
    util_copy(s_clear.reply, sizeof(s_clear.reply), reply_chat);
    s_clear.cur = hi;
    s_clear.lo = hi - cfg::kClearSpanIds + 1 > 1 ? hi - cfg::kClearSpanIds + 1 : 1;
    s_clear.active = true;
    ESP_LOGI(TAG, "Очищення чату %s: id %lld…%lld", chat, (long long)s_clear.lo, (long long)hi);
    buf[0] = '\0';   // результат надішле clear_step()
    return true;
}

// Викликати в циклі задачі: запустити автоочищення, коли настав час
static void aclr_tick()
{
    const int64_t now = esp_timer_get_time() / 1000;
    for (int k = 0; k < 2; k++) {
        if (!s_aclr_h[k] || now < s_aclr_next_ms[k] || s_clear.active) {
            continue;
        }
        aclr_schedule(k);
        char tmp[160];
        if (clear_start(k == 0, "", tmp, sizeof(tmp))) {
            s_clear.silent = true;
        } else {
            ESP_LOGI(TAG, "Автоочищення %s пропущено: %s", k == 0 ? "групового чату" : "адмін чату", tmp);
        }
    }
}

// Група стала супергрупою: новий Group ID — у налаштування (це скидає offset і меню: задача перечитає налаштування на
// початку циклу), а повтор надсилання — одразу в новий чат
static void migrate_group(int64_t to)
{
    char old_id[cfg::kChatIdMaxLen + 1];
    char new_id[cfg::kChatIdMaxLen + 1];
    util_copy(old_id, sizeof(old_id), s_tg.group_id);
    snprintf(new_id, sizeof(new_id), "%lld", (long long)to);
    TelegramSettings ns;
    telegram_get_settings(&ns);
    util_copy(ns.group_id, sizeof(ns.group_id), new_id);
    if (telegram_save_settings(ns) != ESP_OK) {
        ESP_LOGE(TAG, "Не вдалося зберегти новий Group ID %s", new_id);
    }
    memset(&ns, 0, sizeof(ns));
    util_copy(s_tg.group_id, sizeof(s_tg.group_id), new_id);   // копія задачі — одразу, не чекаючи наступного циклу
    s_max_id_group = 0;
    ESP_LOGW(TAG, "Група стала супергрупою: Group ID %s -> %s", old_id, new_id);
    char text[200];
    snprintf(text, sizeof(text), "ℹ️ Група стала супергрупою — Group ID автоматично оновлено: %s → %s", old_id, new_id);
    enqueue(nullptr, kTgOwner, text);
}

// Один крок доставки повідомлення з черги: не більше одного sendMessage (крім одразу повтору простим текстом).
// Повертає 0 — оброблено для всіх адресатів (кожному доставлено або остаточна помилка); інакше — час (mono_ms), не
// раніше якого робити наступний крок. Пауза темпу — не помилка: задача тим часом обробляє команди
static int64_t deliver_step(TgMsg &m)
{
    const int64_t now = mono_ms();
    int64_t hold = s_rl_until_ms;
    hold = s_backoff_until_ms > hold ? s_backoff_until_ms : hold;
    hold = s_token_until_ms > hold ? s_token_until_ms : hold;
    if (now < hold) {
        return hold;
    }
    for (int t = 0; t < 2; t++) {
        const uint8_t bit = t ? kTgGroup : kTgOwner;
        if (!(m.targets & bit) || (m.sent & bit)) {
            continue;
        }
        const char *chat = m.chat[0] ? m.chat : (t ? s_tg.group_id : s_tg.chat_id);
        if (!chat[0]) {
            m.sent |= bit;   // групу не задано
            continue;
        }
        const int slot = chat_slot(chat);
        const int64_t ready = s_last_sent_ms[slot] + gap_ms(slot);
        if (s_last_sent_ms[slot] && now < ready) {
            return ready;
        }
        switch (send_step(chat, slot == 1 && m.text_group ? m.text_group : m.text, m.kb, m.temp, m.d[t])) {
        case kStepDone:
            m.sent |= bit;
            m.ok |= bit;
            return now;
        case kStepMore:
            return now;
        case kStepFail:
            ESP_LOGW(TAG, "Повідомлення в %s не доставлено остаточно: HTTP %d %s", chat, s_err.code, s_err.desc);
            m.sent |= bit;
            return now;
        case kStepMigrate: {
            char to[cfg::kChatIdMaxLen + 1];
            snprintf(to, sizeof(to), "%lld", (long long)s_err.migrate_to);
            if (slot == 1) {
                migrate_group(s_err.migrate_to);
            } else if (strcmp(to, s_tg.group_id) != 0) {
                m.sent |= bit;   // невідомий чат — нікуди переносити
                return now;
            }
            if (m.chat[0]) {
                util_copy(m.chat, sizeof(m.chat), to);
            }
            return now;
        }
        case kStepRetry:
        default: {
            int64_t next = s_rl_until_ms;
            next = s_backoff_until_ms > next ? s_backoff_until_ms : next;
            next = s_token_until_ms > next ? s_token_until_ms : next;
            return next > now ? next : now + cfg::kTgRetryMinMs;
        }
        }
    }
    return 0;
}

// Повідомлення оброблено для всіх адресатів: колбек джерела (записи — відомі), звільнити
static void msg_done(TgMsg &m)
{
    const bool delivered = m.ok != 0;
    if (!delivered) {
        ESP_LOGW(TAG, "Повідомлення не доставлено жодному адресату (джерело %u)", (unsigned)m.origin);
    }
    if (m.origin != kTgOrigNone && m.origin < kTgOrigCount && s_done_cb[m.origin]) {
        s_done_cb[m.origin](m.origin, m.refs, m.nrefs, delivered);
    }
    msg_free(m);
}

// ---------------------------------------------------------------------------
// Команди
// ---------------------------------------------------------------------------
static void json_str_field(const char *key, char *out, size_t size)
{
    out[0] = '\0';
    char pat[32];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(s_rx, pat);
    if (!p) {
        return;
    }
    p += strlen(pat);
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < size) {
        out[n++] = *p++;
    }
    out[n] = '\0';
}

// ---------------------------------------------------------------------------
// Таблиця команд: з неї будуються меню Telegram (setMyCommands), довідка /info і розбір команд.
// Telegram дозволяє в меню лише малі літери, тож у меню — "cve", а в довідці — "/CVE"; регістр команди
// при розборі не важливий (/CVE, /cve, /Cve@bot — те саме).
// ---------------------------------------------------------------------------
enum TgAct : uint8_t {
    kActHelp,
    kActSystem,      // стан пристрою + адмін-кнопки (власник, PIN-код)
    kActFwStatus,    // стан перевірки релізів + кнопки продуктів
    kActCveStatus,   // стан перевірки вразливостей + кнопки продуктів
    kActRepStatus,   // налаштування звіту + кнопки звіту
    kActCveSev,      // кнопки «Останні 5 Critical / High / Medium / Low» (arg = продукт × 10 + рівень)
    kActFwFilter,    // кнопка «Firmware фільтр» під /System
    kActCveFilter,   // кнопка «CVE фільтр» під /System
    kActRepFilter,   // кнопка «Report фільтр» під /System
    kActReportFull,  // сформувати повний звіт: Critical/High, потім Medium/Low
    kActReport,      // сформувати звіт Critical/High
    kActReportLow,   // сформувати звіт Medium/Low
    kActCheckFw,     // кнопка під /System: ручна перевірка релізів (власник)
    kActCheckCve,    // кнопка під /System: ручна перевірка вразливостей (власник)
    kActWebOffNow,   // кнопка під /System: вимкнути веб без повторного PIN-коду (сесія)
    kActWebOnNow,    // кнопка під /System: увімкнути веб
    kActResetFwAsk,  // кнопка «Обнулити Firmware» → підтвердження
    kActResetCveAsk, // кнопка «Обнулити CVE» → підтвердження
    kActResetFw,     // підтверджено: забути відомі релізи
    kActResetCve,    // підтверджено: забути відомі вразливості
    kActResetNo,     // обнулення / оновлення скасовано
    kActOtaAsk,      // кнопка «Оновитись» → підтвердження
    kActOtaInstall,  // підтверджено: оновити прошивку з GitHub
    kActClearAsk,    // «Очистити груповий / адмін чат» → підтвердження (arg: 0 — група, 1 — адмін чат)
    kActClear,       // підтверджено: очистити
    kActAutoClrAsk,  // «Автоочищення групового / адмін чату» → вибір періоду (arg: 0 — група, 1 — адмін чат)
    kActAutoClrSet,  // обрано період (arg: чат * 100 + години)
    kActLatest,      // актуальні релізи продукту (arg — Product)
    kActRecent,      // останні вразливості продукту (arg — Product)
};

enum TgMenu : uint8_t {
    kMenuHidden = 0,   // працює, але в меню й довідці немає (старі назви)
    kMenuOwner,        // меню й довідка лише власника
    kMenuAll,          // меню й довідка власника і групи
};

struct TgCmd {
    const char *cmd;     // як у меню Telegram (малими літерами)
    const char *label;   // як у довідці
    TgAct act;
    uint8_t menu;        // TgMenu
    const char *desc;    // опис у меню
    const char *help;    // опис у довідці
};

static const TgCmd kCmds[] = {
    // Спільні (меню групи — у цьому порядку)
    {"cve", "CVE", kActCveStatus, kMenuAll, "Останні 5 вразливостей за кожним із продуктів",
     "відображає останні 5 вразливостей за кожним із продуктів"},
    {"firmware", "Firmware", kActFwStatus, kMenuAll, "Інформація про релізи", "відображає інформацію про релізи"},
    {"report", "Report", kActRepStatus, kMenuAll, "Звіт вразливостей",
     "звіт вразливостей для версій вашого обладнання (щоденний, тижневий або місячний)"},
    {"system", "System", kActSystem, kMenuOwner, "Загальний стан пристрою та керування",
     "загальний стан пристрою та керування"},
    {"info", "info", kActHelp, kMenuAll, "Довідка", "довідка"},
    // Старі назви — для звички й старих повідомлень
    {"help", nullptr, kActHelp, kMenuHidden, nullptr, nullptr},
    {"start", nullptr, kActHelp, kMenuHidden, nullptr, nullptr},
    {"status", nullptr, kActSystem, kMenuHidden, nullptr, nullptr},
    {"firmwarestatus", nullptr, kActFwStatus, kMenuHidden, nullptr, nullptr},
    {"cvestatus", nullptr, kActCveStatus, kMenuHidden, nullptr, nullptr},
    {"reportstatus", nullptr, kActRepStatus, kMenuHidden, nullptr, nullptr},
    {"reportlowcve", nullptr, kActReportLow, kMenuHidden, nullptr, nullptr},
    {"reportall", nullptr, kActReportLow, kMenuHidden, nullptr, nullptr},
};

// Звіт: потрібен пароль звіту, відповіді — тимчасові
static bool is_report_act(TgAct a)
{
    return a == kActRepStatus || a == kActReportFull || a == kActReport || a == kActReportLow;
}

// Команду виконує лише власник (у своєму чаті або в групі)
static bool act_owner_only(TgAct a)
{
    switch (a) {
    case kActSystem:
    case kActCheckFw:
    case kActCheckCve:
    case kActWebOffNow:
    case kActWebOnNow:
    case kActResetFwAsk:
    case kActResetCveAsk:
    case kActResetFw:
    case kActResetCve:
    case kActResetNo:
    case kActOtaAsk:
    case kActOtaInstall:
    case kActFwFilter:
    case kActCveFilter:
    case kActRepFilter:
    case kActClearAsk:
    case kActClear:
    case kActAutoClrAsk:
    case kActAutoClrSet:
        return true;
    default:
        return false;
    }
}

// "cve" → kActCveStatus. Релізи й вразливості окремого продукту — лише кнопками під /Firmware і /CVE
// (f:N / c:N, див. parse_callback). false — невідома
static bool find_command(const char *cmd, TgAct *act, int *arg)
{
    *arg = -1;
    for (const TgCmd &c : kCmds) {
        if (!strcmp(cmd, c.cmd)) {
            *act = c.act;
            return true;
        }
    }
    return false;
}

static void menu_add(cJSON *arr, const char *cmd, const char *desc)
{
    cJSON *c = cJSON_CreateObject();
    if (!c) {
        return;
    }
    cJSON_AddStringToObject(c, "command", cmd);
    cJSON_AddStringToObject(c, "description", desc);
    cJSON_AddItemToArray(arr, c);
}

// Команда в меню й довідці цього чату (owner — чат власника)
static bool cmd_listed(const TgCmd &c, bool owner) { return c.menu == kMenuAll || (owner && c.menu == kMenuOwner); }

// scope_chat: nullptr — за замовчуванням (усі чати), інакше — конкретний чат.
// Групі: /cve, /firmware, /report, /info; власнику — ще /system (перед /info).
// Старі назви в меню не потрапляють, але працюють.
// user — лише для цього учасника чату scope_chat (scope chat_member)
static bool set_commands_scope(const char *scope_chat, bool owner, const char *user = nullptr)
{
    cJSON *root = cJSON_CreateObject();
    cJSON *arr = root ? cJSON_AddArrayToObject(root, "commands") : nullptr;
    if (!arr) {
        cJSON_Delete(root);
        return false;
    }
    for (const TgCmd &c : kCmds) {
        if (cmd_listed(c, owner)) {
            menu_add(arr, c.cmd, c.desc);
        }
    }
    if (scope_chat) {
        cJSON *sc = cJSON_AddObjectToObject(root, "scope");
        cJSON_AddStringToObject(sc, "type", user ? "chat_member" : "chat");
        cJSON_AddNumberToObject(sc, "chat_id", strtod(scope_chat, nullptr));
        if (user) {
            cJSON_AddNumberToObject(sc, "user_id", strtod(user, nullptr));
        }
    }
    bool ok = cJSON_PrintPreallocated(root, s_tx, cfg::kTgTxBufSize, false);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    int st = http_call("setMyCommands", s_tx);
    if (st != 200) {
        ESP_LOGW(TAG, "setMyCommands(%s) -> HTTP %d %.200s", scope_chat ? scope_chat : "default", st, s_rx);
    }
    return st == 200;
}

static void set_commands()
{
    // Старі меню з ширших областей (задані раніше, зокрема через @BotFather) — прибрати, щоб не плутали
    static const char *const kStale[] = {"all_private_chats", "all_group_chats", "all_chat_administrators"};
    for (const char *t : kStale) {
        char body[96];
        snprintf(body, sizeof(body), "{\"scope\":{\"type\":\"%s\"}}", t);
        http_call("deleteMyCommands", body);
    }
    bool ok = set_commands_scope(nullptr, false);                 // за замовчуванням — як у групі
    ok = set_commands_scope(s_tg.chat_id, true) && ok;            // власник — усі
    if (s_tg.group_id[0]) {
        ok = set_commands_scope(s_tg.group_id, false) && ok;      // група
        // Власник у групі бачить те саме меню, що й усі (без /system): прибрати колишнє окреме меню власника
        char body[160];
        snprintf(body, sizeof(body), "{\"scope\":{\"type\":\"chat_member\",\"chat_id\":%s,\"user_id\":%s}}",
                 s_tg.group_id, s_tg.chat_id);
        http_call("deleteMyCommands", body);
    }
    if (ok) {
        s_commands_set = true;
        ESP_LOGI(TAG, "Меню команд оновлено");
    }
}

static void appendf(char *buf, size_t size, size_t *o, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void appendf(char *buf, size_t size, size_t *o, const char *fmt, ...)
{
    if (*o >= size) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *o, size - *o, fmt, ap);
    va_end(ap);
    if (n > 0) {
        *o += static_cast<size_t>(n) < size - *o ? static_cast<size_t>(n) : size - *o - 1;
    }
}

// owner — чат власника (ще й /System); у групі — лише спільні команди
static void build_help(char *buf, size_t size, bool owner)
{
    size_t o = 0;
    buf[0] = '\0';
    appendf(buf, size, &o,
            "🛡 <b>%s</b>\n"
            "Стежу за новими релізами FortiOS (FortiGate), FortiSwitchOS (FortiSwitch), FortiClient (Windows, macOS, "
            "Linux, EMS), FortiAuthenticator, FortiNAC-F, FortiWeb, FortiManager, FortiAnalyzer, FortiSIEM, FortiPAM, "
            "FortiSOAR та їхніми вразливостями\n\n",
            cfg::kDeviceName);
    // Команди меню: "/CVE — …;" — крапка з комою після кожної, крім останньої
    const TgCmd *last = nullptr;
    for (const TgCmd &c : kCmds) {
        if (cmd_listed(c, owner)) {
            last = &c;
        }
    }
    for (const TgCmd &c : kCmds) {
        if (cmd_listed(c, owner)) {
            appendf(buf, size, &o, "/%s — %s%s\n", c.label, c.help, &c == last ? "" : ";");
        }
    }
    appendf(buf, size, &o, "\n🔎 Вразливості версії — напишіть продукт і версію, наприклад FortiOS 7.4.8\n");
    appendf(buf, size, &o, "\n📦 <a href=\"https://github.com/%s\">Репозиторій проєкту на GitHub</a>\n", cfg::kOtaRepo);
    if (o > 0 && buf[o - 1] == '\n') {
        buf[o - 1] = '\0';
    }
}
// ---------------------------------------------------------------------------
// Команда з PIN-кодом (/system): лише власник; бот просить PIN-код у відповідь (force_reply),
// чекає kPinTtlSec; kPinMaxFails невірних поспіль — блокування kPinLockSec, /system мовчки ігнорується
// ---------------------------------------------------------------------------
enum PinKind : uint8_t { kPinNone = 0, kPinSystem };
struct PinPending {
    uint8_t kind;
    char chat[cfg::kChatIdMaxLen + 1];
    int64_t expires_us;
};
static PinPending s_pend;

static constexpr const char *kPinWhat = "Стан пристрою і керування (/System)";   // у запиті PIN-коду
static constexpr const char *kPinFail = "Стан пристрою не показано";              // PIN-код не задано / час вийшов

// Лише цифри (1–15) — так виглядає відповідь з PIN-кодом
static bool all_digits(const char *t)
{
    size_t n = 0;
    for (; t[n]; n++) {
        if (t[n] < '0' || t[n] > '9' || n >= 15) {
            return false;
        }
    }
    return n > 0;
}

// Запит PIN-коду: force_reply — щоб бот побачив відповідь і в групі з режимом приватності
static void ask_pin(const char *chat, int64_t reply_to)
{
    s_pend.kind = kPinSystem;
    util_copy(s_pend.chat, sizeof(s_pend.chat), chat);
    s_pend.expires_us = esp_timer_get_time() + static_cast<int64_t>(cfg::kPinTtlSec) * 1000000;
    char text[256];
    snprintf(text, sizeof(text), "🔐 %s\n\nВведіть PIN-код у відповідь на це повідомлення (протягом %u хв).",
             kPinWhat, (unsigned)(cfg::kPinTtlSec / 60));
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return;
    }
    cJSON_AddStringToObject(root, "chat_id", chat);
    cJSON_AddStringToObject(root, "text", text);
    cJSON *m = cJSON_AddObjectToObject(root, "reply_markup");
    if (m) {
        cJSON_AddTrueToObject(m, "force_reply");
        cJSON_AddStringToObject(m, "input_field_placeholder", "PIN-код");
        cJSON_AddTrueToObject(m, "selective");   // у групі — лише автору команди
    }
    if (reply_to > 0) {
        cJSON *rp = cJSON_AddObjectToObject(root, "reply_parameters");
        if (rp) {
            cJSON_AddNumberToObject(rp, "message_id", static_cast<double>(reply_to));
            cJSON_AddTrueToObject(rp, "allow_sending_without_reply");
        }
    }
    bool ok = cJSON_PrintPreallocated(root, s_tx, cfg::kTgTxBufSize, false);
    cJSON_Delete(root);
    int st = ok ? http_call("sendMessage", s_tx) : 400;
    s_last_sent_ms[chat_slot(chat)] = mono_ms();
    ESP_LOGI(TAG, "Запит PIN-коду (%s) -> HTTP %d", kPinWhat, st);
}

// message_id з відповіді sendMessage (s_rx); 0 — не знайдено
static int64_t sent_message_id()
{
    const char *p = s_rx ? strstr(s_rx, "\"message_id\":") : nullptr;
    return p ? strtoll(p + 13, nullptr, 10) : 0;
}

static void remember_panel(const char *chat, int64_t msg_id)
{
    if (msg_id > 0) {
        util_copy(s_panel_chat, sizeof(s_panel_chat), chat);
        s_panel_msg = msg_id;
    }
}

void telegram_web_state_changed()
{
    s_panel_refresh = true;
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
}

// Кнопки «Вимкнути / Увімкнути веб-інтерфейс» під /System
static void web_apply(bool on, char *buf, size_t size)
{
    const bool was = web_server_enabled();
    if (!web_server_set_enabled(on)) {
        snprintf(buf, size, "⚠️ Веб-інтерфейс не %s, причина: не вдалося %s HTTP-сервер.", on ? "увімкнено" : "вимкнено",
                 on ? "запустити" : "зупинити");
        return;
    }
    s_panel_refresh = true;   // кнопка в панелі /system — за новим станом
    if (on) {
        snprintf(buf, size, "%s", was ? "✅ Веб-інтерфейс уже увімкнено" : "✅ Веб-інтерфейс увімкнено");
    } else {
        snprintf(buf, size, "%s\nУвімкнути — /system → «🔓 Увімкнути веб-інтерфейс»", was ? "🔒 Веб-інтерфейс вимкнено" : "🔒 Веб-інтерфейс уже вимкнено");
    }
}

// ---------------------------------------------------------------------------
// /System: після правильного PIN-коду адмін-кнопки (a:…) діють kAdminSessionSec у тому ж чаті
// ---------------------------------------------------------------------------
struct AdminSession {
    char chat[cfg::kChatIdMaxLen + 1];
    int64_t until_us;
};
static AdminSession s_adm;

static void admin_session_start(const char *chat)
{
    util_copy(s_adm.chat, sizeof(s_adm.chat), chat);
    s_adm.until_us = esp_timer_get_time() + static_cast<int64_t>(cfg::kAdminSessionSec) * 1000000;
}

static bool admin_session_ok(const char *chat)
{
    return s_adm.chat[0] && !strcmp(s_adm.chat, chat) && esp_timer_get_time() < s_adm.until_us;
}

// Стан пристрою (без звіту вразливостей) і стан керування; кнопки — kKbSystem
static void build_system(char *buf, size_t size)
{
    char up[48];
    char now_s[24];
    char fw[64];
    util_fmt_duration(esp_timer_get_time() / 1000000, up, sizeof(up));
    util_fmt_datetime(time_now(), now_s, sizeof(now_s));
    ota_version_text(fw, sizeof(fw));
    size_t o = 0;
    buf[0] = '\0';
    appendf(buf, size, &o,
            "📊 <b>%s</b>\n"
            "Wi-Fi: %d dBm\n"
            "Час: %s\n"
            "Працює: %s\n"
            "Вільна пам'ять: %u КБ (PSRAM %u КБ)\n"
            "Прошивка: %s\n\n",
            cfg::kDeviceName, net_get_rssi(), now_s, up,
            (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
            (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024), fw);
    // Стан перевірок релізів і вразливостей (раніше — у /Firmware і /CVE)
    char *sec = static_cast<char *>(ps_alloc(768));
    if (sec) {
        fortios_check_lines(sec, 768);
        appendf(buf, size, &o, "🛡 <b>Релізи:</b>\n%s\n", sec);
        psirt_check_lines(sec, 768);
        appendf(buf, size, &o, "🚨 <b>Вразливості:</b>\n%s\n", sec);
        report_status_text(sec, 768, true);
        appendf(buf, size, &o, "📊 <b>Звіт вразливостей:</b>\n%s\n", sec);
        free(sec);
    }
    // Стан джерел даних — як на вкладці «Стан» у веб-інтерфейсі
    char *h = static_cast<char *>(ps_alloc(2560));
    if (h) {
        health_summary_text(h, 2560);
        char ol[128];
        ota_status_line(ol, sizeof(ol));
        char tl[512];
        telegram_status_text(tl, sizeof(tl));
        appendf(buf, size, &o, "%s\n%s\n%s\n\n", h, tl, ol);
        free(h);
    }
    if (web_server_enabled()) {
        appendf(buf, size, &o, "Веб-інтерфейс: ✅ увімкнено\n");
    } else {
        appendf(buf, size, &o, "Веб-інтерфейс: 🔒 вимкнено\n");
    }
    appendf(buf, size, &o, "Пароль веб-інтерфейсу: %s\n", auth_has_password() ? "задано" : "⚠️ не задано — вхід без пароля");
    char res[8];
    if (fortios_check_result(res, sizeof(res)) == 1) {
        appendf(buf, size, &o, "Ручна перевірка: 🔄 триває\n");
    }
    if (o > 0 && buf[o - 1] == '\n') {
        buf[o - 1] = '\0';
    }
}

// Відповідь власника з PIN-кодом на запит бота
static void handle_pin(const char *chat, const char *pin, int64_t msg_id)
{
    delete_message(chat, msg_id);
    char buf[512];
    buf[0] = '\0';
    const PinPending p = s_pend;
    if (esp_timer_get_time() > p.expires_us) {
        s_pend.kind = kPinNone;
        snprintf(buf, sizeof(buf), "⌛ %s, причина: час на введення PIN-коду вийшов. Повторіть команду.", kPinFail);
        send_text(chat, buf);
        return;
    }
    uint32_t lock_s = 0;
    bool just_locked = false;
    int left = 0;
    AuthResult r = auth_check_pin(pin, &lock_s, &just_locked, &left);
    if (r == AuthResult::Wrong) {
        snprintf(buf, sizeof(buf), "❌ Невірний PIN-код. Залишилось спроб: %d.", left);
        send_text(chat, buf);
        return;
    }
    s_pend.kind = kPinNone;
    if (r == AuthResult::Locked) {
        if (just_locked) {
            snprintf(buf, sizeof(buf),
                     "🔒 <b>Захист адмін-команд</b>\n\n%d невірні PIN-коди поспіль (%s). Команду /system "
                     "заблоковано на %u хв — бот на неї не відповідатиме.\n\n"
                     "Якщо це були не ви — змініть PIN-код у веб-інтерфейсі (вкладка «Безпека»).",
                     cfg::kPinMaxFails, kPinWhat, (unsigned)(cfg::kPinLockSec / 60));
            telegram_send(buf, kTgAll);
        }
        return;   // під час блокування — мовчки
    }
    // PIN-код запитується лише для /system: стан пристрою й адмін-кнопки (сесія kAdminSessionSec)
    char *big = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    if (!big) {
        return;
    }
    admin_session_start(chat);
    build_system(big, cfg::kTgMsgSize);
    int st = send_text(chat, big, kKbSystem);
    if (st == 200) {
        remember_panel(chat, sent_message_id());
    }
    ESP_LOGI(TAG, "/system після PIN-коду -> HTTP %d", st);
    free(big);
}

// ---------------------------------------------------------------------------
// Виконання: команда і кнопка зводяться до дії (TgAct + arg), яку виконує run_action()
// ---------------------------------------------------------------------------
struct TgCtx {
    const char *chat;     // звідки запит — туди й відповідь
    int64_t msg_id;       // повідомлення з командою або з натиснутою кнопкою
    bool sender_owner;    // відправник — власник (за from.id)
    const char *from;     // id відправника ("" — невідомо)
};

static constexpr const char *kPrevBusy = "⏳ Попередній запит ще виконується — зачекайте.";

static void report_reply(const TgCtx &c, RepKind kind, char *buf, size_t size)
{
    if (!auth_has_reppw()) {
        snprintf(buf, size, "❌ Звіт недоступний, причина: не задано пароль звіту. Задайте його у веб-інтерфейсі "
                            "(вкладка «Безпека»).");
        return;
    }
    switch (report_request(c.chat, kind)) {
    case kRepReqOk:
        snprintf(buf, size, "⏳ Формую %s…", kind == kRepFull  ? "повний звіт вразливостей"
                                                    : kind == kRepLow ? "перелік вразливостей Medium і Low"
                                                                      : "звіт вразливостей");
        break;
    case kRepReqVerBusy:
        snprintf(buf, size, "%s", kPrevBusy);
        break;
    case kRepReqSchedPending:
        snprintf(buf, size, "⏳ Плановий звіт ще надсилається — спробуйте, щойно він надійде");
        break;
    default:
        snprintf(buf, size, "⏳ Звіт уже формується — зачекайте");
        break;
    }
}

// Текст відповіді — у buf (порожній — не відповідати); повертає клавіатуру під відповіддю
static int run_action(TgAct act, int arg, const TgCtx &c, char *buf, size_t size)
{
    buf[0] = '\0';
    if (act_owner_only(act) && !c.sender_owner) {
        if (act == kActCheckFw || act == kActCheckCve) {
            snprintf(buf, size, "🔒 Ручна перевірка доступна лише власнику бота");
        } else if (act == kActSystem) {
            snprintf(buf, size, "🔒 Ця команда лише для власника");
        }
        return kKbNone;   // чужі натискання адмін-кнопок — мовчки
    }
    switch (act) {
    case kActHelp:
        build_help(buf, size, !strcmp(c.chat, s_tg.chat_id));
        return kKbNone;
    case kActSystem:
        // Стан і адмін-кнопки — лише після PIN-коду (див. handle_pin)
        if (auth_pin_locked(nullptr)) {
            // після kPinMaxFails невірних PIN-кодів — мовчки
        } else if (!auth_has_pin()) {
            snprintf(buf, size,
                     "❌ %s, причина: PIN-код не задано.\n\nЗадайте його у веб-інтерфейсі: вкладка «Безпека» → «PIN-код для Telegram».",
                     kPinFail);
        } else {
            ask_pin(c.chat, c.msg_id);
        }
        return kKbNone;
    case kActFwStatus:
        fortios_status_text(buf, size);
        return kKbFirmware;
    case kActCveStatus:
        psirt_status_text(buf, size);
        return kKbCve;
    case kActFwFilter:
        fortios_filter_text(buf, size);
        return kKbNone;
    case kActCveFilter:
        psirt_filter_text(buf, size);
        return kKbNone;
    case kActRepFilter:
        report_filter_text(buf, size);
        return kKbNone;
    case kActRepStatus:
        report_status_text(buf, size, false);
        return kKbReport;
    case kActReportFull:
    case kActReport:
    case kActReportLow:
        report_reply(c, act == kActReportFull ? kRepFull : act == kActReportLow ? kRepLow : kRepHigh, buf, size);
        return kKbNone;
    case kActLatest:
        if (arg >= 0 && arg < kProductCount) {
            fortios_latest_text(arg, buf, size);
        }
        return kKbNone;
    case kActRecent:
        if (arg >= 0 && arg < kProductCount) {
            psirt_recent_text(arg, buf, size);
            return kKbCveSev + arg;
        }
        return kKbNone;
    case kActCveSev:
        // Відповідь надішле фонова задача; тут — лише якщо попередній запит ще виконується
        if (!psirt_sev_request(c.chat, arg / 10, arg % 10)) {
            snprintf(buf, size, "⏳ Попередній перелік ще формується — зачекайте кілька секунд.");
        }
        return kKbNone;
    case kActCheckFw:
    case kActCheckCve: {
        const int scope = act == kActCheckFw ? 1 : 2;
        if (fortios_request_check(c.chat, scope)) {
            snprintf(buf, size, "%s", scope == 1 ? "🔄 Перевіряю релізи…" : "🔄 Перевіряю вразливості…");
        } else {
            snprintf(buf, size, "⏳ Перевірка вже триває");
        }
        return kKbNone;
    }
    case kActWebOffNow:
    case kActWebOnNow:
        web_apply(act == kActWebOnNow, buf, size);
        return kKbNone;
    case kActResetFwAsk:
        snprintf(buf, size,
                 "⚠️ <b>Обнулити Firmware?</b>\nПлата забуде відомі релізи. Наступна перевірка запам'ятає поточні без "
                 "окремих сповіщень і надішле список актуальних версій.");
        return kKbResetFw;
    case kActResetCveAsk:
        snprintf(buf, size,
                 "⚠️ <b>Обнулити CVE?</b>\nПлата забуде відомі вразливості. Наступна перевірка запам'ятає поточні без "
                 "окремих сповіщень.");
        return kKbResetCve;
    case kActResetFw:
        fortios_reset_history();
        snprintf(buf, size, "🗑 Історію релізів обнулено. Застосується під час наступної перевірки релізів.");
        return kKbNone;
    case kActResetCve:
        psirt_reset_history();
        snprintf(buf, size, "🗑 Історію вразливостей обнулено. Застосується під час наступної перевірки вразливостей.");
        return kKbNone;
    case kActResetNo:
        snprintf(buf, size, "Скасовано");
        return kKbNone;
    case kActClearAsk:
        if (arg == 1) {
            snprintf(buf, size,
                     "⚠️ <b>Очистити адмін чат?</b>\nБот видалить останні за 48 год. повідомлення цього чату.");
        } else {
            snprintf(buf, size,
                     "⚠️ <b>Очистити груповий чат?</b>\nБот видалить останні за 48 год. повідомлення групи.\n"
                     "Нагадування: Для видалення повідомлень користувачів групи необхідно мати права адміністратора.");
        }
        return arg == 1 ? kKbClearAdmin : kKbClearGroup;
    case kActClear:
        clear_start(arg == 0, c.chat, buf, size);
        return kKbNone;
    case kActAutoClrAsk: {
        char st[96];
        aclr_text(arg == 1 ? 1 : 0, st, sizeof(st));
        snprintf(buf, size, "⏱ <b>Автоочищення %s</b>\nЗараз: %s\nОберіть, як часто очищати:",
                 arg == 1 ? "адмін чату" : "групового чату", st);
        return arg == 1 ? kKbAutoClrAdmin : kKbAutoClrGroup;
    }
    case kActAutoClrSet: {
        const int k = arg >= 100 ? 1 : 0;
        const uint32_t h = static_cast<uint32_t>(arg % 100);
        if (storage_set_u32(kAclrKey[k], h) != ESP_OK) {
            snprintf(buf, size, "❌ Не вдалося зберегти налаштування.");
            return kKbNone;
        }
        s_aclr_h[k] = h;
        aclr_schedule(k);
        char st[96];
        aclr_text(k, st, sizeof(st));
        snprintf(buf, size, "✅ Автоочищення %s: %s", k ? "адмін чату" : "групового чату", st);
        return kKbNone;
    }
    case kActOtaAsk:
        snprintf(buf, size,
                 "⚠️ <b>Оновитись?</b>\nПлата перевірить наявність нової версії на GitHub, встановить її і "
                 "перезапуститься (~1 хв). Якщо нова прошивка не запуститься — повернеться попередня.");
        return kKbOtaConfirm;
    case kActOtaInstall:
        snprintf(buf, size, "%s", ota_start(true, c.chat) ? "🔎 Перевіряю наявність оновлення…"
                                                            : "⏳ Оновлення вже перевіряється або встановлюється");
        return kKbNone;
    }
    return kKbNone;
}

// Виконати дію і надіслати відповідь; what — для журналу ("/cve", "кнопка f:0"). Повертає message_id відповіді
// (0 — не надіслано)
static int64_t respond(TgAct act, int arg, const TgCtx &c, const char *what)
{
    char *buf = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    if (!buf) {
        return 0;
    }
    int64_t sent = 0;
    int kb = run_action(act, arg, c, buf, cfg::kTgMsgSize);
    if (buf[0]) {
        // Відповідь на /report і «⏳ Формую…» — теж тимчасові
        int st = send_text(c.chat, buf, kb, is_report_act(act));
        ESP_LOGI(TAG, "Відповідь на %s: %u байтів -> HTTP %d", what, (unsigned)strlen(buf), st);
        sent = st == 200 ? sent_message_id() : 0;
    }
    free(buf);
    return sent;
}

// ---------------------------------------------------------------------------
// Звіт — з паролем звіту в будь-якому чаті. Пароль вводиться лише в чаті з ботом: /report (і старі /reportall тощо) у
// групі — запит в особистий чат автора команди, а в групу — кнопка-посилання на нього; у чаті власника — запит там само.
// Після правильного пароля кнопки звіту діють kRepSessionSec для того, хто його ввів, у чаті, звідки команда
// ---------------------------------------------------------------------------
struct RepPend {
    int64_t expires_us;                  // 0 — запис вільний
    char chat[cfg::kChatIdMaxLen + 1];   // звідки команда — туди й кнопки звіту
    char user[cfg::kChatIdMaxLen + 1];   // хто вводить (id = його особистий чат з ботом); "" — невідомо (анонімно)
    char code[9];                        // посилання ?start=r<код> (одноразове); "" — немає
    bool asked;                          // запит пароля надіслано: текст з особистого чату — спроба
    TgAct act;                           // що виконати після правильного пароля
    int64_t prompt_id;                   // запит пароля в особистому чаті
    int64_t group_msg;                   // повідомлення з кнопкою-посиланням у групі
};
static RepPend s_rpend[cfg::kRepPwPending];

struct RepSess {
    char chat[cfg::kChatIdMaxLen + 1];
    char user[cfg::kChatIdMaxLen + 1];
    int64_t until_us;
};
static RepSess s_rsess[4];

static bool rep_session_ok(const char *chat, const char *user)
{
    const int64_t now = esp_timer_get_time();
    for (const RepSess &s : s_rsess) {
        if (s.until_us > now && user[0] && !strcmp(s.chat, chat) && !strcmp(s.user, user)) {
            return true;
        }
    }
    return false;
}

static void rep_session_start(const char *chat, const char *user)
{
    const int64_t now = esp_timer_get_time();
    RepSess *slot = &s_rsess[0];
    for (RepSess &s : s_rsess) {
        if ((!strcmp(s.chat, chat) && !strcmp(s.user, user)) || s.until_us < slot->until_us) {
            slot = &s;
            if (!strcmp(s.chat, chat) && !strcmp(s.user, user)) {
                break;
            }
        }
    }
    util_copy(slot->chat, sizeof(slot->chat), chat);
    util_copy(slot->user, sizeof(slot->user), user);
    slot->until_us = now + static_cast<int64_t>(cfg::kRepSessionSec) * 1000000;
}

static void send_temp(const char *chat, const char *text)
{
    send_text(chat, text, kKbNone, true);
}

// Запис, у якому бот чекає на пароль від цієї людини (зокрема прострочений: про це скажемо); nullptr — не чекає
static RepPend *rpend_asked(const char *user)
{
    for (RepPend &p : s_rpend) {
        if (p.expires_us && p.asked && user[0] && !strcmp(p.user, user)) {
            return &p;
        }
    }
    return nullptr;
}

// Звільнити запис: запит пароля і повідомлення з кнопкою-посиланням більше не потрібні
static void rpend_free(RepPend &p)
{
    const RepPend old = p;
    p = {};
    if (old.group_msg > 0) {
        delete_message(old.chat, old.group_msg);
    }
    if (old.prompt_id > 0) {
        delete_message(old.user, old.prompt_id);
    }
}

// Новий запис; попередній запит тієї самої людини замінюється. Вільного немає — замість найстарішого
static RepPend &rpend_new(const char *user)
{
    RepPend *slot = &s_rpend[0];
    for (RepPend &p : s_rpend) {
        if (p.expires_us && user[0] && !strcmp(p.user, user)) {
            slot = &p;
            break;
        }
        if (p.expires_us < slot->expires_us) {
            slot = &p;
        }
    }
    if (slot->expires_us) {
        rpend_free(*slot);
    }
    return *slot;
}

static void rpend_restart(RepPend &p)
{
    p.expires_us = esp_timer_get_time() + static_cast<int64_t>(cfg::kRepPwTtlSec) * 1000000;
}

// sendMessage з готовим JSON (root звільняється); тимчасове повідомлення. message_id або 0
static int64_t send_json_temp(const char *chat, cJSON *root, const char *what)
{
    const bool ok = cJSON_PrintPreallocated(root, s_tx, cfg::kTgTxBufSize, false);
    cJSON_Delete(root);
    const int st = ok ? http_call("sendMessage", s_tx) : 400;
    s_last_sent_ms[chat_slot(chat)] = mono_ms();
    ESP_LOGI(TAG, "%s у чаті %s -> HTTP %d", what, chat, st);
    if (st != 200) {
        if (st == 429) {
            set_rate_limit(tg_parse_error(st, s_rx).retry_after);
        }
        return 0;
    }
    const int64_t id = sent_message_id();
    note_msg_id(chat, id);
    temp_add_last(chat);
    return id;
}

static void add_reply_to(cJSON *root, int64_t msg_id)
{
    cJSON *rp = msg_id > 0 ? cJSON_AddObjectToObject(root, "reply_parameters") : nullptr;
    if (rp) {
        cJSON_AddNumberToObject(rp, "message_id", static_cast<double>(msg_id));
        cJSON_AddTrueToObject(rp, "allow_sending_without_reply");
    }
}

// Повідомлення з однією кнопкою-посиланням (url = "" — без кнопки). message_id або 0
static int64_t send_link(const char *chat, const char *text, const char *btn, const char *url, int64_t reply_to)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return 0;
    }
    cJSON_AddStringToObject(root, "chat_id", chat);
    cJSON_AddStringToObject(root, "text", text);
    if (url[0]) {
        cJSON *rm = cJSON_AddObjectToObject(root, "reply_markup");
        cJSON *rows = rm ? cJSON_AddArrayToObject(rm, "inline_keyboard") : nullptr;
        cJSON *b = cJSON_CreateObject();
        if (rows && b) {
            cJSON_AddStringToObject(b, "text", btn);
            cJSON_AddStringToObject(b, "url", url);
            cJSON_AddItemToArray(kb_row(rows), b);
        } else {
            cJSON_Delete(b);
        }
    }
    add_reply_to(root, reply_to);
    return send_json_temp(chat, root, "Повідомлення з кнопкою-посиланням");
}

// Запит пароля в особистий чат p.user; note — рядок перед ним («❌ Невірний пароль…»). false — не надіслано
static bool send_reppw_prompt(RepPend &p, const char *note, int64_t reply_to)
{
    char text[400];
    snprintf(text, sizeof(text), "%s🔐 Звіт вразливостей\n\nВведіть пароль звіту у відповідь на це повідомлення (протягом %u хв).",
             note, (unsigned)(cfg::kRepPwTtlSec / 60));
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return false;
    }
    cJSON_AddStringToObject(root, "chat_id", p.user);
    cJSON_AddStringToObject(root, "text", text);
    cJSON *m = cJSON_AddObjectToObject(root, "reply_markup");
    if (m) {
        cJSON_AddTrueToObject(m, "force_reply");
        cJSON_AddStringToObject(m, "input_field_placeholder", "Пароль звіту");
    }
    add_reply_to(root, reply_to);
    p.prompt_id = send_json_temp(p.user, root, "Запит пароля звіту");
    if (!p.prompt_id) {
        return false;
    }
    p.asked = true;
    rpend_restart(p);
    return true;
}

// Команда звіту без сесії: попросити пароль — в особистому чаті автора команди
static void ask_reppw(const TgCtx &c, TgAct act)
{
    if (auth_reppw_locked(nullptr)) {
        return;   // блокування — мовчки
    }
    if (!auth_has_reppw()) {
        send_temp(c.chat, "🔒 Необхідно задати пароль звіту у веб-інтерфейсі (вкладка «Безпека»).");
        return;
    }
    RepPend &p = rpend_new(c.from);
    util_copy(p.chat, sizeof(p.chat), c.chat);
    util_copy(p.user, sizeof(p.user), c.from);
    p.act = act;
    rpend_restart(p);
    if (c.from[0] && !strcmp(c.chat, c.from)) {   // чат власника з ботом
        if (!send_reppw_prompt(p, "", c.msg_id)) {
            p = {};
        }
        return;
    }
    const bool dm = c.from[0] && send_reppw_prompt(p, "", 0);
    ensure_bot_name();
    char url[128] = "";
    if (s_bot_name[0] && dm) {
        snprintf(url, sizeof(url), "https://t.me/%s", s_bot_name);
    } else if (s_bot_name[0]) {
        // Людина ще не відкривала бота (або команда анонімна): бот напише їй після Start за цим посиланням
        snprintf(p.code, sizeof(p.code), "%08x", (unsigned)esp_random());
        snprintf(url, sizeof(url), "https://t.me/%s?start=r%s", s_bot_name, p.code);
    }
    p.group_msg = send_link(c.chat, "🔐 Звіт захищено паролем. Введіть його в чаті з ботом — кнопки звіту з'являться тут.",
                            "🔐 Ввести пароль", url, c.msg_id);
}

// Пароль від того, на кого чекає запис p (в особистому чаті p.user, у власника — в чаті з ботом)
static void handle_reppw(RepPend &p, const char *pw, int64_t msg_id)
{
    char user[sizeof(p.user)];
    util_copy(user, sizeof(user), p.user);
    delete_message(user, msg_id);
    if (esp_timer_get_time() > p.expires_us) {
        rpend_free(p);
        send_temp(user, "⌛ Час на введення пароля звіту вийшов. Повторіть /report.");
        return;
    }
    const bool owner = !strcmp(user, s_tg.chat_id);
    uint32_t lock_s = 0;
    bool just_locked = false;
    int left = 0;
    const AuthResult r = auth_check_reppw(pw, &lock_s, &just_locked, &left);
    if (r == AuthResult::Wrong) {
        char note[160];
        snprintf(note, sizeof(note), "❌ Невірний пароль звіту. Залишилось спроб: %d.\n\n", left);
        const int64_t old = p.prompt_id;
        if (!send_reppw_prompt(p, note, 0)) {
            p.prompt_id = old;   // новий запит не надіслано — чекаємо за старим
        } else if (old > 0) {
            delete_message(user, old);
        }
        return;
    }
    if (r == AuthResult::Locked) {
        rpend_free(p);
        if (just_locked) {
            char buf[400];
            snprintf(buf, sizeof(buf),
                     "🔒 <b>Захист звіту</b>\n\n%d невірних паролів звіту поспіль. /report і кнопки звіту "
                     "заблоковано на %u хв.\n\nЯкщо це хтось чужий — змініть пароль звіту у веб-інтерфейсі "
                     "(вкладка «Безпека»).",
                     cfg::kRepPwMaxFails, (unsigned)(cfg::kRepPwLockSec / 60));
            telegram_send(buf, kTgAll);
        }
        if (!owner) {
            send_temp(user, "🔒 Звіт тимчасово заблоковано через невірні паролі.");
        }
        return;
    }
    char chat[sizeof(p.chat)];
    util_copy(chat, sizeof(chat), p.chat);
    const TgAct act = p.act;
    rpend_free(p);
    rep_session_start(chat, user);
    ESP_LOGI(TAG, "Пароль звіту вірний (чат %s, користувач %s)", chat, user);
    const TgCtx c = {chat, 0, owner, user};
    const int64_t menu = respond(act, -1, c, "пароль звіту");
    if (!strcmp(chat, user)) {
        return;
    }
    if (!menu) {
        send_temp(user, "⚠️ Пароль прийнято, але надіслати кнопки в групу не вдалося. Повторіть там /report — пароль "
                        "поки що не потрібен.");
        return;
    }
    char url[96] = "";
    if (!strncmp(chat, "-100", 4)) {
        snprintf(url, sizeof(url), "https://t.me/c/%s/%lld", chat + 4, (long long)menu);
    }
    send_link(user, "✅ Пароль прийнято — кнопки звіту в групі.", "↩️ До звіту", url, 0);
}

// Пароль звіту в тексті: увесь текст без пробілів по краях або останнє з 2–3 слів («пароль: Qwerty123»). Не більше
// kRepPwGuardPerMin перевірок на хвилину. Знайдено — пароль у pw
static bool reppw_try(const char *t, size_t len, char *pw, size_t size)
{
    static int64_t s_from_ms = 0;
    static int s_n = 0;
    const int64_t now = mono_ms();
    if (!s_n || now - s_from_ms >= 60 * 1000) {
        s_from_ms = now;
        s_n = 0;
    }
    if (!len || len >= size || s_n >= cfg::kRepPwGuardPerMin) {
        return false;
    }
    memcpy(pw, t, len);
    pw[len] = '\0';
    bool hashed = false;
    const bool ok = auth_is_reppw(pw, &hashed);
    if (hashed && ++s_n == cfg::kRepPwGuardPerMin) {
        ESP_LOGW(TAG, "Стеження за паролем звіту: %d перевірок за хвилину — решту повідомлень цієї хвилини пропущено", s_n);
    }
    if (!ok) {
        memset(pw, 0, size);
    }
    return ok;
}

static bool reppw_in_text(const char *text, char *pw, size_t size)
{
    static const char *const kWs = " \t\r\n";
    text += strspn(text, kWs);
    size_t len = strlen(text);
    while (len && strchr(kWs, text[len - 1])) {
        len--;
    }
    if (reppw_try(text, len, pw, size)) {
        return true;
    }
    int words = 0;
    size_t last = 0, last_len = 0;
    for (size_t i = 0; i < len && words <= 3;) {
        last = i;
        last_len = strcspn(text + i, kWs);
        last_len = i + last_len > len ? len - i : last_len;
        words++;
        i += last_len;
        i += strspn(text + i, kWs);
    }
    if (words < 2 || words > 3) {
        return false;
    }
    vTaskDelay(1);
    return reppw_try(text + last, last_len, pw, size);
}

// Результат видалення пароля з групи. Поки він видимий, у групу нічого не писати: це лише привернуло б до нього увагу
static void leak_result(DelRes r)
{
    if (r == kDelRefused) {
        enqueue(nullptr, kTgOwner,
                "⚠️ <b>Пароль звіту лишився в груповому чаті</b> — Telegram не дав боту його видалити. Видаліть "
                "повідомлення вручну і змініть пароль.");
        return;
    }
    if (r == kDelOk && s_tg.group_id[0]) {
        send_temp(s_tg.group_id, "⚠️ Повідомлення з паролем звіту видалено. Пароль вводьте лише в чаті з ботом: надішліть "
                                 "/report і натисніть кнопку.");
    }
}

// Пароль звіту написали не там, де бот його чекає: видалити, кнопок звіту не давати
static void handle_leak(const char *chat, bool group, int64_t msg_id)
{
    ESP_LOGW(TAG, "Пароль звіту в повідомленні %lld чату %s", (long long)msg_id, chat);
    const DelRes r = delete_message(chat, msg_id, group);
    if (!group) {
        if (r == kDelOk) {
            send_temp(chat, "🧹 Повідомлення з паролем звіту видалено.");
        }
        return;
    }
    if (r != kDelRefused) {
        char text[512];
        snprintf(text, sizeof(text),
                 "⚠️ <b>Пароль звіту потрапив у груповий чат</b> — %s, але учасники могли його побачити. Змініть пароль: "
                 "веб-інтерфейс → «Безпека».",
                 r == kDelOk ? "повідомлення видалено" : "повідомлення буде видалено, щойно Telegram відповість");
        enqueue(nullptr, kTgOwner, text);
    }
    leak_result(r);
}

// Повідомлення в особистому чаті з ботом (user — його id). true — оброблено: посилання з кодом або пароль звіту.
// Для чату власника решта — у process_updates()
static bool handle_reppw_private(const char *user, const char *text, int64_t msg_id, bool owner)
{
    static const char kStart[] = "/start r";
    if (!strncmp(text, kStart, sizeof(kStart) - 1)) {
        const char *code = text + sizeof(kStart) - 1;
        for (RepPend &p : s_rpend) {
            if (!p.expires_us || !p.code[0] || strcmp(p.code, code) != 0) {
                continue;
            }
            if (esp_timer_get_time() > p.expires_us) {
                rpend_free(p);
                send_temp(user, "⌛ Час на введення пароля звіту вийшов. Повторіть /report.");
                return true;
            }
            if (auth_reppw_locked(nullptr)) {
                rpend_free(p);
                send_temp(user, "🔒 Звіт тимчасово заблоковано через невірні паролі.");
                return true;
            }
            for (RepPend &o : s_rpend) {   // попередній запит цієї людини замінюється
                if (&o != &p && o.expires_us && !strcmp(o.user, user)) {
                    rpend_free(o);
                }
            }
            util_copy(p.user, sizeof(p.user), user);
            if (send_reppw_prompt(p, "", 0)) {
                p.code[0] = '\0';   // посилання одноразове
            }
            return true;
        }
    }
    if (owner) {
        return false;
    }
    RepPend *p = rpend_asked(user);
    if (!p) {
        return false;
    }
    if (text[0] == '/') {   // команда — не спроба, хіба що це і є пароль
        char pw[cfg::kRepPwMaxBytes + 1];
        if (!reppw_try(text, strlen(text), pw, sizeof(pw))) {
            return false;
        }
        memset(pw, 0, sizeof(pw));
    }
    handle_reppw(*p, text, msg_id);
    return true;
}

static void handle_command(const char *chat, const char *text, int64_t msg_id, bool sender_owner, const char *from)
{
    // "/CVE@BotName args" -> "cve"; команди для іншого бота ігноруємо
    char cmd[32] = {};
    size_t i = 0;
    const char *p = text + 1;
    while (*p && *p != ' ' && *p != '@' && i + 1 < sizeof(cmd)) {
        char ch = *p++;
        cmd[i++] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
    }
    if (*p == '@') {
        const char *name = p + 1;
        size_t nl = strcspn(name, " ");
        if (s_bot_name[0] && (nl != strlen(s_bot_name) || strncasecmp(name, s_bot_name, nl) != 0)) {
            return;
        }
    }
    ESP_LOGI(TAG, "Команда /%s з чату %s", cmd, chat);
#if CONFIG_FG_TEST_HOOKS
    // Прихована тестова команда власника: /testburst N — N фіктивних сповіщень у чергу (CONFIG_FG_TEST_HOOKS)
    if (!strcmp(cmd, "testburst")) {
        if (sender_owner) {
            const int n = *p == ' ' ? atoi(p + 1) : 12;
            send_text(chat, psirt_test_burst(n) ? "🧪 Тестова пачка поставлена у формування — див. журнал"
                                                : "🧪 Тестова пачка: N від 1 до 80, або попередня ще формується");
        }
        return;
    }
    // /testforget N — забути N найновіших відомих оголошень PSIRT (наступна «Перевірити CVE» надішле їх знову)
    if (!strcmp(cmd, "testforget")) {
        if (sender_owner) {
            char t[120];
            snprintf(t, sizeof(t), "🧪 Забуто відомих вразливостей: %d. Далі — «Перевірити CVE»",
                     psirt_test_forget(*p == ' ' ? atoi(p + 1) : 1));
            send_text(chat, t);
        }
        return;
    }
    // /testrev N — збережена дата перегляду N оголошень — на добу раніше (наступна «Перевірити CVE» — «Оновлені»)
    if (!strcmp(cmd, "testrev")) {
        if (sender_owner) {
            char t[140];
            snprintf(t, sizeof(t), "🧪 Змінено дату перегляду вразливостей: %d. Далі — «Перевірити CVE»",
                     psirt_test_rev(*p == ' ' ? atoi(p + 1) : 1));
            send_text(chat, t);
        }
        return;
    }
#endif
    const TgCtx c = {chat, msg_id, sender_owner, from};
    TgAct act;
    int arg;
    if (!find_command(cmd, &act, &arg)) {
        send_text(chat, "Невідома команда. /info — список команд");
        return;
    }
    if (is_report_act(act)) {
        if (!rep_session_ok(chat, from)) {
            ask_reppw(c, act);
            return;
        }
        rep_session_start(chat, from);   // користується — продовжити ще на kRepSessionSec
    }
    char what[40];
    snprintf(what, sizeof(what), "/%s", cmd);
    respond(act, arg, c, what);
}

// «FortiOS 6.0.12» — вразливості цієї версії; на інший текст бот не відповідає
static void handle_version(const char *chat, const char *text)
{
    int prod;
    uint8_t plat;
    char ver[16];
    if (!product_version_parse(text, &prod, &plat, ver, sizeof(ver))) {
        return;
    }
    if (!psirt_ver_request(chat, prod, plat, ver)) {
        send_temp(chat, kPrevBusy);
        return;
    }
    // Відповідь іде через чергу, яку розбирає ця сама задача, тож це повідомлення — завжди перше
    char buf[160];
    snprintf(buf, sizeof(buf), "🔎 Шукаю вразливості %s %s…", kProducts[prod].name, ver);
    send_temp(chat, buf);
}

// Мітка кнопки → дія:
//   "f:N" / "c:N" — актуальні релізи / останні вразливості групи N (кнопки під /Firmware і /CVE);
//   "r:f" / "r:h" / "r:l" — звіт повний / Critical/High / Medium/Low (під /Report і під самим звітом);
//   "a:…" — адмін-кнопки під /System: f / c — перевірка релізів / CVE, w0 / w1 — вимкнути / увімкнути веб,
//           rf / rc — обнулити Firmware / CVE (з підтвердженням xf / xc, скасування n);
//           oc — перевірити оновлення, ou — оновитись (з підтвердженням xu);
//   "s:f" / "s:c" / "s:r" — колишні кнопки під /status (лишаються робочими під старими повідомленнями)
static bool parse_callback(const char *data, TgAct *act, int *arg)
{
    *arg = -1;
    if (strlen(data) < 3 || data[1] != ':') {
        return false;
    }
    const char *v = data + 2;
    switch (data[0]) {
    case 'f':
    case 'c': {
        char *end = nullptr;
        long n = strtol(v, &end, 10);
        if (end == v || *end || n < 0 || n >= kProductCount) {
            return false;
        }
        *act = data[0] == 'f' ? kActLatest : kActRecent;
        *arg = static_cast<int>(n);
        return true;
    }
    case 'v': {
        // "v:<продукт>:<рівень 1–4>"
        int p = -1, l = -1;
        char tail = 0;
        if (sscanf(v, "%d:%d%c", &p, &l, &tail) != 2 || p < 0 || p >= kProductCount || l < 1 || l > 4) {
            return false;
        }
        *act = kActCveSev;
        *arg = p * 10 + l;
        return true;
    }
    case 'r':
        if (!strcmp(v, "f") || !strcmp(v, "h") || !strcmp(v, "l")) {
            *act = v[0] == 'f' ? kActReportFull : v[0] == 'l' ? kActReportLow : kActReport;
            return true;
        }
        return false;
    case 'a': {
        // Адмін-кнопки під /System (лише власник, у сесії після PIN-коду)
        static const struct {
            const char *v;
            TgAct act;
        } kAdm[] = {{"f", kActCheckFw},     {"c", kActCheckCve},     {"w0", kActWebOffNow}, {"w1", kActWebOnNow},
                    {"rf", kActResetFwAsk}, {"rc", kActResetCveAsk}, {"xf", kActResetFw},   {"xc", kActResetCve},
                    {"n", kActResetNo},     {"oc", kActOtaAsk},    {"ou", kActOtaAsk},    {"xu", kActOtaInstall},
                    {"cg", kActClearAsk},   {"ca", kActClearAsk},    {"xg", kActClear},     {"xa", kActClear},
                    {"ag", kActAutoClrAsk}, {"aa", kActAutoClrAsk}};
        for (const auto &a : kAdm) {
            if (!strcmp(v, a.v)) {
                *act = a.act;
                if (*act == kActClearAsk || *act == kActClear || *act == kActAutoClrAsk) {
                    *arg = v[1] == 'a' ? 1 : 0;   // cg/xg/ag — група, ca/xa/aa — адмін чат
                }
                return true;
            }
        }
        if (v[0] == 't' && (v[1] == 'g' || v[1] == 'a') && v[2]) {
            // a:t<g|a><години> — період автоочищення
            const int h = atoi(v + 2);
            for (uint8_t a : kAutoClrHours) {
                if (a == h) {
                    *act = kActAutoClrSet;
                    *arg = (v[1] == 'a' ? 100 : 0) + h;
                    return true;
                }
            }
        }
        return false;
    }
    case 's':
        if (!strcmp(v, "f")) {
            *act = kActFwStatus;
        } else if (!strcmp(v, "c")) {
            *act = kActCveStatus;
        } else if (!strcmp(v, "r")) {
            *act = kActRepStatus;
        } else if (!strcmp(v, "ff")) {
            *act = kActFwFilter;   // «Firmware фільтр» під /System (лише власник)
        } else if (!strcmp(v, "cf")) {
            *act = kActCveFilter;  // «CVE фільтр» під /System
        } else if (!strcmp(v, "rf")) {
            *act = kActRepFilter;  // «Report фільтр» під /System
        } else {
            return false;
        }
        return true;
    default:
        return false;
    }
}

// Відповідь на натискання: прибирає «годинник» на кнопці; alert — спливаюче вікно лише тому, хто натиснув
static void answer_callback(const char *id, const char *alert = nullptr, bool popup = true)
{
    char body[320];
    if (alert && !popup) {
        snprintf(body, sizeof(body), "{\"callback_query_id\":\"%.100s\",\"text\":\"%s\"}", id, alert);
    } else if (alert) {
        snprintf(body, sizeof(body), "{\"callback_query_id\":\"%.100s\",\"text\":\"%s\",\"show_alert\":true}", id, alert);
    } else {
        snprintf(body, sizeof(body), "{\"callback_query_id\":\"%.100s\"}", id);
    }
    http_call("answerCallbackQuery", body);
}

// Прибрати кнопки з повідомлення (підтвердження обнулення — після відповіді)
static void remove_keyboard(const char *chat, int64_t msg_id)
{
    char body[128];
    snprintf(body, sizeof(body), "{\"chat_id\":%s,\"message_id\":%lld,\"reply_markup\":{\"inline_keyboard\":[]}}", chat,
             (long long)msg_id);
    http_call("editMessageReplyMarkup", body);
}

// Оновити текст і кнопки останньої панелі /system (стан веб-інтерфейсу змінився)
static void refresh_panel()
{
    if (!s_panel_msg || !s_panel_chat[0]) {
        return;
    }
    char *big = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    cJSON *root = big ? cJSON_CreateObject() : nullptr;
    if (!root) {
        free(big);
        return;
    }
    build_system(big, cfg::kTgMsgSize);
    cJSON_AddStringToObject(root, "chat_id", s_panel_chat);
    cJSON_AddNumberToObject(root, "message_id", static_cast<double>(s_panel_msg));
    cJSON_AddStringToObject(root, "text", big);
    cJSON_AddStringToObject(root, "parse_mode", "HTML");
    add_keyboard(root, kKbSystem);
    cJSON *lp = cJSON_AddObjectToObject(root, "link_preview_options");
    if (lp) {
        cJSON_AddTrueToObject(lp, "is_disabled");
    }
    bool ok = cJSON_PrintPreallocated(root, s_tx, cfg::kTgTxBufSize, false);
    cJSON_Delete(root);
    free(big);
    int st = ok ? http_call("editMessageText", s_tx) : 400;
    ESP_LOGI(TAG, "Панель /system оновлено (веб-інтерфейс %s) -> HTTP %d", web_server_enabled() ? "увімкнено" : "вимкнено", st);
}

static void handle_callback(const char *chat, const char *id, const char *data, bool sender_owner, int64_t msg_id,
                            const char *from)
{
    TgAct act;
    int arg;
    if (!parse_callback(data, &act, &arg)) {
        answer_callback(id);
        ESP_LOGW(TAG, "Невідома кнопка %.20s", data);
        return;
    }
    if (act_owner_only(act) && !sender_owner) {
        // Чужі натискання адмін-кнопок у групі — без повідомлення в чат
        answer_callback(id, "🔒 Лише для власника бота");
        ESP_LOGW(TAG, "Кнопку %.20s натиснув не власник", data);
        return;
    }
    if (data[0] == 'a' && !admin_session_ok(chat)) {
        char alert[160];
        snprintf(alert, sizeof(alert), "⌛ Кнопки діють %u хв після PIN-коду. Викличте /system знову.",
                 (unsigned)(cfg::kAdminSessionSec / 60));
        answer_callback(id, alert);
        return;
    }
    if (is_report_act(act) && rep_session_ok(chat, from)) {
        rep_session_start(chat, from);   // користується — продовжити ще на kRepSessionSec
    } else if (is_report_act(act)) {
        char alert[256];
        snprintf(alert, sizeof(alert), "🔒 Звіт захищено паролем: надішліть /report і введіть пароль звіту (кнопки діють %u хв після пароля).",
                 (unsigned)(cfg::kRepSessionSec / 60));
        answer_callback(id, alert);
        return;
    }
    if (act == kActCveSev) {
        answer_callback(id, "🔎 Шукаю на fortiguard.fortinet.com…", false);
    } else {
        answer_callback(id);
    }
    if (act == kActWebOffNow || act == kActWebOnNow) {
        remember_panel(chat, msg_id);   // кнопку натиснуто в цій панелі — її й оновити
    }
    if (act == kActResetFw || act == kActResetCve || act == kActResetNo || act == kActOtaInstall || act == kActClear ||
        act == kActAutoClrSet) {
        remove_keyboard(chat, msg_id);   // щоб не підтвердити двічі
    }
    const TgCtx c = {chat, msg_id, sender_owner, from};
    char what[40];
    snprintf(what, sizeof(what), "кнопку %.20s", data);
    respond(act, arg, c, what);
}
static void handle_member(cJSON *mcm);

// rx — відповідь getUpdates (від задачі tgpoll), trunc — не вмістилася в буфер
static void process_updates(const char *rx, bool trunc)
{
    cJSON *root = cJSON_Parse(rx);
    if (!root && trunc && s_upd_limit > 1) {
        // Не вмістилася пачка — забрати ті самі оновлення по одному, нічого не пропускаючи
        ESP_LOGW(TAG, "Відповідь getUpdates обрізана — далі по одному оновленню");
        s_upd_limit = 1;
        return;
    }
    if (root) {
        s_upd_limit = cfg::kTgUpdatesLimit;
    }
    if (!root) {
        ESP_LOGW(TAG, "Відповідь getUpdates не розібрано (обрізана: %d) — оновлення пропущено", trunc);
        // Пропускаємо пачку, щоб не застрягти на ній
        const char *p = rx;
        while ((p = strstr(p, "\"update_id\":")) != nullptr) {
            p += 12;
            int64_t id = strtoll(p, nullptr, 10);
            if (id >= s_offset) {
                s_offset = id + 1;
            }
        }
        return;
    }
    cJSON *res = cJSON_GetObjectItem(root, "result");
    cJSON *u;
    cJSON_ArrayForEach(u, res)
    {
        cJSON *uid = cJSON_GetObjectItem(u, "update_id");
        if (cJSON_IsNumber(uid)) {
            int64_t id = static_cast<int64_t>(uid->valuedouble);
            if (id >= s_offset) {
                s_offset = id + 1;
            }
        }
        cJSON *mcm = cJSON_GetObjectItem(u, "my_chat_member");
        if (mcm) {
            handle_member(mcm);
            continue;
        }
        cJSON *cb = cJSON_GetObjectItem(u, "callback_query");
        if (cb) {
            cJSON *cbid = cJSON_GetObjectItem(cb, "id");
            cJSON *cbdata = cJSON_GetObjectItem(cb, "data");
            cJSON *ccid = cJSON_GetObjectItem(cJSON_GetObjectItem(cJSON_GetObjectItem(cb, "message"), "chat"), "id");
            if (!cJSON_IsString(cbid) || !cJSON_IsString(cbdata) || !cJSON_IsNumber(ccid)) {
                continue;
            }
            char cchat[cfg::kChatIdMaxLen + 1];
            snprintf(cchat, sizeof(cchat), "%lld", (long long)ccid->valuedouble);
            if (strcmp(cchat, s_tg.chat_id) && !(s_tg.group_id[0] && !strcmp(cchat, s_tg.group_id))) {
                ESP_LOGW(TAG, "Кнопку з чужого чату %s проігноровано", cchat);
                continue;
            }
            cJSON *cfid = cJSON_GetObjectItem(cJSON_GetObjectItem(cb, "from"), "id");
            char cfrom[cfg::kChatIdMaxLen + 1] = "";
            if (cJSON_IsNumber(cfid)) {
                snprintf(cfrom, sizeof(cfrom), "%lld", (long long)cfid->valuedouble);
            }
            cJSON *cmid = cJSON_GetObjectItem(cJSON_GetObjectItem(cb, "message"), "message_id");
            if (cJSON_IsNumber(cmid)) {
                note_msg_id(cchat, static_cast<int64_t>(cmid->valuedouble));
            }
            handle_callback(cchat, cbid->valuestring, cbdata->valuestring,
                            s_tg.chat_id[0] && !strcmp(cfrom, s_tg.chat_id),
                            cJSON_IsNumber(cmid) ? static_cast<int64_t>(cmid->valuedouble) : 0, cfrom);
            continue;
        }
        cJSON *msg = cJSON_GetObjectItem(u, "message");
        cJSON *txt = cJSON_GetObjectItem(msg, "text");
        cJSON *chat = cJSON_GetObjectItem(msg, "chat");
        cJSON *cid = cJSON_GetObjectItem(chat, "id");
        if (!cJSON_IsString(txt) || !cJSON_IsNumber(cid)) {
            continue;
        }
        char chat_s[cfg::kChatIdMaxLen + 1];
        snprintf(chat_s, sizeof(chat_s), "%lld", (long long)cid->valuedouble);
        const bool owner_chat = !strcmp(chat_s, s_tg.chat_id);
        const bool group_chat = s_tg.group_id[0] && !strcmp(chat_s, s_tg.group_id);
        // Власник — за id відправника (from.id = Chat ID власника), а не за чатом: так він керує і з групи
        cJSON *fid = cJSON_GetObjectItem(cJSON_GetObjectItem(msg, "from"), "id");
        char from_s[cfg::kChatIdMaxLen + 1] = "";
        // Від імені групи чи каналу (sender_chat) — from.id спільний для всіх анонімних: людина невідома
        if (cJSON_IsNumber(fid) && !cJSON_GetObjectItem(msg, "sender_chat")) {
            snprintf(from_s, sizeof(from_s), "%lld", (long long)fid->valuedouble);
        }
        const bool sender_owner = s_tg.chat_id[0] && !strcmp(from_s, s_tg.chat_id);
        cJSON *mid = cJSON_GetObjectItem(msg, "message_id");
        const int64_t msg_id = cJSON_IsNumber(mid) ? static_cast<int64_t>(mid->valuedouble) : 0;
        const char *text = txt->valuestring;
        // Особистий чат: пароль звіту і посилання ?start=r<код>. Решту в чужих чатах бот ігнорує
        if (from_s[0] && !strcmp(chat_s, from_s) && handle_reppw_private(from_s, text, msg_id, owner_chat)) {
            continue;
        }
        if (!owner_chat && !group_chat) {
            if (text[0] == '/') {
                ESP_LOGW(TAG, "Команду з чужого чату %s проігноровано", chat_s);
            }
            continue;
        }
        note_msg_id(chat_s, msg_id);
        if (owner_chat) {
            // Відповідь на запит пароля звіту
            RepPend *p = rpend_asked(from_s);
            cJSON *rid = cJSON_GetObjectItem(cJSON_GetObjectItem(msg, "reply_to_message"), "message_id");
            if (p && p->prompt_id > 0 && cJSON_IsNumber(rid) && static_cast<int64_t>(rid->valuedouble) == p->prompt_id &&
                text[0] != '/') {
                handle_reppw(*p, text, msg_id);
                continue;
            }
        }
        // Відповідь з PIN-кодом: лише власник, лише цифри, у тому чаті, де чекаємо. Раніше за пароль звіту — може збігатися
        if (s_pend.kind != kPinNone && sender_owner && all_digits(text) && !strcmp(s_pend.chat, chat_s)) {
            handle_pin(chat_s, text, msg_id);
            continue;
        }
        char pw[cfg::kRepPwMaxBytes + 1];
        if (reppw_in_text(text, pw, sizeof(pw))) {
            RepPend *p = owner_chat ? rpend_asked(from_s) : nullptr;
            if (p) {
                handle_reppw(*p, pw, msg_id);   // власник ввів пароль не «відповіддю»
            } else {
                handle_leak(chat_s, group_chat, msg_id);
            }
            memset(pw, 0, sizeof(pw));
            continue;
        }
        if (text[0] == '/') {
            handle_command(chat_s, text, msg_id, sender_owner, from_s);
        } else {
            handle_version(chat_s, text);
        }
    }
    cJSON_Delete(root);
}

// Після запуску (і зміни налаштувань) — пропустити старі команди; далі оновлення забирає задача tgpoll
static void sync_offset()
{
    ensure_bot_name();
    if (!s_commands_set) {
        set_commands();
    }
    int st = http_call("getUpdates?offset=-1&limit=1&timeout=0", nullptr);
    if (st != 200) {
        ESP_LOGW(TAG, "getUpdates -> HTTP %d", st);
        return;
    }
    const char *p = strstr(s_rx, "\"update_id\":");
    s_offset = p ? strtoll(p + 12, nullptr, 10) + 1 : 0;
    s_offset_synced = true;
    if (s_poll_task) {
        xTaskNotifyGive(s_poll_task);
    }
}

// ---------------------------------------------------------------------------
// Long polling: окрема задача з власним з'єднанням. Telegram тримає getUpdates відкритим до kTgLongPollSec
// і відповідає, щойно з'являється команда чи натискання кнопки, — реакція миттєва, а запитів у рази менше,
// ніж при опитуванні кожні 5 с. Обробка (і всі відповіді) — у задачі telegram, тож надсилання повідомлень
// не чекає на відкритий getUpdates.
// ---------------------------------------------------------------------------
static esp_err_t poll_http_event(esp_http_client_event_t *evt)
{
    if (evt->event_id == HTTP_EVENT_ON_DATA && evt->data_len > 0) {
        size_t room = cfg::kTgRxBufSize - 1 - s_poll_len;
        size_t n = static_cast<size_t>(evt->data_len);
        if (n > room) {
            n = room;
            s_poll_trunc = true;
        }
        memcpy(s_poll_rx + s_poll_len, evt->data, n);
        s_poll_len += n;
        s_poll_rx[s_poll_len] = '\0';
    }
    return ESP_OK;
}

static void poll_close()
{
    if (s_poll_client) {
        esp_http_client_cleanup(s_poll_client);
        s_poll_client = nullptr;
    }
}

// Один запит getUpdates; HTTP-статус або -1. Відповідь — у s_poll_rx
static int poll_once(const char *token)
{
    if (!s_poll_client) {
        esp_http_client_config_t c = {};
        c.url = cfg::kTgHost;
        c.timeout_ms = (cfg::kTgLongPollSec + 15) * 1000;   // довше, ніж Telegram тримає запит
        c.crt_bundle_attach = esp_crt_bundle_attach;
        c.event_handler = poll_http_event;
        c.buffer_size = 2048;
        c.buffer_size_tx = 1024;
        c.disable_auto_redirect = true;
        c.keep_alive_enable = true;
        s_poll_client = esp_http_client_init(&c);
        if (!s_poll_client) {
            ESP_LOGE(TAG, "esp_http_client_init (long polling) не вдалося");
            return -1;
        }
    }
    char url[320];
    snprintf(url, sizeof(url),
             "%s/bot%s/getUpdates?offset=%" PRId64 "&timeout=%d&limit=%d"
             "&allowed_updates=%%5B%%22message%%22%%2C%%22callback_query%%22%%2C%%22my_chat_member%%22%%5D",
             cfg::kTgHost, token, s_offset.load(), cfg::kTgLongPollSec, s_upd_limit.load());
    esp_http_client_set_url(s_poll_client, url);
    memset(url, 0, sizeof(url));
    s_poll_len = 0;
    s_poll_trunc = false;
    s_poll_rx[0] = '\0';
    esp_err_t err = esp_http_client_perform(s_poll_client);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Long polling: %s", esp_err_to_name(err));
        poll_close();
        return -1;
    }
    return esp_http_client_get_status_code(s_poll_client);
}

static void poll_task(void *)
{
    uint32_t gen = s_poll_gen;
    TelegramSettings tg;
    for (;;) {
        health_task_beat(kTaskTgPoll);
        if (s_poll_ready || !s_offset_synced || !g_have_ip || !time_is_synced()) {
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(1000));
            continue;
        }
        if (gen != s_poll_gen) {
            gen = s_poll_gen;
            poll_close();   // нові налаштування — нове з'єднання
        }
        telegram_get_settings(&tg);
        if (!tg.token[0] || !tg.chat_id[0]) {
            memset(&tg, 0, sizeof(tg));
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(1000));
            continue;
        }
        const int st = poll_once(tg.token);
        memset(&tg, 0, sizeof(tg));
        if (gen != s_poll_gen) {
            continue;   // налаштування змінилися, поки запит висів — відповідь зі старим токеном не потрібна
        }
        uint32_t pause_ms = 0;
        if (st == 200) {
            if (!strstr(s_poll_rx, "\"result\":[]")) {
                s_poll_resp_gen = gen;
                s_poll_ready = true;   // задача telegram обробить і скине прапорець
                if (s_task) {
                    xTaskNotifyGive(s_task);
                }
            }
        } else if (st == 409) {
            // Інший getUpdates (наприклад, sync_offset після зміни налаштувань) або встановлено webhook
            ESP_LOGW(TAG, "getUpdates -> HTTP 409 (конфлікт)");
            pause_ms = cfg::kTgRetryMs;
        } else if (st == 401 || st == 404) {
            ESP_LOGW(TAG, "getUpdates -> HTTP %d (токен?)", st);
            pause_ms = 60000;
        } else {
            if (st > 0) {
                ESP_LOGW(TAG, "getUpdates -> HTTP %d", st);
            }
            pause_ms = cfg::kTgPollMs;
        }
        if (pause_ms) {
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(pause_ms));
        }
    }
}

// ---------------------------------------------------------------------------
// Стан доставки: перевірка чатів зі збоєм, сповіщення власнику, текст і JSON
// ---------------------------------------------------------------------------
// Остаточний збій чату без надсилання (оновлення my_chat_member: бота видалено / заборонено писати)
static void state_fail(int k, int status, const char *why)
{
    xSemaphoreTake(s_st_mtx, portMAX_DELAY);
    ChatState &c = s_st[k];
    if (!c.fail_since) {
        c.fail_since = time_now();
    }
    c.fails++;
    c.code = status;
    c.permanent = true;
    util_copy(c.err, sizeof(c.err), why);
    xSemaphoreGive(s_st_mtx);
}

// Статус бота в чаті змінився (my_chat_member): видалили / заблокували — одразу видно у стані; повернули — перевірити
static void handle_member(cJSON *mcm)
{
    cJSON *cid = cJSON_GetObjectItem(cJSON_GetObjectItem(mcm, "chat"), "id");
    cJSON *ncm = cJSON_GetObjectItem(mcm, "new_chat_member");
    cJSON *st = cJSON_GetObjectItem(ncm, "status");
    if (!cJSON_IsNumber(cid) || !cJSON_IsString(st)) {
        return;
    }
    char chat[cfg::kChatIdMaxLen + 1];
    snprintf(chat, sizeof(chat), "%lld", (long long)cid->valuedouble);
    const int k = state_slot(chat);
    if (k < 0) {
        return;
    }
    const char *v = st->valuestring;
    const bool restricted = !strcmp(v, "restricted");
    const bool can_send = !restricted || cJSON_IsTrue(cJSON_GetObjectItem(ncm, "can_send_messages"));
    ESP_LOGW(TAG, "Статус бота в %s %s: %s", k ? "групі" : "чаті власника", chat, v);
    if (!strcmp(v, "kicked") || !strcmp(v, "left")) {
        state_fail(k, 403, k ? "бота видалено з групи або він не має права писати"
                             : "власник заблокував бота або не натиснув Start");
    } else if (!can_send) {
        state_fail(k, 403, "бот не має права писати в групі");
    } else {
        s_probe_ms[k] = 0;   // повернули / дали права — перевірити одразу
    }
}

// Чат зі збоєм — раз на kTgProbeMs sendChatAction (невидимо для чату, крім «друкує…»): 200 — доставка відновилася.
// Група: остаточний збій — одразу, тимчасовий — після kTgGroupFailAlertSec повідомити власника; відновлення — теж
static void state_tick()
{
    const int64_t now = mono_ms();
    for (int k = 0; k < 2; k++) {
        const char *chat = k ? s_tg.group_id : s_tg.chat_id;
        bool failing;
        xSemaphoreTake(s_st_mtx, portMAX_DELAY);
        failing = s_st[k].fail_since != 0;
        xSemaphoreGive(s_st_mtx);
        if (!chat[0] || !failing || now < s_rl_until_ms || now < s_backoff_until_ms ||
            (s_probe_ms[k] && now - s_probe_ms[k] < cfg::kTgProbeMs)) {
            continue;
        }
        s_probe_ms[k] = now;
        char body[96];
        snprintf(body, sizeof(body), "{\"chat_id\":%s,\"action\":\"typing\"}", chat);
        const int st = http_call("sendChatAction", body);
        s_err = st == 200 ? TgErr{} : tg_parse_error(st, s_rx);
        if (st == 429) {
            set_rate_limit(s_err.retry_after);
        }
        ESP_LOGI(TAG, "Перевірка доставки в %s: HTTP %d", chat, st);
        state_note(chat, st);
    }
    if (!s_tg.group_id[0]) {
        s_grp_alerted = false;
        return;
    }
    ChatState g;
    xSemaphoreTake(s_st_mtx, portMAX_DELAY);
    g = s_st[1];
    xSemaphoreGive(s_st_mtx);
    if (g.fail_since && !s_grp_alerted && (g.permanent || time_now() - g.fail_since >= cfg::kTgGroupFailAlertSec)) {
        char since[24];
        char e[sizeof(g.err) * 2];
        util_fmt_datetime(g.fail_since, since, sizeof(since));
        util_html_escape(e, sizeof(e), g.err);
        char text[512];
        snprintf(text, sizeof(text),
                 "⚠️ <b>Повідомлення в групу не доставляються</b>\nПричина: %s (з %s).\n"
                 "Сповіщення надходять лише вам. Коли доставка відновиться, бот повідомить.",
                 e, since);
        if (enqueue(nullptr, kTgOwner, text)) {
            s_grp_alerted = true;
        }
    } else if (!g.fail_since && s_grp_alerted) {
        if (enqueue(nullptr, kTgOwner, "✅ Повідомлення в групу знову доставляються")) {
            s_grp_alerted = false;
        }
    }
}

// Підсумок одним рядком (без HTML): «В нормі» або «Спостерігаються проблеми: група — … (з 21.12 10:00); власник — в
// нормі». false — є проблеми
static bool state_summary(char *buf, size_t size)
{
    TelegramSettings tg;
    telegram_get_settings(&tg);
    const bool configured = tg.token[0] && tg.chat_id[0];
    const bool group = tg.group_id[0] != 0;
    memset(&tg, 0, sizeof(tg));
    if (!configured) {
        snprintf(buf, size, "Спостерігаються проблеми з налаштуванням: токен бота або Chat ID не задано");
        return false;
    }
    ChatState st[2];
    xSemaphoreTake(s_st_mtx, portMAX_DELAY);
    st[0] = s_st[0];
    st[1] = s_st[1];
    xSemaphoreGive(s_st_mtx);
    if (!st[0].fail_since && (!group || !st[1].fail_since)) {
        snprintf(buf, size, "В нормі");
        return true;
    }
    snprintf(buf, size, "Спостерігаються проблеми: ");
    for (int k = group ? 1 : 0; k >= 0; k--) {   // спершу група, потім власник
        const ChatState &c = st[k];
        util_append(buf, size, "%s%s — ", k == 0 && group ? "; " : "", k ? "група" : "власник");
        if (c.fail_since) {
            char since[16];
            fmt_short(c.fail_since, since, sizeof(since));
            util_append(buf, size, "%s (з %s)", c.err, since);
        } else {
            util_append(buf, size, "в нормі");
        }
    }
    return false;
}

// Черга: глибина і вік найстарішого (с)
static void queue_state(int *depth, int64_t *oldest_s)
{
    const int64_t cur = s_cur_enq_ms.load();
    *depth = (s_queue ? static_cast<int>(uxQueueMessagesWaiting(s_queue)) : 0) + (cur ? 1 : 0);
    *oldest_s = cur ? (mono_ms() - cur) / 1000 : 0;   // поточне повідомлення — найстаріше
}

static void chat_json(char *buf, size_t size, const ChatState &c)
{
    char e[sizeof(c.err) * 2];
    util_json_escape(e, sizeof(e), c.err);
    util_append(buf, size, "{\"ok\":%s,\"last_ok\":%lld,\"since\":%lld,\"code\":%d,\"fails\":%u,\"err\":\"%s\"}",
                c.fail_since ? "false" : "true", (long long)c.last_ok, (long long)c.fail_since, c.code,
                (unsigned)c.fails, e);
}

void telegram_status_json(char *buf, size_t size)
{
    if (!size) {
        return;
    }
    buf[0] = '\0';
    char sum[300];
    char sume[600];
    const bool ok = state_summary(sum, sizeof(sum));
    util_json_escape(sume, sizeof(sume), sum);
    TelegramSettings tg;
    telegram_get_settings(&tg);
    const bool group = tg.group_id[0] != 0;
    memset(&tg, 0, sizeof(tg));
    ChatState st[2];
    xSemaphoreTake(s_st_mtx, portMAX_DELAY);
    st[0] = s_st[0];
    st[1] = s_st[1];
    xSemaphoreGive(s_st_mtx);
    int depth;
    int64_t oldest;
    queue_state(&depth, &oldest);
    const int64_t rl = s_rl_until_unix.load();
    util_append(buf, size, "{\"ok\":%s,\"text\":\"%s\",\"owner\":", ok ? "true" : "false", sume);
    chat_json(buf, size, st[0]);
    util_append(buf, size, ",\"group\":");
    if (group) {
        chat_json(buf, size, st[1]);
    } else {
        util_append(buf, size, "null");
    }
    util_append(buf, size, ",\"queue\":%d,\"oldest_s\":%lld,\"dropped\":%u,\"rl_until\":%lld}", depth,
                (long long)oldest, (unsigned)s_dropped.load(), (long long)(rl > time_now() ? rl : 0));
}

void telegram_status_text(char *buf, size_t size)
{
    if (!size) {
        return;
    }
    char sum[300];
    char e[600];
    const bool ok = state_summary(sum, sizeof(sum));
    util_html_escape(e, sizeof(e), sum);
    snprintf(buf, size, "%s Telegram: %s", ok ? "✅" : "⚠️", ok ? "в нормі" : e);
    int depth;
    int64_t oldest;
    queue_state(&depth, &oldest);
    if (depth) {
        util_append(buf, size, "\nУ черзі: %d (найстаріше — %lld хв)", depth, (long long)(oldest / 60));
    }
    const int64_t rl = s_rl_until_unix.load();
    if (rl > time_now()) {
        char at[16];
        fmt_short(rl, at, sizeof(at));
        util_append(buf, size, "\nTelegram обмежив надсилання до %s", at + 6);
    }
    if (s_dropped.load()) {
        util_append(buf, size, "\nВідкинуто (черга повна) з запуску: %u", (unsigned)s_dropped.load());
    }
}

// ---------------------------------------------------------------------------
// Тест і перевірка зв'язку
// ---------------------------------------------------------------------------
static void do_test()
{
    char text[512];
    char now_s[24];
    util_fmt_datetime(time_now(), now_s, sizeof(now_s));
    snprintf(text, sizeof(text),
             "✅ <b>Тестове повідомлення</b>\n%s на зв'язку (%s).",
             cfg::kDeviceName, now_s);
    bool ok = send_text(s_tg.chat_id, text) == 200;
    if (s_tg.group_id[0]) {
        ok = (send_text(s_tg.group_id, text) == 200) && ok;
    }
    s_test_result = static_cast<int>(ok ? TgResult::Ok : TgResult::Fail);
}

static void check_done(bool ok, const char *text)
{
    util_copy(s_check_text, sizeof(s_check_text), text);
    s_check_state = static_cast<int>(ok ? TgResult::Ok : TgResult::Fail);
    ESP_LOGI(TAG, "Перевірка зв'язку: %s", text);
}

static void check_chat(const char *chat_id, bool group, char *out, size_t size)
{
    char q[64];
    snprintf(q, sizeof(q), "getChat?chat_id=%s", chat_id);
    int st = http_call(q, nullptr);
    if (st == 200) {
        snprintf(out, size, "ok");
    } else if (st < 0) {
        snprintf(out, size, "немає з'єднання");
    } else if (group) {
        snprintf(out, size, "бота немає в групі або неправильний Group ID (HTTP %d)", st);
    } else {
        snprintf(out, size, "не натиснуто Start у боті або неправильний Chat ID (HTTP %d)", st);
    }
}

static void do_check()
{
    int st = http_call("getMe", nullptr);
    if (st < 0) {
        check_done(false, "немає з'єднання з api.telegram.org");
        return;
    }
    if (st == 401 || st == 404) {
        check_done(false, "неправильний токен бота (HTTP 401)");
        return;
    }
    if (st != 200) {
        char t[64];
        snprintf(t, sizeof(t), "Telegram відповів HTTP %d", st);
        check_done(false, t);
        return;
    }
    json_str_field("username", s_bot_name, sizeof(s_bot_name));
    char owner[96];
    char group[96] = "";
    check_chat(s_tg.chat_id, false, owner, sizeof(owner));
    if (s_tg.group_id[0]) {
        check_chat(s_tg.group_id, true, group, sizeof(group));
    }
    bool ok = !strcmp(owner, "ok") && (!group[0] || !strcmp(group, "ok"));
    char t[sizeof(s_check_text)];
    snprintf(t, sizeof(t), "бот @%s; власник: %s%s%s", s_bot_name[0] ? s_bot_name : "?", owner,
             group[0] ? "; група: " : "", group);
    check_done(ok, t);
}

void telegram_request_test()
{
    s_test_result = static_cast<int>(TgResult::Pending);
    s_test_req = true;
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
}

TgResult telegram_test_result() { return static_cast<TgResult>(s_test_result.load()); }

void telegram_request_check()
{
    s_check_state = static_cast<int>(TgResult::Pending);
    s_check_req = true;
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
}

TgResult telegram_check_result(char *text, size_t size)
{
    TgResult r = static_cast<TgResult>(s_check_state.load());
    util_copy(text, size, (r == TgResult::Ok || r == TgResult::Fail) ? s_check_text : "");
    return r;
}

// ---------------------------------------------------------------------------
// Задача
// ---------------------------------------------------------------------------
static void telegram_task(void *)
{
    TgMsg cur = {};
    bool has_cur = false;
    int64_t next_send_ms = 0;
    int64_t next_poll_ms = 0;
    bool idle_logged = false;
    bool busy = false;
    uint32_t wait_ms = 1000;

    for (;;) {
        ulTaskNotifyTake(pdTRUE, busy ? 0 : pdMS_TO_TICKS(wait_ms ? wait_ms : 1));
        busy = false;
        wait_ms = 1000;
        health_task_beat(kTaskTelegram);

        if (s_cfg_changed.exchange(false)) {
            telegram_get_settings(&s_tg);
            s_token_until_ms = 0;   // новий токен — пробувати одразу
            xSemaphoreTake(s_st_mtx, portMAX_DELAY);
            memset(s_st, 0, sizeof(s_st));   // нові чати — стан доставки з нуля
            xSemaphoreGive(s_st_mtx);
            s_grp_alerted = false;
            s_backoff_ms = 0;
            s_backoff_until_ms = 0;
            s_offset_synced = false;
            s_poll_gen++;           // tgpoll: відповідь зі старим токеном — відкинути, з'єднання — перевідкрити
            s_poll_ready = false;
            next_poll_ms = 0;
            s_commands_set = false;
            s_bot_name[0] = '\0';
            memset(s_rpend, 0, sizeof(s_rpend));   // чати могли змінитися
            idle_logged = false;
            close_client();
        }
        if (!s_tg.token[0] || !s_tg.chat_id[0]) {
            if (!idle_logged) {
                ESP_LOGW(TAG, "Токен або Chat ID не задано — Telegram простоює. Налаштуйте у веб-інтерфейсі");
                idle_logged = true;
            }
            if (s_test_req.exchange(false)) {
                s_test_result = static_cast<int>(TgResult::Fail);
            }
            // Налаштування скинуто: те, що лишилося в черзі, — «не доставлено» (джерела позначать записи відомими, щоб
            // після нового налаштування не прийшла лавина старих сповіщень)
            if (has_cur) {
                msg_done(cur);
                has_cur = false;
                s_cur_enq_ms = 0;
            }
            while (xQueueReceive(s_queue, &cur, 0) == pdTRUE) {
                msg_done(cur);
            }
            if (s_check_req.exchange(false)) {
                check_done(false, "токен або Chat ID не задано");
            }
            continue;
        }
        if (!g_have_ip) {
            if (s_check_req.exchange(false)) {
                check_done(false, "немає підключення до Wi-Fi");
            }
            continue;
        }
        if (!time_is_synced()) {   // без точного часу сертифікат не перевірити
            if (s_check_req.exchange(false)) {
                check_done(false, "час ще не синхронізовано (NTP)");
            }
            continue;
        }

        int64_t now = mono_ms();
        if (!has_cur && xQueueReceive(s_queue, &cur, 0) == pdTRUE) {
            has_cur = true;
            next_send_ms = 0;
            s_cur_enq_ms = cur.enq_ms;
        }
        if (has_cur && now >= next_send_ms) {
            const int64_t nx = deliver_step(cur);
            if (nx == 0) {
                msg_done(cur);
                has_cur = false;
                s_cur_enq_ms = 0;
                busy = true;
                continue;
            }
            next_send_ms = nx;
            busy = nx <= now;
        }
        // Наступний крок доставки — раніше за звичайну секунду очікування
        wait_ms = 1000;
        if (has_cur && next_send_ms > now && next_send_ms - now < wait_ms) {
            wait_ms = static_cast<uint32_t>(next_send_ms - now);
        }

        if (s_test_req.exchange(false)) {
            do_test();
        }
        if (s_panel_refresh.exchange(false)) {
            refresh_panel();
        }
        fast_tick();
        temp_tick();
        clear_step();
        aclr_tick();
        state_tick();
        if (s_check_req.exchange(false)) {
            do_check();
        }
        if (!s_offset_synced) {
            if (now >= next_poll_ms) {
                sync_offset();
                next_poll_ms = mono_ms() + cfg::kTgPollMs;
            }
        } else if (s_poll_ready) {
            if (s_poll_resp_gen == s_poll_gen) {
                process_updates(s_poll_rx, s_poll_trunc);
            }
            s_poll_ready = false;
            if (s_poll_task) {
                xTaskNotifyGive(s_poll_task);   // наступний getUpdates — уже з новим offset
            }
            busy = true;
        }
    }
}

void telegram_init()
{
    s_mtx = xSemaphoreCreateMutex();
    configASSERT(s_mtx);
    s_st_mtx = xSemaphoreCreateMutex();
    configASSERT(s_st_mtx);
    s_queue = xQueueCreate(cfg::kTgQueueLen, sizeof(TgMsg));
    configASSERT(s_queue);
    s_poll_rx = static_cast<char *>(ps_alloc(cfg::kTgRxBufSize));
    s_rx = static_cast<char *>(ps_alloc(cfg::kTgRxBufSize));
    s_tx = static_cast<char *>(ps_alloc(cfg::kTgTxBufSize));
    s_part = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    s_plain = static_cast<char *>(ps_alloc(cfg::kTgMsgSize));
    s_temp = static_cast<TempMsg *>(ps_alloc(cfg::kTempMsgMax * sizeof(TempMsg)));
    configASSERT(s_rx && s_tx && s_part && s_plain && s_temp);
    s_rx[0] = '\0';
    configASSERT(s_poll_rx);
    s_poll_rx[0] = '\0';
    storage_get_str("tg_token", s_cfg.token, sizeof(s_cfg.token));
    storage_get_str("tg_chat", s_cfg.chat_id, sizeof(s_cfg.chat_id));
    storage_get_str("tg_group", s_cfg.group_id, sizeof(s_cfg.group_id));
    aclr_load();
    ESP_LOGI(TAG, "Telegram %s", s_cfg.token[0] && s_cfg.chat_id[0] ? "налаштовано" : "не налаштовано");
}

void telegram_start()
{
    xTaskCreate(telegram_task, "telegram", cfg::kTgTaskStack, nullptr, cfg::kTgTaskPrio, &s_task);
    xTaskCreate(poll_task, "tgpoll", cfg::kTgPollTaskStack, nullptr, cfg::kTgTaskPrio, &s_poll_task);
}
