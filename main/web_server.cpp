#include "web_server.h"

#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/sockets.h"

#include "auth.h"
#include "config.h"
#include "fortios.h"
#include "health.h"
#include "net.h"
#include "ota.h"
#include "psirt.h"
#include "storage.h"
#include "telegram.h"
#include "time_sync.h"
#include "util.h"

static const char *TAG = "web";

extern const char app_html_start[] asm("_binary_app_html_start");
extern const char app_html_end[] asm("_binary_app_html_end");
extern const char login_html_start[] asm("_binary_login_html_start");
extern const char login_html_end[] asm("_binary_login_html_end");

static httpd_handle_t s_server = nullptr;
// Остання дія користувача у веб-інтерфейсі (esp_timer, мкс) — для автовимкнення після kWebIdleOffSec
static std::atomic<int64_t> s_last_act_us{0};

static void touch_activity() { s_last_act_us = esp_timer_get_time(); }

// Дія користувача: POST, завантаження сторінки або запит із позначкою kActivityHeader (не автоматичне опитування)
static void note_activity(httpd_req_t *req)
{
    if (req->method == HTTP_POST || httpd_req_get_hdr_value_len(req, cfg::kActivityHeader) > 0) {
        touch_activity();
    }
}
static esp_timer_handle_t s_restart_timer = nullptr;

// ---------------------------------------------------------------------------
// Допоміжні
// ---------------------------------------------------------------------------
static esp_err_t send_page(httpd_req_t *req, const char *start, const char *end)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
    size_t total = static_cast<size_t>(end - start);
    if (total > 0 && start[total - 1] == '\0') {   // EMBED_TXTFILES додає '\0'
        total--;
    }
    for (size_t off = 0; off < total; off += cfg::kHttpChunk) {
        size_t n = total - off < cfg::kHttpChunk ? total - off : cfg::kHttpChunk;
        if (httpd_resp_send_chunk(req, start + off, static_cast<ssize_t>(n)) != ESP_OK) {
            httpd_resp_send_chunk(req, nullptr, 0);
            return ESP_FAIL;
        }
    }
    return httpd_resp_send_chunk(req, nullptr, 0);
}

static esp_err_t send_json(httpd_req_t *req, const char *status, const char *json)
{
    httpd_resp_set_status(req, status);
    httpd_resp_set_type(req, "application/json; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, json);
}

static esp_err_t json_ok(httpd_req_t *req) { return send_json(req, "200 OK", "{\"ok\":true}"); }

static esp_err_t json_err(httpd_req_t *req, const char *status, const char *msg)
{
    char esc[320];
    char buf[360];
    util_json_escape(esc, sizeof(esc), msg);
    ESP_LOGW(TAG, "%s → %s: %s", req->uri, status, msg);
    snprintf(buf, sizeof(buf), "{\"ok\":false,\"error\":\"%s\"}", esc);
    return send_json(req, status, buf);
}

static bool get_session(httpd_req_t *req, char *sid, size_t size)
{
    size_t len = size;
    return httpd_req_get_cookie_val(req, cfg::kSessionCookie, sid, &len) == ESP_OK;
}

static bool is_authed(httpd_req_t *req)
{
    char sid[kSessionHexLen + 2];
    return get_session(req, sid, sizeof(sid)) && auth_session_valid(sid);
}

static void set_session_cookie(httpd_req_t *req, char *cookie_buf, size_t size)
{
    char sid[kSessionHexLen + 1];
    auth_session_create(sid);
    snprintf(cookie_buf, size, "%s=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%u", cfg::kSessionCookie, sid,
             (unsigned)cfg::kSessionTtlSec);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie_buf);
}

// Захист від CSRF: POST має містити заголовок X-FG (чужий сайт його не додасть без CORS)
static bool check_origin(httpd_req_t *req)
{
    if (req->method != HTTP_POST || httpd_req_get_hdr_value_len(req, cfg::kCsrfHeader) > 0) {
        return true;
    }
    json_err(req, "403 Forbidden", "Запит відхилено");
    return false;
}

// Доступ до /api/*: false — відповідь уже надіслано. Без пароля інтерфейс відкритий.
static bool require_auth(httpd_req_t *req)
{
    if (req->method == HTTP_POST) {
        ESP_LOGI(TAG, "POST %s", req->uri);
    }
    if (!check_origin(req)) {
        return false;
    }
    if (!auth_has_password()) {
        note_activity(req);
        return true;
    }
    if (!is_authed(req)) {
        json_err(req, "401 Unauthorized", "auth");
        return false;
    }
    note_activity(req);
    return true;
}

static void client_ip(httpd_req_t *req, char *out, size_t size)
{
    out[0] = '\0';
    int fd = httpd_req_to_sockfd(req);
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (fd < 0 || getpeername(fd, reinterpret_cast<struct sockaddr *>(&ss), &len) != 0) {
        return;
    }
    if (ss.ss_family == AF_INET) {
        inet_ntop(AF_INET, &reinterpret_cast<struct sockaddr_in *>(&ss)->sin_addr, out, size);
    }
#if LWIP_IPV6
    else if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = reinterpret_cast<struct sockaddr_in6 *>(&ss);
        const uint8_t *b = reinterpret_cast<const uint8_t *>(&a6->sin6_addr);
        snprintf(out, size, "%u.%u.%u.%u", b[12], b[13], b[14], b[15]);
    }
#endif
}

// Сповіщення власнику про блокування входу (не частіше kLoginAlertRepeatSec)
static void login_fail_alert(httpd_req_t *req, bool just_locked)
{
    static int64_t last_us = -1;
    int64_t now = esp_timer_get_time();
    if (!just_locked || (last_us >= 0 && now - last_us < static_cast<int64_t>(cfg::kLoginAlertRepeatSec) * 1000000)) {
        return;
    }
    last_us = now;
    char ip[48];
    client_ip(req, ip, sizeof(ip));
    char text[256];
    snprintf(text, sizeof(text),
             "🚨 <b>Невдалі спроби входу у веб-інтерфейс</b>\n%d невірних паролів поспіль з пристрою %s. "
             "Вхід заблоковано на %u хв.",
             cfg::kMaxLoginFails, ip[0] ? ip : "?", (unsigned)(cfg::kLoginLockSec / 60));
    telegram_send(text, kTgOwner);
}

static void url_decode(char *s)
{
    char *o = s;
    for (char *p = s; *p; p++) {
        if (*p == '+') {
            *o++ = ' ';
        } else if (*p == '%' && isxdigit(static_cast<unsigned char>(p[1])) &&
                   isxdigit(static_cast<unsigned char>(p[2]))) {
            char hex[3] = {p[1], p[2], 0};
            *o++ = static_cast<char>(strtol(hex, nullptr, 16));
            p += 2;
        } else {
            *o++ = *p;
        }
    }
    *o = '\0';
}

// Тіло application/x-www-form-urlencoded у buf. false — помилку вже надіслано
static bool read_body(httpd_req_t *req, char *buf, size_t size)
{
    if (req->content_len >= size) {
        json_err(req, "413 Content Too Large", "Завеликий запит");
        return false;
    }
    size_t got = 0;
    while (got < req->content_len) {
        int r = httpd_req_recv(req, buf + got, req->content_len - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) {
            continue;
        }
        if (r <= 0) {
            return false;
        }
        got += static_cast<size_t>(r);
    }
    buf[got] = '\0';
    return true;
}

static bool form_get(const char *body, const char *key, char *val, size_t size)
{
    if (httpd_query_key_value(body, key, val, size) != ESP_OK) {
        val[0] = '\0';
        return false;
    }
    url_decode(val);
    return true;
}

static bool valid_chat_id(const char *s, bool allow_empty)
{
    if (!*s) {
        return allow_empty;
    }
    size_t i = (s[0] == '-') ? 1 : 0;
    if (!s[i]) {
        return false;
    }
    for (; s[i]; i++) {
        if (!isdigit(static_cast<unsigned char>(s[i]))) {
            return false;
        }
    }
    return strlen(s) <= cfg::kChatIdMaxLen;
}

static bool valid_token(const char *s)
{
    size_t len = strlen(s);
    if (len < 20 || len > cfg::kTokenMaxLen || !strchr(s, ':')) {
        return false;
    }
    for (; *s; s++) {
        char c = *s;
        if (!(isalnum(static_cast<unsigned char>(c)) || c == ':' || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Сторінки
// ---------------------------------------------------------------------------
static esp_err_t h_root(httpd_req_t *req)
{
    touch_activity();
    if (auth_has_password() && !is_authed(req)) {
        return send_page(req, login_html_start, login_html_end);
    }
    return send_page(req, app_html_start, app_html_end);
}

static esp_err_t h_redirect(httpd_req_t *req)
{
    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", net_ap_active() ? "http://192.168.4.1/" : "/");
    return httpd_resp_send(req, nullptr, 0);
}

// ---------------------------------------------------------------------------
// Пароль і сесії
// ---------------------------------------------------------------------------
static esp_err_t h_setup(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    if (auth_has_password()) {
        return json_err(req, "403 Forbidden", "Пароль уже задано");
    }
    char body[cfg::kHttpMaxBody];
    char pw[cfg::kPwMaxLen * 3 + 1];
    char pw2[cfg::kPwMaxLen * 3 + 1];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    form_get(body, "new", pw, sizeof(pw));
    form_get(body, "repeat", pw2, sizeof(pw2));
    memset(body, 0, sizeof(body));
    if (strcmp(pw, pw2) != 0) {
        return json_err(req, "400 Bad Request", "Паролі не збігаються");
    }
    if (strlen(pw) < cfg::kPwMinLen || strlen(pw) > cfg::kPwMaxLen) {
        return json_err(req, "400 Bad Request", "Пароль має містити від 8 до 64 символів");
    }
    esp_err_t err = auth_set_password(pw);
    memset(pw, 0, sizeof(pw));
    memset(pw2, 0, sizeof(pw2));
    if (err != ESP_OK) {
        return json_err(req, "500 Internal Server Error", "Не вдалося зберегти пароль");
    }
    char cookie[96];
    set_session_cookie(req, cookie, sizeof(cookie));
    return json_ok(req);
}

static esp_err_t h_login(httpd_req_t *req)
{
    touch_activity();
    if (!check_origin(req)) {
        return ESP_OK;
    }
    if (!auth_has_password()) {
        return json_err(req, "401 Unauthorized", "setup");
    }
    char body[cfg::kHttpMaxBody];
    char pw[cfg::kPwMaxLen * 3 + 1];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    form_get(body, "password", pw, sizeof(pw));
    memset(body, 0, sizeof(body));
    uint32_t left = 0;
    bool just_locked = false;
    AuthResult r = auth_check_password(pw, &left, &just_locked);
    memset(pw, 0, sizeof(pw));
    login_fail_alert(req, just_locked);
    if (r == AuthResult::Locked) {
        char msg[120];
        snprintf(msg, sizeof(msg), "Забагато невірних паролів. Вхід заблоковано, зачекайте %u хв",
                 (unsigned)((left + 59) / 60));
        return json_err(req, "429 Too Many Requests", msg);
    }
    if (r != AuthResult::Ok) {
        return json_err(req, "403 Forbidden", "Невірний пароль");
    }
    char cookie[96];
    set_session_cookie(req, cookie, sizeof(cookie));
    return json_ok(req);
}

static esp_err_t h_logout(httpd_req_t *req)
{
    if (!check_origin(req)) {
        return ESP_OK;
    }
    char sid[kSessionHexLen + 2];
    if (get_session(req, sid, sizeof(sid))) {
        auth_session_remove(sid);
    }
    char cookie[96];
    snprintf(cookie, sizeof(cookie), "%s=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0", cfg::kSessionCookie);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
    return json_ok(req);
}

static esp_err_t h_password(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    char cur[cfg::kPwMaxLen * 3 + 1];
    char pw[cfg::kPwMaxLen * 3 + 1];
    char pw2[cfg::kPwMaxLen * 3 + 1];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    form_get(body, "current", cur, sizeof(cur));
    form_get(body, "new", pw, sizeof(pw));
    form_get(body, "repeat", pw2, sizeof(pw2));
    memset(body, 0, sizeof(body));
    uint32_t left = 0;
    bool just_locked = false;
    AuthResult r = auth_check_password(cur, &left, &just_locked);
    memset(cur, 0, sizeof(cur));
    login_fail_alert(req, just_locked);
    if (r == AuthResult::Locked) {
        return json_err(req, "429 Too Many Requests", "Забагато спроб. Зачекайте 5 хв");
    }
    if (r != AuthResult::Ok) {
        return json_err(req, "403 Forbidden", "Поточний пароль невірний");
    }
    if (strcmp(pw, pw2) != 0) {
        return json_err(req, "400 Bad Request", "Паролі не збігаються");
    }
    if (strlen(pw) < cfg::kPwMinLen || strlen(pw) > cfg::kPwMaxLen) {
        return json_err(req, "400 Bad Request", "Пароль має містити від 8 до 64 символів");
    }
    esp_err_t err = auth_set_password(pw);
    memset(pw, 0, sizeof(pw));
    memset(pw2, 0, sizeof(pw2));
    if (err != ESP_OK) {
        return json_err(req, "500 Internal Server Error", "Не вдалося зберегти пароль");
    }
    auth_sessions_clear();   // інші сесії недійсні, поточному клієнту — нова
    char cookie[96];
    set_session_cookie(req, cookie, sizeof(cookie));
    return json_ok(req);
}

static esp_err_t h_password_reset(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    char cur[cfg::kPwMaxLen * 3 + 1];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    form_get(body, "current", cur, sizeof(cur));
    memset(body, 0, sizeof(body));
    uint32_t left = 0;
    bool just_locked = false;
    AuthResult r = auth_check_password(cur, &left, &just_locked);
    memset(cur, 0, sizeof(cur));
    login_fail_alert(req, just_locked);
    if (r == AuthResult::Locked) {
        return json_err(req, "429 Too Many Requests", "Забагато спроб. Зачекайте 5 хв");
    }
    if (r != AuthResult::Ok) {
        return json_err(req, "403 Forbidden", "Поточний пароль невірний");
    }
    if (auth_clear_password() != ESP_OK) {
        return json_err(req, "500 Internal Server Error", "Не вдалося скинути пароль");
    }
    return json_ok(req);
}

// ---------------------------------------------------------------------------
// Стан
// ---------------------------------------------------------------------------
static esp_err_t h_status(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char now_s[24];
    char uptime[48];
    char ip[16];
    char mac[18];
    char ssid[cfg::kSsidMaxLen + 1];
    char ssid_esc[cfg::kSsidMaxLen * 6 + 1];
    util_fmt_datetime(time_now(), now_s, sizeof(now_s));
    util_fmt_duration(esp_timer_get_time() / 1000000, uptime, sizeof(uptime));
    net_get_ip(ip, sizeof(ip));
    net_get_mac(mac, sizeof(mac));
    net_get_ssid(ssid, sizeof(ssid));
    util_json_escape(ssid_esc, sizeof(ssid_esc), ssid);
    const esp_app_desc_t *app = esp_app_get_description();

    char ntp[96];
    time_sync_server(ntp, sizeof(ntp));
    constexpr size_t kJsonSize = 6144;   // стан + health (6 джерел)
    char *json = static_cast<char *>(heap_caps_malloc(kJsonSize, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!json) {
        return send_json(req, "500 Internal Server Error", "{\"error\":\"мало пам'яті\"}");
    }
    snprintf(json, kJsonSize,
             "{\"time\":\"%s\",\"synced\":%s,\"wifi\":%s,\"ip\":\"%s\",\"mac\":\"%s\",\"rssi\":%d,\"ssid\":\"%s\","
             "\"ap\":%s,\"ap_left\":%u,\"heap\":%u,\"heap_min\":%u,\"heap_blk\":%u,\"heap_total\":%u,"
             "\"psram\":%u,\"psram_total\":%u,\"uptime\":\"%s\",\"reset\":\"%s\",\"tg\":%s,\"tg_test\":%d,"
             "\"pw\":%s,\"fw\":\"%s\",\"idf\":\"%s\",\"host\":\"%s\"}",
             now_s, time_is_synced() ? "true" : "false", g_have_ip ? "true" : "false", ip, mac, net_get_rssi(),
             ssid_esc, net_ap_active() ? "true" : "false", (unsigned)net_ap_left_s(),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_total_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM), (unsigned)heap_caps_get_total_size(MALLOC_CAP_SPIRAM),
             uptime, util_reset_reason_text(), telegram_configured() ? "true" : "false",
             static_cast<int>(telegram_test_result()), auth_has_password() ? "true" : "false", app->version,
             app->idf_ver, cfg::kMdnsHost);
    size_t jl = strlen(json);
    if (jl > 0 && jl + 32 < kJsonSize) {
        json[jl - 1] = '\0';   // прибрати '}' і додати "health"
        // Рядок актуальності прошивки — той самий, що в /system у Telegram
        char fwl[160];
        char fwe[320];
        ota_status_line(fwl, sizeof(fwl));
        util_json_escape(fwe, sizeof(fwe), fwl);
        util_append(json, kJsonSize, ",\"ntp\":\"%s\",\"fwst\":\"%s\",\"health\":", ntp, fwe);
        jl = strlen(json);
        health_json(json + jl, kJsonSize - jl - 1);
        util_append(json, kJsonSize, "}");
    }
    esp_err_t r = send_json(req, "200 OK", json);
    free(json);
    return r;
}

// ---------------------------------------------------------------------------
// Telegram
// ---------------------------------------------------------------------------
static esp_err_t h_tg_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    TelegramSettings tg;
    telegram_get_settings(&tg);
    char hint[8] = "";
    size_t tl = strlen(tg.token);
    if (tl >= 4) {
        util_copy(hint, sizeof(hint), tg.token + tl - 4);   // токен не віддаємо — лише останні 4 символи
    }
    char json[200];
    snprintf(json, sizeof(json), "{\"token_hint\":\"%s\",\"chat_id\":\"%s\",\"group_id\":\"%s\"}", hint, tg.chat_id,
             tg.group_id);
    memset(&tg, 0, sizeof(tg));
    return send_json(req, "200 OK", json);
}

static esp_err_t h_tg_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    TelegramSettings next;
    telegram_get_settings(&next);
    char token[cfg::kTokenMaxLen * 3 + 1];
    char chat[cfg::kChatIdMaxLen * 3 + 1];
    char group[cfg::kChatIdMaxLen * 3 + 1];
    form_get(body, "token", token, sizeof(token));
    form_get(body, "chat_id", chat, sizeof(chat));
    form_get(body, "group_id", group, sizeof(group));
    memset(body, 0, sizeof(body));
    if (token[0]) {   // порожнє поле = не змінювати
        if (!valid_token(token)) {
            memset(token, 0, sizeof(token));
            return json_err(req, "400 Bad Request", "Невірний формат токена (вигляд: 123456789:AA…)");
        }
        util_copy(next.token, sizeof(next.token), token);
        memset(token, 0, sizeof(token));
    }
    if (!next.token[0]) {
        return json_err(req, "400 Bad Request", "Введіть токен бота від @BotFather");
    }
    if (!valid_chat_id(chat, false)) {
        return json_err(req, "400 Bad Request", "Chat ID власника має бути числом");
    }
    if (!valid_chat_id(group, true)) {
        return json_err(req, "400 Bad Request", "Group ID має бути числом (зазвичай починається з -100)");
    }
    util_copy(next.chat_id, sizeof(next.chat_id), chat);
    util_copy(next.group_id, sizeof(next.group_id), group);
    esp_err_t err = telegram_save_settings(next);
    memset(&next, 0, sizeof(next));
    if (err != ESP_OK) {
        return json_err(req, "500 Internal Server Error", "Не вдалося зберегти");
    }
    return json_ok(req);
}

static esp_err_t h_tg_test(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    if (!telegram_configured()) {
        return json_err(req, "400 Bad Request", "Спочатку збережіть токен і Chat ID");
    }
    telegram_request_test();
    return json_ok(req);
}

static esp_err_t h_tg_check_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    if (!telegram_configured()) {
        return json_err(req, "400 Bad Request", "Спочатку збережіть токен і Chat ID");
    }
    telegram_request_check();
    return json_ok(req);
}

static esp_err_t h_tg_check_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char text[340];
    char esc[700];
    int st = static_cast<int>(telegram_check_result(text, sizeof(text)));
    util_json_escape(esc, sizeof(esc), text);
    char json[760];
    snprintf(json, sizeof(json), "{\"state\":%d,\"text\":\"%s\"}", st, esc);
    return send_json(req, "200 OK", json);
}

// ---------------------------------------------------------------------------
// FortiOS
// ---------------------------------------------------------------------------
static esp_err_t h_fos_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    constexpr size_t kSize = 32768;
    char *buf = static_cast<char *>(heap_caps_malloc(kSize, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!buf) {
        return json_err(req, "503 Service Unavailable", "Мало пам'яті");
    }
    esp_err_t r = fortios_json(buf, kSize) ? send_json(req, "200 OK", buf)
                                           : json_err(req, "500 Internal Server Error", "Помилка формування відповіді");
    free(buf);
    return r;
}

static esp_err_t h_fos_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    FosSettings s;
    fortios_get_settings(&s);
    char ival[16];
    char br[cfg::kFosBranchesMaxLen * 3 + 1];
    char fips[8];
    if (form_get(body, "interval", ival, sizeof(ival))) {
        char *end = nullptr;
        unsigned long v = strtoul(ival, &end, 10);
        if (!ival[0] || *end || v > 100000) {
            return json_err(req, "400 Bad Request", "Періодичність — ціле число хвилин");
        }
        s.interval_min = static_cast<uint32_t>(v);
    }
    if (form_get(body, "stale", ival, sizeof(ival))) {
        char *end = nullptr;
        unsigned long v = strtoul(ival, &end, 10);
        if (!ival[0] || *end || v > cfg::kStaleMonthsMax) {
            return json_err(req, "400 Bad Request", "Застарілість — ціле число місяців від 0 до 60");
        }
        s.stale_months = static_cast<uint8_t>(v);
    }
    if (form_get(body, "branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок");
        }
        util_copy(s.branches, sizeof(s.branches), br);
    }
    if (form_get(body, "fips", fips, sizeof(fips))) {
        s.fips = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "fos", fips, sizeof(fips))) {
        s.fos = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "fsw", fips, sizeof(fips))) {
        s.fsw = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "fsw_branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок FortiSwitchOS");
        }
        util_copy(s.fsw_branches, sizeof(s.fsw_branches), br);
    }
    if (form_get(body, "fct", fips, sizeof(fips))) {
        s.fct = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "fct_branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок FortiClient");
        }
        util_copy(s.fct_branches, sizeof(s.fct_branches), br);
    }
    if (form_get(body, "fac", fips, sizeof(fips))) {
        s.fac = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "fac_branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок FortiAuthenticator");
        }
        util_copy(s.fac_branches, sizeof(s.fac_branches), br);
    }
    if (form_get(body, "fmg", fips, sizeof(fips))) {
        s.fmg = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "fmg_branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок FortiManager");
        }
        util_copy(s.fmg_branches, sizeof(s.fmg_branches), br);
    }
    if (form_get(body, "nac", fips, sizeof(fips))) {
        s.nac = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "nac_branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок FortiNAC-F");
        }
        util_copy(s.nac_branches, sizeof(s.nac_branches), br);
    }
    if (form_get(body, "fwb", fips, sizeof(fips))) {
        s.fwb = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "fwb_branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок FortiWeb");
        }
        util_copy(s.fwb_branches, sizeof(s.fwb_branches), br);
    }
    if (form_get(body, "faz", fips, sizeof(fips))) {
        s.faz = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "faz_branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок FortiAnalyzer");
        }
        util_copy(s.faz_branches, sizeof(s.faz_branches), br);
    }
    if (form_get(body, "siem", fips, sizeof(fips))) {
        s.siem = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "siem_branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок FortiSIEM");
        }
        util_copy(s.siem_branches, sizeof(s.siem_branches), br);
    }
    if (form_get(body, "pam", fips, sizeof(fips))) {
        s.pam = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "soar", fips, sizeof(fips))) {
        s.soar = !strcmp(fips, "1") || !strcmp(fips, "on") || !strcmp(fips, "true");
    }
    if (form_get(body, "pam_branches", br, sizeof(br))) {
        if (strlen(br) > cfg::kFosBranchesMaxLen) {
            return json_err(req, "400 Bad Request", "Задовгий перелік гілок FortiPAM");
        }
        util_copy(s.pam_branches, sizeof(s.pam_branches), br);
    }
    if (form_get(body, "fct_plat", ival, sizeof(ival))) {
        char *end = nullptr;
        unsigned long v = strtoul(ival, &end, 10);
        if (!ival[0] || *end || v > kFctPlatAll) {
            return json_err(req, "400 Bad Request", "Невідомі платформи FortiClient");
        }
        s.fct_plat = static_cast<uint8_t>(v);
    }

    char err[120];
    if (!fortios_save_settings(s, err, sizeof(err))) {
        return json_err(req, "400 Bad Request", err);
    }
    return json_ok(req);
}

static esp_err_t h_fos_check_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[64];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    char sc[4];
    form_get(body, "scope", sc, sizeof(sc));
    if (!fortios_request_check(nullptr, atoi(sc))) {
        return json_err(req, "409 Conflict", "Перевірка вже триває");
    }
    return json_ok(req);
}

static esp_err_t h_fos_check_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char text[620];
    char esc[1250];
    int st = fortios_check_result(text, sizeof(text));
    util_json_escape(esc, sizeof(esc), text);
    char json[1340];
    snprintf(json, sizeof(json), "{\"state\":%d,\"text\":\"%s\"}", st, esc);
    return send_json(req, "200 OK", json);
}

// «Перевірка синхронізації»: /api/sync/test/fw (support.fortinet.com), /api/sync/test/ps (FortiGuard PSIRT)
static int sync_grp(httpd_req_t *req) { return strstr(req->uri, "/ps") ? 1 : 0; }

static esp_err_t h_sync_test_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    if (!health_test_start(sync_grp(req))) {
        return json_err(req, "409 Conflict", "Перевірка синхронізації вже триває");
    }
    return json_ok(req);
}

static esp_err_t h_sync_test_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char text[600];
    char esc[1220];
    int st = health_test_result(sync_grp(req), text, sizeof(text));
    util_json_escape(esc, sizeof(esc), text);
    char json[1300];
    snprintf(json, sizeof(json), "{\"state\":%d,\"text\":\"%s\"}", st, esc);
    return send_json(req, "200 OK", json);
}

static esp_err_t h_sync_tg(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    if (!health_send_test(sync_grp(req))) {
        return json_err(req, "400 Bad Request", "Telegram не налаштовано або черга повідомлень переповнена");
    }
    return json_ok(req);
}

// Звіт вразливостей: налаштування (GET/POST /api/report), надіслати зараз (POST /api/report/send, minor=1 — Medium і Low)
static esp_err_t h_report_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char json[1536];
    report_json(json, sizeof(json));
    return send_json(req, "200 OK", json);
}

static esp_err_t h_report_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[1280];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    ReportSettings rs;
    report_get_settings(&rs);
    char v[64];
    if (form_get(body, "freq", v, sizeof(v))) {
        rs.freq = static_cast<uint8_t>(atoi(v));
    }
    if (form_get(body, "time", v, sizeof(v))) {   // "ГГ:ХХ"
        int h = -1, m = -1;
        if (sscanf(v, "%d:%d", &h, &m) != 2 || h < 0 || h > 23 || m < 0 || m > 59) {
            return json_err(req, "400 Bad Request", "Час звіту — у форматі ГГ:ХХ");
        }
        rs.hour = static_cast<uint8_t>(h);
        rs.minute = static_cast<uint8_t>(m);
    }
    if (form_get(body, "wday", v, sizeof(v))) {
        rs.wday = static_cast<uint8_t>(atoi(v));
    }
    if (form_get(body, "mday", v, sizeof(v))) {
        rs.mday = static_cast<uint8_t>(atoi(v));
    }
    for (int p = 0; p < kPsCount; p++) {
        char key[8];
        snprintf(key, sizeof(key), "v%d", p);
        if (form_get(body, key, v, sizeof(v))) {
            if (strlen(v) >= sizeof(rs.ver[p])) {
                return json_err(req, "400 Bad Request", "Задовгий перелік версій");
            }
            util_copy(rs.ver[p], sizeof(rs.ver[p]), v);
        }
    }
    char err[96];
    if (!report_save_settings(rs, err, sizeof(err))) {
        return json_err(req, "400 Bad Request", err);
    }
    return json_ok(req);
}

static esp_err_t h_report_send(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[64];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    char v[4];
    form_get(body, "minor", v, sizeof(v));
    if (!telegram_configured()) {
        return json_err(req, "400 Bad Request", "Telegram не налаштовано");
    }
    if (!auth_has_reppw()) {
        return json_err(req, "400 Bad Request", "Спершу задайте пароль звіту (вкладка «Безпека») — без нього звіт не надсилається");
    }
    if (!report_request(nullptr, !strcmp(v, "1"))) {
        return json_err(req, "409 Conflict", "Звіт уже формується");
    }
    return json_ok(req);
}

static esp_err_t h_fos_resend(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    if (!telegram_configured()) {
        return json_err(req, "400 Bad Request", "Спочатку налаштуйте Telegram");
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    char v[8] = "0";
    form_get(body, "prod", v, sizeof(v));
    if (!fortios_request_resend(atoi(v))) {
        return json_err(req, "400 Bad Request", "Даних про релізи ще немає — натисніть «Провести аналіз»");
    }
    return json_ok(req);
}

static esp_err_t h_psirt_test(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    if (!telegram_configured()) {
        return json_err(req, "400 Bad Request", "Спочатку налаштуйте Telegram");
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    char v[8] = "0";
    form_get(body, "prod", v, sizeof(v));
    if (!psirt_request_test(atoi(v))) {
        return json_err(req, "400 Bad Request", "Вразливостей цього продукту серед останніх ще немає");
    }
    return json_ok(req);
}

// Підтвердження небезпечних дій паролем веб-інтерфейсу (поле "password" у тілі запиту).
// false — відповідь з помилкою вже надіслано. Без заданого пароля такі дії недоступні.
static bool confirm_password(httpd_req_t *req, char *body)
{
    if (!auth_has_password()) {
        json_err(req, "403 Forbidden", "Спершу задайте пароль веб-інтерфейсу (вкладка «Безпека»)");
        return false;
    }
    char pw[cfg::kPwMaxLen * 3 + 1];
    form_get(body, "password", pw, sizeof(pw));
    if (!pw[0]) {
        json_err(req, "403 Forbidden", "Введіть пароль веб-інтерфейсу");
        return false;
    }
    uint32_t left = 0;
    bool just_locked = false;
    AuthResult r = auth_check_password(pw, &left, &just_locked);
    memset(pw, 0, sizeof(pw));
    login_fail_alert(req, just_locked);
    if (r == AuthResult::Locked) {
        json_err(req, "429 Too Many Requests", "Забагато спроб. Зачекайте 5 хв");
        return false;
    }
    if (r != AuthResult::Ok) {
        json_err(req, "403 Forbidden", "Пароль невірний");
        return false;
    }
    return true;
}

static esp_err_t h_fos_reset(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    // scope: 1 — лише релізи, 2 — лише вразливості, інакше — усе
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    const bool ok = confirm_password(req, body);
    if (!ok) {
        memset(body, 0, sizeof(body));
        return ESP_OK;
    }
    char sc[4];
    form_get(body, "scope", sc, sizeof(sc));
    const int scope = atoi(sc);
    if (scope != 2) {
        fortios_reset_history();
    }
    if (scope != 1) {
        psirt_reset_history();
    }
    return json_ok(req);
}

// ---------------------------------------------------------------------------
// Вразливості (PSIRT)
// ---------------------------------------------------------------------------
static esp_err_t h_psirt_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    constexpr size_t kSize = 32768;
    char *buf = static_cast<char *>(heap_caps_malloc(kSize, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!buf) {
        return json_err(req, "503 Service Unavailable", "Мало пам'яті");
    }
    esp_err_t r = psirt_json(buf, kSize) ? send_json(req, "200 OK", buf)
                                         : json_err(req, "500 Internal Server Error", "Помилка формування відповіді");
    free(buf);
    return r;
}

static esp_err_t h_psirt_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    PsirtSettings s;
    psirt_get_settings(&s);
    char v[16];
    if (form_get(body, "enabled", v, sizeof(v))) {
        s.enabled = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "fsw", v, sizeof(v))) {
        s.fsw = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "fct", v, sizeof(v))) {
        s.fct = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "fac", v, sizeof(v))) {
        s.fac = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "fmg", v, sizeof(v))) {
        s.fmg = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "nac", v, sizeof(v))) {
        s.nac = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "fwb", v, sizeof(v))) {
        s.fwb = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "faz", v, sizeof(v))) {
        s.faz = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "siem", v, sizeof(v))) {
        s.siem = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "pam", v, sizeof(v))) {
        s.pam = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "soar", v, sizeof(v))) {
        s.soar = !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
    }
    if (form_get(body, "interval", v, sizeof(v))) {
        char *end = nullptr;
        unsigned long m = strtoul(v, &end, 10);
        if (!v[0] || *end || m > 100000) {
            return json_err(req, "400 Bad Request", "Періодичність — ціле число хвилин");
        }
        s.interval_min = static_cast<uint32_t>(m);
    }
    if (form_get(body, "min_cvss", v, sizeof(v))) {
        char *end = nullptr;
        unsigned long m = strtoul(v, &end, 10);   // CVSS × 10
        if (!v[0] || *end || m > 100) {
            return json_err(req, "400 Bad Request", "Мінімальний CVSS — від 0 до 10");
        }
        s.min_cvss10 = static_cast<uint8_t>(m);
    }
    char err[120];
    if (!psirt_save_settings(s, err, sizeof(err))) {
        return json_err(req, "400 Bad Request", err);
    }
    return json_ok(req);
}

// ---------------------------------------------------------------------------
// Сервіс
// ---------------------------------------------------------------------------
static void restart_cb(void *) { esp_restart(); }

// Оновлення з GitHub: POST — перевірити й встановити (пароль веб-інтерфейсу), GET — стан
static esp_err_t h_ota_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    const bool ok = confirm_password(req, body);
    memset(body, 0, sizeof(body));
    if (!ok) {
        return ESP_OK;
    }
    if (!ota_start(true)) {
        return json_err(req, "409 Conflict", "Оновлення вже перевіряється або встановлюється");
    }
    return json_ok(req);
}

static esp_err_t h_ota_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char buf[512];
    ota_json(buf, sizeof(buf));
    return send_json(req, "200 OK", buf);
}

static esp_err_t h_restart(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    ESP_LOGW(TAG, "Перезавантаження з веб-інтерфейсу");
    json_ok(req);
    esp_timer_start_once(s_restart_timer, 1000 * 1000);
    return ESP_OK;
}

// ---------------------------------------------------------------------------
// Wi-Fi і точка доступу
// ---------------------------------------------------------------------------
static esp_err_t h_wifi_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char ssid[cfg::kSsidMaxLen + 1];
    char ap_ssid[33];
    char ap_pass[cfg::kWifiPassMaxLen + 1];
    char ssid_esc[cfg::kSsidMaxLen * 6 + 1];
    char pass_esc[cfg::kWifiPassMaxLen * 6 + 1];
    net_get_ssid(ssid, sizeof(ssid));
    net_ap_ssid(ap_ssid, sizeof(ap_ssid));
    net_ap_password(ap_pass, sizeof(ap_pass));
    util_json_escape(ssid_esc, sizeof(ssid_esc), ssid);
    util_json_escape(pass_esc, sizeof(pass_esc), ap_pass);
    memset(ap_pass, 0, sizeof(ap_pass));
    char json[900];
    snprintf(json, sizeof(json),
             "{\"ssid\":\"%s\",\"connected\":%s,\"ap\":%s,\"ap_ssid\":\"%s\",\"ap_pass\":\"%s\","
             "\"ap_left\":%u,\"ap_clients\":%d,\"ap_min\":%u}",
             ssid_esc, g_have_ip ? "true" : "false", net_ap_active() ? "true" : "false", ap_ssid, pass_esc,
             (unsigned)net_ap_left_s(), net_ap_clients(), (unsigned)(cfg::kApTimeoutMs / 60000));
    memset(pass_esc, 0, sizeof(pass_esc));
    esp_err_t r = send_json(req, "200 OK", json);
    memset(json, 0, sizeof(json));
    return r;
}

static esp_err_t h_wifi_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    char ssid[cfg::kSsidMaxLen * 3 + 1];
    char pass[cfg::kWifiPassMaxLen * 3 + 1];
    form_get(body, "ssid", ssid, sizeof(ssid));
    form_get(body, "pass", pass, sizeof(pass));
    memset(body, 0, sizeof(body));
    size_t sl = strlen(ssid);
    size_t pl = strlen(pass);
    if (sl == 0 || sl > cfg::kSsidMaxLen) {
        return json_err(req, "400 Bad Request", "Назва мережі: від 1 до 32 байт");
    }
    if (pl != 0 && (pl < cfg::kWifiPassMinLen || pl > cfg::kWifiPassMaxLen - 1)) {
        memset(pass, 0, sizeof(pass));
        return json_err(req, "400 Bad Request", "Пароль Wi-Fi: від 8 до 63 символів (порожньо — відкрита мережа)");
    }
    bool ok = net_save_credentials(ssid, pass);
    memset(pass, 0, sizeof(pass));
    if (!ok) {
        return json_err(req, "500 Internal Server Error", "Не вдалося зберегти");
    }
    ESP_LOGW(TAG, "Нова мережа Wi-Fi — перезавантаження");
    json_ok(req);
    esp_timer_start_once(s_restart_timer, 1500 * 1000);
    return ESP_OK;
}

static esp_err_t h_wifi_scan(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char *buf = static_cast<char *>(malloc(cfg::kScanJsonSize));
    if (!buf) {
        return json_err(req, "503 Service Unavailable", "Мало пам'яті");
    }
    esp_err_t r = net_scan_json(buf, cfg::kScanJsonSize)
                      ? send_json(req, "200 OK", buf)
                      : json_err(req, "503 Service Unavailable", "Пошук не вдався, спробуйте ще раз");
    free(buf);
    return r;
}

static esp_err_t h_ap_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    char action[8];
    char pw[cfg::kWifiPassMaxLen * 3 + 1];
    form_get(body, "action", action, sizeof(action));
    form_get(body, "ap_pass", pw, sizeof(pw));
    memset(body, 0, sizeof(body));
    if (pw[0]) {
        bool ok = net_ap_set_password(pw);
        memset(pw, 0, sizeof(pw));
        if (!ok) {
            return json_err(req, "400 Bad Request", "Пароль точки доступу: 8–63 латинські літери, цифри або знаки");
        }
        return json_ok(req);
    }
    if (strcmp(action, "on") == 0) {
        net_request_ap(true);
    } else if (strcmp(action, "off") == 0) {
        net_request_ap(false);
    } else {
        return json_err(req, "400 Bad Request", "Невідома дія");
    }
    return json_ok(req);
}

// ---------------------------------------------------------------------------
// PIN-код для /weboff і /webon: стан, збереження, скидання (сам PIN не повертається)
// Скидання налаштувань Telegram: токен, Chat ID, Group ID
static esp_err_t h_tg_reset(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    const bool ok = confirm_password(req, body);
    memset(body, 0, sizeof(body));
    if (!ok) {
        return ESP_OK;
    }
    if (telegram_clear_settings() != ESP_OK) {
        return json_err(req, "500 Internal Server Error", "Не вдалося скинути налаштування Telegram");
    }
    return json_ok(req);
}

static esp_err_t h_pin_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char json[48];
    snprintf(json, sizeof(json), "{\"set\":%s}", auth_has_pin() ? "true" : "false");
    return send_json(req, "200 OK", json);
}

static esp_err_t h_pin_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[128];
    char pin[32] = "";
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    form_get(body, "pin", pin, sizeof(pin));
    memset(body, 0, sizeof(body));
    esp_err_t err = auth_set_pin(pin);
    memset(pin, 0, sizeof(pin));
    if (err == ESP_ERR_INVALID_ARG) {
        return json_err(req, "400 Bad Request", "PIN-код — від 4 до 8 цифр");
    }
    if (err != ESP_OK) {
        return json_err(req, "500 Internal Server Error", "Не вдалося зберегти PIN-код");
    }
    return json_ok(req);
}

static esp_err_t h_pin_reset(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    const bool ok = confirm_password(req, body);
    memset(body, 0, sizeof(body));
    if (!ok) {
        return ESP_OK;
    }
    if (auth_clear_pin() != ESP_OK) {
        return json_err(req, "500 Internal Server Error", "Не вдалося скинути PIN-код");
    }
    return json_ok(req);
}

// Пароль звіту для спільного чату
static esp_err_t h_reppw_get(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char json[48];
    snprintf(json, sizeof(json), "{\"set\":%s}", auth_has_reppw() ? "true" : "false");
    return send_json(req, "200 OK", json);
}

static esp_err_t h_reppw_post(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    char pw[cfg::kRepPwMaxBytes * 3 + 1] = "";   // до декодування %XX (кирилиця — 6 символів на літеру)
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    const bool have = form_get(body, "pw", pw, sizeof(pw));
    memset(body, 0, sizeof(body));
    esp_err_t err = have ? auth_set_reppw(pw) : ESP_ERR_INVALID_ARG;
    memset(pw, 0, sizeof(pw));
    if (err == ESP_ERR_INVALID_ARG) {
        return json_err(req, "400 Bad Request", "Пароль звіту — від 4 до 32 символів");
    }
    if (err != ESP_OK) {
        return json_err(req, "500 Internal Server Error", "Не вдалося зберегти пароль звіту");
    }
    return json_ok(req);
}

static esp_err_t h_reppw_reset(httpd_req_t *req)
{
    if (!require_auth(req)) {
        return ESP_OK;
    }
    char body[cfg::kHttpMaxBody];
    if (!read_body(req, body, sizeof(body))) {
        return ESP_OK;
    }
    const bool ok = confirm_password(req, body);
    memset(body, 0, sizeof(body));
    if (!ok) {
        return ESP_OK;
    }
    if (auth_clear_reppw() != ESP_OK) {
        return json_err(req, "500 Internal Server Error", "Не вдалося скинути пароль звіту");
    }
    return json_ok(req);
}

static SemaphoreHandle_t s_web_mtx;

// Під s_web_mtx
static esp_err_t start_server()
{

    struct Route {
        const char *uri;
        httpd_method_t method;
        esp_err_t (*handler)(httpd_req_t *);
    };
    static const Route routes[] = {
        {"/", HTTP_GET, h_root},
        {"/api/setup", HTTP_POST, h_setup},
        {"/api/login", HTTP_POST, h_login},
        {"/api/logout", HTTP_POST, h_logout},
        {"/api/password", HTTP_POST, h_password},
        {"/api/password/reset", HTTP_POST, h_password_reset},
        {"/api/status", HTTP_GET, h_status},
        {"/api/telegram", HTTP_GET, h_tg_get},
        {"/api/telegram", HTTP_POST, h_tg_post},
        {"/api/telegram/test", HTTP_POST, h_tg_test},
        {"/api/telegram/reset", HTTP_POST, h_tg_reset},
        {"/api/telegram/check", HTTP_POST, h_tg_check_post},
        {"/api/telegram/check", HTTP_GET, h_tg_check_get},
        {"/api/fortios", HTTP_GET, h_fos_get},
        {"/api/fortios", HTTP_POST, h_fos_post},
        {"/api/fortios/check", HTTP_POST, h_fos_check_post},
        {"/api/fortios/check", HTTP_GET, h_fos_check_get},
        {"/api/sync/test/fw", HTTP_POST, h_sync_test_post},
        {"/api/sync/test/fw", HTTP_GET, h_sync_test_get},
        {"/api/sync/test/ps", HTTP_POST, h_sync_test_post},
        {"/api/sync/test/ps", HTTP_GET, h_sync_test_get},
        {"/api/sync/tg/fw", HTTP_POST, h_sync_tg},
        {"/api/report", HTTP_GET, h_report_get},
        {"/api/report", HTTP_POST, h_report_post},
        {"/api/report/send", HTTP_POST, h_report_send},
        {"/api/sync/tg/ps", HTTP_POST, h_sync_tg},
        {"/api/fortios/resend", HTTP_POST, h_fos_resend},
        {"/api/fortios/reset", HTTP_POST, h_fos_reset},
        {"/api/psirt", HTTP_GET, h_psirt_get},
        {"/api/psirt", HTTP_POST, h_psirt_post},
        {"/api/psirt/test", HTTP_POST, h_psirt_test},
        {"/api/restart", HTTP_POST, h_restart},
        {"/api/ota", HTTP_POST, h_ota_post},
        {"/api/ota", HTTP_GET, h_ota_get},
        {"/api/wifi", HTTP_GET, h_wifi_get},
        {"/api/wifi", HTTP_POST, h_wifi_post},
        {"/api/wifi/scan", HTTP_GET, h_wifi_scan},
        {"/api/wifi/ap", HTTP_POST, h_ap_post},
        {"/api/pin", HTTP_GET, h_pin_get},
        {"/api/pin", HTTP_POST, h_pin_post},
        {"/api/pin/reset", HTTP_POST, h_pin_reset},
        {"/api/reppw", HTTP_GET, h_reppw_get},
        {"/api/reppw", HTTP_POST, h_reppw_post},
        {"/api/reppw/reset", HTTP_POST, h_reppw_reset},
        {"/*", HTTP_GET, h_redirect},   // будь-яка інша сторінка (зокрема перевірки captive portal) — на головну
    };

    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.server_port = cfg::kHttpPort;
    config.max_open_sockets = cfg::kHttpMaxSockets;
    config.lru_purge_enable = true;
    config.stack_size = cfg::kHttpStack;
    config.max_uri_handlers = sizeof(routes) / sizeof(routes[0]);
    config.uri_match_fn = httpd_uri_match_wildcard;
    config.recv_wait_timeout = 5;
    config.send_wait_timeout = 5;

    esp_err_t err = httpd_start(&s_server, &config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Не вдалося запустити HTTP-сервер: %s", esp_err_to_name(err));
        return err;
    }
    for (const Route &r : routes) {
        httpd_uri_t u = {};
        u.uri = r.uri;
        u.method = r.method;
        u.handler = r.handler;
        httpd_register_uri_handler(s_server, &u);
    }
    touch_activity();   // відлік бездіяльності — від увімкнення
    ESP_LOGI(TAG, "Веб-інтерфейс запущено на порту %u", cfg::kHttpPort);
    return ESP_OK;
}

esp_err_t web_server_start()
{
    esp_timer_create_args_t targs = {};
    targs.callback = restart_cb;
    targs.name = "restart";
    ESP_ERROR_CHECK(esp_timer_create(&targs, &s_restart_timer));
    s_web_mtx = xSemaphoreCreateMutex();
    configASSERT(s_web_mtx);
    uint32_t off = 0;
    char ssid[40];
    net_get_ssid(ssid, sizeof(ssid));
    // Без збереженої мережі веб-інтерфейс потрібен для налаштування — вмикаємо завжди
    if (storage_get_u32("web_off", &off) == ESP_OK && off && ssid[0]) {
        ESP_LOGW(TAG, "Веб-інтерфейс вимкнено (/webon у Telegram — увімкнути)");
        return ESP_OK;
    }
    xSemaphoreTake(s_web_mtx, portMAX_DELAY);
    esp_err_t err = start_server();
    xSemaphoreGive(s_web_mtx);
    return err;
}

bool web_server_set_enabled(bool on)
{
    if (!s_web_mtx) {
        return false;
    }
    xSemaphoreTake(s_web_mtx, portMAX_DELAY);
    bool ok = true;
    if (on && !s_server) {
        ok = start_server() == ESP_OK;
    } else if (!on && s_server) {
        ok = httpd_stop(s_server) == ESP_OK;
        if (ok) {
            s_server = nullptr;
            auth_sessions_clear();
            ESP_LOGW(TAG, "Веб-інтерфейс вимкнено");
        }
    }
    if (ok) {
        storage_set_u32("web_off", on ? 0 : 1);
    }
    xSemaphoreGive(s_web_mtx);
    return ok;
}

bool web_server_enabled()
{
    return s_server != nullptr;
}

void web_server_idle_tick()
{
    if (!s_server) {
        return;
    }
    // Не вимикати, якщо потім не буде як увімкнути: без збереженої мережі чи з точкою доступу веб-інтерфейс
    // потрібен для налаштування, а /webon вимагає Telegram і PIN-код
    char ssid[cfg::kSsidMaxLen + 1];
    net_get_ssid(ssid, sizeof(ssid));
    if (!ssid[0] || net_ap_active() || !telegram_configured() || !auth_has_pin()) {
        touch_activity();
        return;
    }
    const int64_t idle_s = (esp_timer_get_time() - s_last_act_us) / 1000000;
    if (idle_s < cfg::kWebIdleOffSec) {
        return;
    }
    if (!web_server_set_enabled(false)) {
        ESP_LOGE(TAG, "Бездіяльність %lld хв: не вдалося зупинити HTTP-сервер", (long long)(idle_s / 60));
        touch_activity();   // повтор — через kWebIdleOffSec
        return;
    }
    ESP_LOGW(TAG, "Веб-інтерфейс вимкнено через %lld хв бездіяльності", (long long)(idle_s / 60));
    char text[256];
    snprintf(text, sizeof(text),
             "🔒 <b>Веб-інтерфейс вимкнено</b>\nНіхто не користувався ним %u хв.\n"
             "Увімкнути — /webon або /system → «🔓 Увімкнути веб-інтерфейс».",
             (unsigned)(cfg::kWebIdleOffSec / 60));
    telegram_send(text, kTgOwner);
    telegram_web_state_changed();
}
