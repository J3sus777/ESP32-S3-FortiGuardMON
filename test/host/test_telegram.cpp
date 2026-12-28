// Host-тести бота (main/telegram.cpp): пароль звіту і PIN-код у чаті, кнопки звіту, «продукт версія», тимчасові
// повідомлення, права бота в групі. Прошивковий код збирається без змін, ESP-IDF — заглушки (stub/), замість мережі — імітація сервера
// Telegram: чати, повідомлення, права бота в групі. Запуск — test/host/run.sh або run.ps1
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "../../main/telegram.cpp"

static int g_fail = 0;
static int g_pass = 0;

#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (cond) {                                                                                                    \
            g_pass++;                                                                                                  \
        } else {                                                                                                       \
            g_fail++;                                                                                                  \
            printf("  ПОМИЛКА %s:%d: %s\n", __FILE__, __LINE__, #cond);                                                \
        }                                                                                                              \
    } while (0)

#define CHECK_EQ_INT(a, b)                                                                                             \
    do {                                                                                                               \
        long long va_ = (long long)(a), vb_ = (long long)(b);                                                          \
        if (va_ == vb_) {                                                                                              \
            g_pass++;                                                                                                  \
        } else {                                                                                                       \
            g_fail++;                                                                                                  \
            printf("  ПОМИЛКА %s:%d: %s == %lld, очікувалось %lld\n", __FILE__, __LINE__, #a, va_, vb_);               \
        }                                                                                                              \
    } while (0)

// ---------------------------------------------------------------------------
// Заглушки модулів прошивки
// ---------------------------------------------------------------------------
int64_t g_timer_us = 3600LL * 1000000;
std::atomic<bool> g_have_ip{true};
static std::map<std::string, std::string> g_nvs;

int64_t time_now() { return 1797900000 + g_timer_us / 1000000; }
static bool g_synced = true;
bool time_is_synced() { return g_synced; }
int net_get_rssi() { return -50; }

esp_err_t storage_get_blob(const char *key, void *buf, size_t *size)
{
    auto it = g_nvs.find(key);
    if (it == g_nvs.end() || it->second.size() > *size) {
        return ESP_ERR_NVS_NOT_FOUND;
    }
    memcpy(buf, it->second.data(), it->second.size());
    *size = it->second.size();
    return ESP_OK;
}
esp_err_t storage_set_blob(const char *key, const void *buf, size_t size)
{
    g_nvs[key] = std::string(static_cast<const char *>(buf), size);
    return ESP_OK;
}
esp_err_t storage_get_u32(const char *key, uint32_t *v)
{
    size_t n = sizeof(*v);
    return storage_get_blob(key, v, &n);
}
esp_err_t storage_set_u32(const char *key, uint32_t v) { return storage_set_blob(key, &v, sizeof(v)); }
esp_err_t storage_get_str(const char *key, char *buf, size_t size)
{
    buf[0] = '\0';
    return storage_get_blob(key, buf, &size);
}
esp_err_t storage_set_str(const char *key, const char *v) { return storage_set_blob(key, v, strlen(v) + 1); }
esp_err_t storage_erase(const char *key)
{
    g_nvs.erase(key);
    return ESP_OK;
}

void health_task_beat(HealthTask) {}
void health_summary_text(char *buf, size_t size) { util_copy(buf, size, "✅ <b>Проблем не виявлено</b>\n\n<b>Other</b>\n✅ Документація"); }
bool web_server_enabled() { return true; }
bool web_server_set_enabled(bool) { return true; }
bool ota_start(bool, const char *) { return true; }
void ota_version_text(char *buf, size_t size) { util_copy(buf, size, "1.3.0"); }
void ota_health_line(char *buf, size_t size) { util_copy(buf, size, "✅ Прошивка плати 1.3.0 · Актуальна прошивка"); }
void fortios_status_text(char *buf, size_t size) { util_copy(buf, size, "FW"); }
void fortios_check_lines(char *buf, size_t size) { util_copy(buf, size, ""); }
void fortios_filter_text(char *buf, size_t size) { util_copy(buf, size, "FF"); }
void fortios_latest_text(int, char *buf, size_t size) { util_copy(buf, size, "LATEST"); }
int fortios_check_result(char *, size_t) { return 0; }
bool fortios_request_check(const char *, int) { return true; }
void fortios_reset_history() {}
void psirt_status_text(char *buf, size_t size) { util_copy(buf, size, "CVE"); }
void psirt_check_lines(char *buf, size_t size) { util_copy(buf, size, ""); }
void psirt_filter_text(char *buf, size_t size) { util_copy(buf, size, "CF"); }
void psirt_recent_text(int, char *buf, size_t size) { util_copy(buf, size, "RECENT"); }
void psirt_reset_history() {}
bool psirt_sev_request(const char *, int, int) { return true; }
static std::vector<std::string> g_ver;   // запити версії: "чат:продукт:платформа:версія"
static bool g_ver_busy = false;
bool psirt_ver_request(const char *chat, int prod, uint8_t plat, const char *ver)
{
    if (g_ver_busy) {
        return false;
    }
    g_ver.push_back(std::string(chat) + ":" + kProducts[prod].name + ":" + std::to_string(plat) + ":" + ver);
    return true;
}
bool psirt_busy() { return g_ver_busy; }
bool psirt_test_burst(int) { return true; }
int psirt_test_forget(int) { return 0; }
int psirt_test_rev(int) { return 0; }
void report_filter_text(char *buf, size_t size) { util_copy(buf, size, "RF"); }
void report_status_text(char *buf, size_t size, bool) { util_copy(buf, size, "МЕНЮ ЗВІТУ"); }

static std::vector<std::string> g_rep;   // замовлені звіти: "чат:вид"
RepReq report_request(const char *chat, RepKind kind)
{
    g_rep.push_back(std::string(chat) + (kind == kRepFull ? ":full" : kind == kRepLow ? ":low" : kind == kRepUpdate ? ":update" : ":high"));
    return kRepReqOk;
}

// Паролі: лічильник спроб — як у auth.cpp
static const char *const kPw = "Qwerty123";
static std::string g_pw = kPw;
static std::string g_pin = "2468";
static int g_pw_fails = 0;
static bool g_pw_locked = false;

bool auth_has_password() { return true; }
bool auth_has_pin() { return true; }
bool auth_pin_locked(uint32_t *) { return false; }
AuthResult auth_check_pin(const char *pin, uint32_t *, bool *jl, int *left)
{
    *jl = false;
    *left = 2;
    return g_pin == pin ? AuthResult::Ok : AuthResult::Wrong;
}
bool auth_has_reppw() { return true; }
bool auth_reppw_locked(uint32_t *) { return g_pw_locked; }
AuthResult auth_check_reppw(const char *pw, uint32_t *, bool *jl, int *left)
{
    *jl = false;
    *left = 0;
    if (g_pw_locked) {
        return AuthResult::Locked;
    }
    if (g_pw == pw) {
        g_pw_fails = 0;
        return AuthResult::Ok;
    }
    if (++g_pw_fails >= cfg::kRepPwMaxFails) {
        g_pw_fails = 0;
        g_pw_locked = *jl = true;
        return AuthResult::Locked;
    }
    *left = cfg::kRepPwMaxFails - g_pw_fails;
    return AuthResult::Wrong;
}

// ---------------------------------------------------------------------------
// Імітація сервера Telegram
// ---------------------------------------------------------------------------
static const char *const kOwner = "1000";
static const char *const kAnna = "2001";
static const char *const kBohdan = "2002";
static const char *const kGroup = "-1005550001";
static const char *const kAnonBot = "1087968824";   // from.id повідомлень від імені групи

struct SrvMsg {
    int64_t id;
    std::string from;   // "bot" — від бота
    std::string text;
    std::vector<std::string> data;   // callback_data кнопок
    bool force_reply;
};
struct Srv {
    std::map<std::string, std::vector<SrvMsg>> chats;    // видимі повідомлення
    std::vector<std::pair<std::string, SrvMsg>> log;     // усе, що надсилав бот
    int64_t next_id = 100;
    std::string status = "administrator";                // бот у групі
    bool can_delete = true;                              // адміністратор: право видаляти
    bool can_send = true;                                // restricted: право писати
    int member_fail = 0;                                 // відповідь на getChatMember: -1 — обрив, 400, 429, 500
    int member_calls = 0;
    int del_calls = 0;
    int del_fail = 0;                                    // відповідь на deleteMessage: 500, -1 — обрив
    std::vector<std::string> popups;                     // спливаючі вікна (answerCallbackQuery з show_alert)
};
static Srv S;
static int64_t g_update = 1;

struct esp_http_client {
    std::string url, body;
    int status = 0;
    esp_err_t (*handler)(esp_http_client_event_t *) = nullptr;
};
esp_http_client_handle_t esp_http_client_init(const esp_http_client_config_t *c)
{
    esp_http_client *h = new esp_http_client;
    h->handler = c->event_handler;
    return h;
}
esp_err_t esp_http_client_cleanup(esp_http_client_handle_t c)
{
    delete c;
    return ESP_OK;
}
esp_err_t esp_http_client_set_url(esp_http_client_handle_t c, const char *url)
{
    c->url = url;
    return ESP_OK;
}
esp_err_t esp_http_client_set_method(esp_http_client_handle_t, esp_http_client_method_t) { return ESP_OK; }
esp_err_t esp_http_client_set_header(esp_http_client_handle_t, const char *, const char *) { return ESP_OK; }
esp_err_t esp_http_client_delete_header(esp_http_client_handle_t, const char *) { return ESP_OK; }
esp_err_t esp_http_client_set_post_field(esp_http_client_handle_t c, const char *d, int n)
{
    c->body = d ? std::string(d, n) : "";
    return ESP_OK;
}
int esp_http_client_get_status_code(esp_http_client_handle_t c) { return c->status; }

static std::string err_json(int code, const std::string &desc)
{
    return "{\"ok\":false,\"error_code\":" + std::to_string(code) + ",\"description\":\"" + desc + "\"}";
}
static std::string id_of(cJSON *o)
{
    return cJSON_IsNumber(o) ? std::to_string(static_cast<long long>(o->valuedouble)) : cJSON_IsString(o) ? o->valuestring : "";
}

// ChatMember бота — у відповіді getChatMember і в my_chat_member
static std::string member_json()
{
    std::string s = "{\"user\":{\"id\":123456789,\"is_bot\":true},\"status\":\"" + S.status + "\"";
    if (S.status == "administrator") {
        s += std::string(",\"can_delete_messages\":") + (S.can_delete ? "true" : "false");
    } else if (S.status == "restricted") {
        s += std::string(",\"can_send_messages\":") + (S.can_send ? "true" : "false");
    }
    return s + "}";
}

static int serve(const std::string &method, const std::string &body, std::string &out)
{
    cJSON *j = cJSON_Parse(body.c_str());
    const std::string chat = id_of(cJSON_GetObjectItem(j, "chat_id"));
    int st = 200;
    out = "{\"ok\":true,\"result\":true}";
    if (method == "answerCallbackQuery") {
        if (cJSON_IsTrue(cJSON_GetObjectItem(j, "show_alert"))) {
            S.popups.push_back(cJSON_GetObjectItem(j, "text")->valuestring);
        }
    } else if (method == "getMe") {
        out = "{\"ok\":true,\"result\":{\"id\":1,\"username\":\"FgTestBot\"}}";
    } else if (method == "sendMessage") {
        SrvMsg m = {S.next_id++, "bot", cJSON_GetObjectItem(j, "text")->valuestring, {}, false};
        cJSON *rm = cJSON_GetObjectItem(j, "reply_markup");
        m.force_reply = cJSON_IsTrue(cJSON_GetObjectItem(rm, "force_reply"));
        cJSON *row, *b;
        cJSON_ArrayForEach(row, cJSON_GetObjectItem(rm, "inline_keyboard"))
        {
            cJSON_ArrayForEach(b, row)
            {
                if (cJSON *d = cJSON_GetObjectItem(b, "callback_data")) {
                    m.data.push_back(d->valuestring);
                }
            }
        }
        S.chats[chat].push_back(m);
        S.log.push_back({chat, m});
        out = "{\"ok\":true,\"result\":{\"message_id\":" + std::to_string(m.id) + ",\"chat\":{\"id\":" + chat + "}}}";
    } else if (method == "getChatMember") {
        S.member_calls++;
        if (S.member_fail == 429) {
            st = 429;
            out = "{\"ok\":false,\"error_code\":429,\"description\":\"Too Many Requests: retry after 7\","
                  "\"parameters\":{\"retry_after\":7}}";
        } else if (S.member_fail) {
            st = S.member_fail;
            out = err_json(st, "Bad Request: chat not found");
        } else if (chat != kGroup || id_of(cJSON_GetObjectItem(j, "user_id")) != "123456789") {
            st = 400;
            out = err_json(400, "Bad Request: invalid user_id specified");
        } else {
            out = "{\"ok\":true,\"result\":" + member_json() + "}";
        }
    } else if (method == "deleteMessage") {
        S.del_calls++;
        if (S.del_fail) {
            cJSON_Delete(j);
            out = err_json(S.del_fail, "Internal Server Error");
            return S.del_fail;
        }
        const int64_t id = static_cast<int64_t>(cJSON_GetObjectItem(j, "message_id")->valuedouble);
        std::vector<SrvMsg> &v = S.chats[chat];
        auto it = std::find_if(v.begin(), v.end(), [&](const SrvMsg &m) { return m.id == id; });
        if (it == v.end()) {
            st = 400;
            out = err_json(400, "Bad Request: message to delete not found");
        } else if (chat[0] == '-' && it->from != "bot" && !(S.status == "administrator" && S.can_delete)) {
            st = 400;
            out = err_json(400, "Bad Request: message can't be deleted");
        } else {
            v.erase(it);
        }
    }
    cJSON_Delete(j);
    return st;
}

esp_err_t esp_http_client_perform(esp_http_client_handle_t c)
{
    std::string method = c->url.substr(c->url.rfind('/') + 1);
    method = method.substr(0, method.find('?'));
    std::string out;
    c->status = serve(method, c->body, out);
    if (c->status < 0) {
        return ESP_FAIL;
    }
    esp_http_client_event_t e = {HTTP_EVENT_ON_DATA, &out[0], static_cast<int>(out.size())};
    c->handler(&e);
    return ESP_OK;
}

// ---------------------------------------------------------------------------
// Дії людей і хід часу
// ---------------------------------------------------------------------------
// Цикл задачі telegram без getUpdates: доставка з черги, видалення, стан групи
static void tick(int seconds = 0)
{
    static TgMsg cur;
    static bool has = false;
    for (int s = 0; s <= seconds; s++) {
        for (int k = 0; k < 40; k++) {
            if (!has && xQueueReceive(s_queue, &cur, 0) != pdTRUE) {
                break;
            }
            has = true;
            if (deliver_step(cur) == 0) {
                msg_done(cur);
                has = false;
            }
        }
        ver_tick();
        temp_tick();
        state_tick();
        rights_tick();
        if (s < seconds) {
            g_timer_us += 1000000;
        }
    }
}

// Повідомлення від людини; повертає message_id
static int64_t say(const std::string &chat, const std::string &from, const std::string &text, int64_t reply_to = 0,
                   bool anon = false)
{
    const int64_t id = S.next_id++;
    S.chats[chat].push_back({id, from, text, {}, false});
    cJSON *root = cJSON_CreateObject();
    cJSON *u = cJSON_CreateObject();
    cJSON_AddItemToArray(cJSON_AddArrayToObject(root, "result"), u);
    cJSON_AddNumberToObject(u, "update_id", static_cast<double>(g_update++));
    cJSON *m = cJSON_AddObjectToObject(u, "message");
    cJSON_AddNumberToObject(m, "message_id", static_cast<double>(id));
    cJSON_AddNumberToObject(cJSON_AddObjectToObject(m, "chat"), "id", atof(chat.c_str()));
    cJSON_AddNumberToObject(cJSON_AddObjectToObject(m, "from"), "id", atof(from.c_str()));
    if (anon) {
        cJSON_AddNumberToObject(cJSON_AddObjectToObject(m, "sender_chat"), "id", atof(chat.c_str()));
    }
    if (reply_to) {
        cJSON_AddNumberToObject(cJSON_AddObjectToObject(m, "reply_to_message"), "message_id", static_cast<double>(reply_to));
    }
    cJSON_AddStringToObject(m, "text", text.c_str());
    char *js = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    process_updates(js, false);
    free(js);
    tick();
    return id;
}
static int64_t dm(const std::string &user, const std::string &text, int64_t reply_to = 0) { return say(user, user, text, reply_to); }

static void press(const std::string &chat, const std::string &from, const std::string &data, int64_t msg)
{
    char js[512];
    snprintf(js, sizeof(js),
             "{\"result\":[{\"update_id\":%lld,\"callback_query\":{\"id\":\"q\",\"from\":{\"id\":%s},\"data\":\"%s\","
             "\"message\":{\"message_id\":%lld,\"chat\":{\"id\":%s}}}}]}",
             (long long)g_update++, from.c_str(), data.c_str(), (long long)msg, chat.c_str());
    process_updates(js, false);
    tick();
}

static bool visible(const std::string &chat, int64_t id)
{
    for (const SrvMsg &m : S.chats[chat]) {
        if (m.id == id) {
            return true;
        }
    }
    return false;
}
// Останнє видиме повідомлення бота з таким текстом
static const SrvMsg *bot_msg(const std::string &chat, const std::string &sub)
{
    const SrvMsg *r = nullptr;
    for (const SrvMsg &m : S.chats[chat]) {
        if (m.from == "bot" && m.text.find(sub) != std::string::npos) {
            r = &m;
        }
    }
    return r;
}
// Скільки разів бот надсилав такий текст у чат (зокрема вже видалений)
static int sent(const std::string &chat, const std::string &sub)
{
    int n = 0;
    for (const auto &l : S.log) {
        n += l.first == chat && l.second.text.find(sub) != std::string::npos;
    }
    return n;
}
static int sent_total(const std::string &chat)
{
    return static_cast<int>(std::count_if(S.log.begin(), S.log.end(), [&](const auto &l) { return l.first == chat; }));
}
static const char *const kAsk = "Введіть пароль звіту";
static const char *const kMenu = "МЕНЮ ЗВІТУ";

static void reset()
{
    tick();
    S = Srv();
    g_synced = true;
    g_timer_us += 3600LL * 1000000;   // паузи й хвилинні межі попереднього тесту минули
    s_rpend = {};
    memset(s_rsess, 0, sizeof(s_rsess));
    s_pend = {};
    s_temp_n = 0;
    memset(s_st, 0, sizeof(s_st));
    s_grp_alerted = false;
    s_offset_synced = true;
    rights_reset();
    memset(s_ver_st, 0, sizeof(s_ver_st));
    g_ver.clear();
    g_ver_busy = false;
    g_rep.clear();
    g_pw = kPw;
    g_pw_fails = 0;
    g_pw_locked = false;
}

// ---------------------------------------------------------------------------
// Пароль звіту і PIN-код
// ---------------------------------------------------------------------------
// Запит, пароль «відповіддю» і меню — в тому самому чаті; пароль і запит видаляються
static void check_report(const char *chat, const char *who)
{
    reset();
    const std::string other = chat == kGroup ? kOwner : kGroup;
    say(chat, who, "/report");
    const SrvMsg *q = bot_msg(chat, kAsk);
    CHECK(q && q->force_reply);
    const int64_t q_id = q ? q->id : 0;
    const int64_t pw = say(chat, who, kPw, q_id);
    CHECK(!visible(chat, pw) && !visible(chat, q_id));
    const SrvMsg *m = bot_msg(chat, kMenu);
    CHECK(m && m->data == (std::vector<std::string>{"r:f", "r:h", "r:l", "r:u"}));
    const int64_t menu = m ? m->id : 0;
    press(chat, who, "r:f", menu);
    CHECK(g_rep == std::vector<std::string>{std::string(chat) + ":full"});
    CHECK_EQ_INT(sent(chat, "⏳ Формую повний звіт вразливостей…"), 1);
    press(chat, who, "r:h", menu);
    press(chat, who, "r:l", menu);
    press(chat, who, "r:u", menu);
    CHECK_EQ_INT(g_rep.size(), 4);
    CHECK(!g_rep.empty() && g_rep.back() == std::string(chat) + ":update");
    CHECK_EQ_INT(sent(chat, "⏳ Формую короткий звіт…"), 1);
    CHECK_EQ_INT(sent_total(other), 0);
}

static void test_group_report()
{
    check_report(kGroup, kAnna);
    // Кнопки — лише тому, хто ввів пароль
    const SrvMsg *m = bot_msg(kGroup, kMenu);
    press(kGroup, kBohdan, "r:f", m ? m->id : 0);
    press(kGroup, kBohdan, "r:u", m ? m->id : 0);
    CHECK_EQ_INT(g_rep.size(), 4);
    CHECK(S.popups.size() == 2 && S.popups[0] == S.popups[1] && S.popups[0].find("Звіт захищено паролем") != std::string::npos);
    // Сесія діє: /report — одразу меню; через 10 хв — знову пароль
    say(kGroup, kAnna, "/report");
    CHECK_EQ_INT(sent(kGroup, kMenu), 2);
    g_timer_us += 11LL * 60 * 1000000;
    say(kGroup, kAnna, "/report");
    CHECK_EQ_INT(sent(kGroup, kMenu), 2);
    CHECK_EQ_INT(sent(kGroup, kAsk), 2);
}

static void test_owner_report() { check_report(kOwner, kOwner); }

static void test_wrong_password()
{
    reset();
    say(kGroup, kAnna, "/report");
    const SrvMsg *q = bot_msg(kGroup, kAsk);
    const int64_t q_id = q ? q->id : 0;
    const int64_t w = say(kGroup, kAnna, "nopass", q_id);
    CHECK(!visible(kGroup, w));
    CHECK(visible(kGroup, q_id));
    CHECK_EQ_INT(sent(kGroup, "❌ Невірний пароль звіту. Залишилось спроб: 4."), 1);
    CHECK_EQ_INT(sent(kGroup, kMenu), 0);
    say(kGroup, kAnna, kPw, q_id);   // той самий запит ще діє
    CHECK_EQ_INT(sent(kGroup, kMenu), 1);
    CHECK(!visible(kGroup, q_id));
    // П'ять невірних — блокування
    reset();
    say(kGroup, kAnna, "/report");
    q = bot_msg(kGroup, kAsk);
    for (int i = 0; i < 5; i++) {
        say(kGroup, kAnna, "nopass", q ? q->id : 0);
        q = bot_msg(kGroup, kAsk);
    }
    tick(10);
    CHECK_EQ_INT(sent(kOwner, "Захист звіту"), 1);
    CHECK_EQ_INT(sent(kGroup, kMenu), 0);
}

static void test_expired()
{
    reset();
    say(kGroup, kAnna, "/report");
    const SrvMsg *q = bot_msg(kGroup, kAsk);
    g_timer_us += 130LL * 1000000;
    const int64_t p = say(kGroup, kAnna, kPw, q ? q->id : 0);
    CHECK(!visible(kGroup, p));
    CHECK_EQ_INT(sent(kGroup, "⌛ Час на введення пароля звіту вийшов"), 1);
    CHECK_EQ_INT(sent(kGroup, kMenu), 0);
}

// Поки бот чекає на пароль, решту повідомлень він не чіпає
static void test_other_messages()
{
    reset();
    say(kGroup, kAnna, "/report");
    const SrvMsg *q = bot_msg(kGroup, kAsk);
    const int64_t q_id = q ? q->id : 0;
    const int n = sent_total(kGroup);
    const int64_t a = say(kGroup, kAnna, "привіт усім");
    const int64_t b = say(kGroup, kBohdan, "nopass", q_id);
    CHECK(visible(kGroup, a) && visible(kGroup, b) && visible(kGroup, q_id));
    CHECK_EQ_INT(S.del_calls, 0);
    CHECK_EQ_INT(g_pw_fails, 0);
    CHECK_EQ_INT(sent_total(kGroup), n);
}

static void test_pin()
{
    reset();
    say(kGroup, kOwner, "/system");
    const int64_t id = say(kGroup, kOwner, g_pin);
    CHECK(!visible(kGroup, id));
    CHECK(bot_msg(kGroup, "FortiGuard Monitor") != nullptr);
    CHECK_EQ_INT(sent_total(kOwner), 0);
}

static const char *const kVerHintText = "Для отримання інформації про вразливості надішліть версію прошивки";
static const char *const kWait = "⏳ Попередній запит ще виконується — зачекайте.";

static void test_version()
{
    reset();
    say(kGroup, kAnna, "FortiOS 6.0.12");
    dm(kOwner, "forticlient ems v7.4.3");
    say(kGroup, kAnonBot, "FortiNAC 7.4.4", 0, true);
    CHECK(g_ver == (std::vector<std::string>{std::string(kGroup) + ":FortiOS:0:6.0.12", std::string(kOwner) + ":FortiClient:8:7.4.3",
                                             std::string(kGroup) + ":FortiNAC-F:0:7.4.4"}));
    CHECK_EQ_INT(sent(kGroup, "🔎 Шукаю вразливості FortiOS 6.0.12…"), 1);
    CHECK_EQ_INT(sent(kOwner, "🔎 Шукаю вразливості FortiClient 7.4.3…"), 1);
    const int n = sent_total(kGroup);
    say(kGroup, kAnna, "оновили FortiOS 7.4.8");
    say(kGroup, kAnna, "FortiProxy 7.4.3");
    dm(kAnna, "FortiOS 6.0.12");
    CHECK_EQ_INT(sent_total(kGroup), n);
    CHECK_EQ_INT(sent_total(kAnna), 0);
    CHECK_EQ_INT(g_ver.size(), 3);
    g_ver_busy = true;
    say(kGroup, kAnna, "FortiOS 6.0.12");
    CHECK_EQ_INT(sent(kGroup, "⏳ Попередній запит ще виконується — зачекайте."), 1);
    g_ver_busy = false;
    tick(5);
    CHECK_EQ_INT(sent(kGroup, kVerHintText), 1);
    dm(kOwner, "/info");
    CHECK_EQ_INT(sent(kOwner, "🔎 Вразливості версії — напишіть продукт і версію, наприклад FortiOS 7.4.8"), 1);
}

// Пошук завершено: відповідь — у чергу, потім плата вільна (як ver_task)
static void ver_done(const char *chat, const char *text)
{
    TgSendOpts o;
    o.chat = chat;
    o.html = text;
    o.wait_ms = 1000;
    o.origin = kTgOrigVer;
    CHECK(telegram_send_ex(o));
    g_ver_busy = false;
}
// Запит виконується як звичайний: пошук, відповідь — і нічого зайвого
static void ver_plain(const char *chat, const char *who, const char *text)
{
    const size_t n = g_ver.size();
    const int total = sent_total(chat);
    say(chat, who, text);
    CHECK_EQ_INT(g_ver.size(), n + 1);
    g_ver_busy = true;
    tick(5);
    ver_done(chat, "ЗВИЧАЙНА");
    tick(20);
    CHECK_EQ_INT(sent_total(chat), total + 2);   // «Шукаю…» і відповідь
    CHECK_EQ_INT(s_ver_q.load(), 0);
}

static void test_version_repeat()
{
    // Пошук триває: п'ять запитів від двох людей про різні версії
    reset();
    say(kGroup, kAnna, "FortiSIEM 7.6.1");
    g_ver_busy = true;
    const char *who = kBohdan;
    for (const char *t : {"FortiSIEM 7.6.1", "FortiOS 7.4.8", "FortiSIEM 7.6.1", "FortiWeb 8.0.5", "FortiOS 7.4.8"}) {
        say(kGroup, who, t);
        who = who == kAnna ? kBohdan : kAnna;
        tick(1);
    }
    CHECK_EQ_INT(g_ver.size(), 1);
    CHECK_EQ_INT(sent(kGroup, "🔎 Шукаю"), 1);
    CHECK_EQ_INT(sent(kGroup, kWait), 1);
    tick(30);
    CHECK_EQ_INT(sent_total(kGroup), 2);   // доки пошук триває, підказки немає
    // Плата вільна, відповідь ще в черзі (пауза темпу групи): повтори не виконуються
    s_last_sent_ms[1] = mono_ms();
    ver_done(kGroup, "ВІДПОВІДЬ");
    say(kGroup, kAnna, "FortiSIEM 7.6.1");
    say(kGroup, kBohdan, "FortiOS 7.4.8");
    CHECK_EQ_INT(s_ver_q.load(), 1);
    CHECK_EQ_INT(sent_total(kGroup), 2);
    // Відповідь доставлено — підказка в черзі: запити ще пропускаються
    for (int i = 0; i < 10 && !sent(kGroup, "ВІДПОВІДЬ"); i++) {
        tick(1);
    }
    CHECK(sent(kGroup, "ВІДПОВІДЬ") == 1 && !sent(kGroup, kVerHintText) && s_ver_st[1] == kVerHint);
    say(kGroup, kAnna, "FortiSIEM 7.6.1");
    tick(10);
    CHECK_EQ_INT(g_ver.size(), 1);
    CHECK_EQ_INT(sent_total(kGroup), 4);
    CHECK(S.log.size() >= 2 && S.log.back().second.text == kVerHintText && S.log[S.log.size() - 2].second.text == "ВІДПОВІДЬ");
    CHECK_EQ_INT(sent_total(kOwner), 0);
    // Далі — як звичайний; підказка зникає через 30 хвилин, відповідь лишається
    ver_plain(kGroup, kBohdan, "FortiOS 7.4.8");
    g_timer_us += 1800LL * 1000000;
    tick(5);
    CHECK(!bot_msg(kGroup, kVerHintText) && !bot_msg(kGroup, kWait) && bot_msg(kGroup, "ВІДПОВІДЬ"));
}

// Повтор — лише коли пошук уже закінчився, а відповідь чекає в черзі
static void test_version_queued()
{
    reset();
    say(kGroup, kAnna, "FortiSIEM 7.6.1");
    ver_done(kGroup, "ВІДПОВІДЬ");
    for (int i = 0; i < 4; i++) {
        say(kGroup, kBohdan, "FortiSIEM 7.6.1");
    }
    tick(20);
    CHECK_EQ_INT(g_ver.size(), 1);
    CHECK_EQ_INT(sent(kGroup, kWait), 1);
    CHECK_EQ_INT(sent(kGroup, "ВІДПОВІДЬ"), 1);
    CHECK_EQ_INT(sent(kGroup, kVerHintText), 1);
    // Повторів не було — підказки немає
    reset();
    ver_plain(kGroup, kAnna, "FortiSIEM 7.6.1");
    ver_plain(kOwner, kOwner, "FortiSIEM 7.6.1");
    CHECK_EQ_INT(sent(kGroup, kVerHintText) + sent(kOwner, kVerHintText), 0);
}

// Група й чат власника — кожен зі своїм «зачекайте» і своєю підказкою: під час запиту і під час звіту
static void test_version_chats()
{
    for (bool report : {false, true}) {
        reset();
        if (!report) {
            say(kGroup, kAnna, "FortiSIEM 7.6.1");
        }
        g_ver_busy = true;   // запит групи або звіт
        for (int i = 0; i < 3; i++) {
            say(kGroup, kAnna, "FortiOS 7.4.8");
            dm(kOwner, "FortiOS 7.4.8");
            tick(2);
        }
        CHECK_EQ_INT(g_ver.size(), report ? 0 : 1);
        CHECK(sent(kGroup, kWait) == 1 && sent(kOwner, kWait) == 1);
        if (report) {
            g_ver_busy = false;
        } else {
            ver_done(kGroup, "ВІДПОВІДЬ");
        }
        tick(20);
        CHECK(sent(kGroup, kVerHintText) == 1 && sent(kOwner, kVerHintText) == 1);
        CHECK(s_ver_st[0] == kVerFree && s_ver_st[1] == kVerFree && s_ver_q == 0);
        ver_plain(kOwner, kOwner, "FortiOS 7.4.8");
        ver_plain(kGroup, kAnna, "FortiOS 7.4.8");
    }
    // Чекав лише власник — у групу підказка не йде
    reset();
    g_ver_busy = true;
    dm(kOwner, "FortiOS 7.4.8");
    g_ver_busy = false;
    tick(10);
    CHECK(sent(kOwner, kVerHintText) == 1 && sent_total(kGroup) == 0);
}

// Черга Telegram повна: лічильник повертається, запити не блокуються назавжди
static void test_version_queue_full()
{
    reset();
    g_ver_busy = true;
    say(kGroup, kAnna, "FortiOS 7.4.8");
    g_ver_busy = false;
    int n = 0;
    while (enqueue(nullptr, kTgOwner, "інше")) {
        n++;
    }
    TgSendOpts o;
    o.chat = kGroup;
    o.html = "ВІДПОВІДЬ";
    o.origin = kTgOrigVer;
    for (uint32_t wait : {0u, 1000u}) {
        o.wait_ms = wait;
        CHECK(!telegram_send_ex(o));
        CHECK_EQ_INT(s_ver_q.load(), 0);
    }
    ver_tick();   // підказку не поставлено — запити знову приймаються
    CHECK(n > 0 && s_ver_q == 0 && s_ver_st[1] == kVerFree);
    tick(3 * n);
    CHECK_EQ_INT(sent(kGroup, kVerHintText), 0);
    ver_plain(kGroup, kAnna, "FortiOS 7.4.8");
    // Відповідь остаточно не доставлено (бота вилучили) — теж не блокує: лічильник зменшує msg_done()
    TgMsg m = {};
    m.origin = kTgOrigVer;
    s_ver_q++;
    msg_done(m);
    CHECK_EQ_INT(s_ver_q.load(), 0);
}

// Повний звіт при 33 версіях: 70 частин у два чати — через 35 хв не лишилося жодної, видалення — не більше 5 за прохід
static void test_temp_many()
{
    reset();
    for (int i = 0; i < 70; i++) {
        TgSendOpts o;
        const std::string t = "частина " + std::to_string(i);
        o.html = t.c_str();
        o.temp = cfg::kTempMsgTtlSec;
        CHECK(telegram_send_ex(o));
        tick(4);   // темп групи
    }
    CHECK_EQ_INT(sent(kGroup, "частина"), 70);
    CHECK_EQ_INT(sent(kOwner, "частина"), 70);
    CHECK_EQ_INT(S.chats[kGroup].size() + S.chats[kOwner].size(), 140);
    CHECK_EQ_INT(g_nvs["tg_tmp"].size(), 140 * sizeof(TempMsg));
    // Перезапуск: перелік — з NVS
    s_temp_loaded = false;
    s_temp_n = 0;
    g_timer_us += 34LL * 60 * 1000000;
    S.del_calls = 0;
    tick();
    CHECK_EQ_INT(S.del_calls, cfg::kTempDelPerPass);
    tick(59);
    CHECK_EQ_INT(S.chats[kGroup].size() + S.chats[kOwner].size(), 0);
    CHECK_EQ_INT(s_temp_n, 0);
}

// ---------------------------------------------------------------------------
// Права бота в групі
// ---------------------------------------------------------------------------
static const char *const kNoAdmin = "⚠️ <b>Бот у групі не має прав адміністратора</b>";
static const char *const kNoDelete = "⚠️ <b>Бот у групі не має права видаляти повідомлення</b>";

// Права змінили: Telegram надсилає my_chat_member
static void set_member(const char *status, bool can_delete = true, bool can_send = true)
{
    S.status = status;
    S.can_delete = can_delete;
    S.can_send = can_send;
    const std::string js = "{\"result\":[{\"update_id\":" + std::to_string(g_update++) + ",\"my_chat_member\":{\"chat\":{\"id\":" +
                           kGroup + "},\"new_chat_member\":" + member_json() + "}}]}";
    process_updates(js.c_str(), false);
    tick(3);
}
// Запуск плати, коли бот у групі — status
static void start_as(const char *status, bool can_delete = true, bool can_send = true)
{
    reset();
    S.status = status;
    S.can_delete = can_delete;
    S.can_send = can_send;
    tick(3);
}
static void check_rights(int no_admin, int no_delete)
{
    CHECK_EQ_INT(sent(kOwner, kNoAdmin), no_admin);
    CHECK_EQ_INT(sent(kOwner, kNoDelete), no_delete);
    // Сповіщення — і власнику, і в групу
    CHECK_EQ_INT(sent(kGroup, kNoAdmin), no_admin);
    CHECK_EQ_INT(sent(kGroup, kNoDelete), no_delete);
}

// /system: блок Health, прошивка плати — останній рядок групи Other
static void test_system_health()
{
    reset();
    std::vector<char> b(cfg::kTgMsgSize);
    build_system(b.data(), b.size());
    CHECK(strstr(b.data(), "\n❤️ <b>Health:</b>\n✅ <b>Проблем не виявлено</b>\n\n<b>Other</b>\n✅ Документація\n"
                           "✅ Прошивка плати 1.3.0 · Актуальна прошивка\n\n") != nullptr);
}

static void test_rights()
{
    start_as("administrator");
    tick(600);
    CHECK_EQ_INT(S.member_calls, 1);
    CHECK_EQ_INT(sent_total(kOwner) + sent_total(kGroup), 0);

    start_as("member");
    tick(600);
    check_rights(1, 0);
    CHECK_EQ_INT(S.member_calls, 1);
    CHECK_EQ_INT(sent_total(kGroup), 1);
    set_member("administrator", false);
    check_rights(1, 1);
    set_member("administrator");
    set_member("administrator");   // змінили інше право
    check_rights(1, 1);
    set_member("administrator", false);
    check_rights(1, 2);
    set_member("member");
    check_rights(2, 2);
    CHECK_EQ_INT(S.member_calls, 1);   // далі — без запитів

    start_as("administrator", false);
    check_rights(0, 1);
}

static void test_rights_no_group()
{
    start_as("member");
    set_member("left");
    tick(5);
    check_rights(1, 0);
    set_member("member");
    check_rights(2, 0);
    set_member("kicked");
    check_rights(2, 0);
    start_as("restricted", true, false);
    check_rights(0, 0);
    start_as("restricted", true, true);
    check_rights(1, 0);
    // Групу не задано
    reset();
    S.status = "member";
    s_tg.group_id[0] = '\0';
    tick(600);
    CHECK_EQ_INT(S.member_calls, 0);
    CHECK_EQ_INT(sent_total(kOwner), 0);
    S.status = "administrator";   // reset() наступного тесту ще раз пройде цикл
    util_copy(s_tg.group_id, sizeof(s_tg.group_id), kGroup);
}

static void test_rights_errors()
{
    for (int fail : {-1, 429, 500}) {
        reset();
        S.status = "member";
        S.member_fail = fail;
        tick(3);
        const int n = S.member_calls;
        CHECK(n >= 1);
        tick(cfg::kTgProbeMs / 1000 - 10);
        CHECK_EQ_INT(S.member_calls, n);
        CHECK_EQ_INT(sent_total(kOwner), 0);
        S.member_fail = 0;
        tick(20);
        CHECK_EQ_INT(S.member_calls, n + 1);
        check_rights(1, 0);
    }
    for (int fail : {400, 403}) {
        reset();
        S.status = "member";
        S.member_fail = fail;
        tick(1000);
        CHECK_EQ_INT(S.member_calls, 1);
        CHECK_EQ_INT(sent_total(kOwner), 0);
        set_member("member");   // додали в групу
        check_rights(1, 0);
        CHECK_EQ_INT(S.member_calls, 1);
    }
    // Поки не пропущено старі оновлення або діє 429 — без запитів
    reset();
    s_offset_synced = false;
    tick(5);
    CHECK_EQ_INT(S.member_calls, 0);
    s_offset_synced = true;
    set_rate_limit(5);
    tick(3);
    CHECK_EQ_INT(S.member_calls, 0);
    tick(5);
    CHECK_EQ_INT(S.member_calls, 1);
}

static void test_rights_queue_and_settings()
{
    reset();
    S.status = "member";
    int n = 0;
    while (enqueue(nullptr, kTgOwner, "інше")) {
        n++;
    }
    rights_tick();   // черга повна
    CHECK(n > 0);
    CHECK_EQ_INT(S.member_calls, 1);
    CHECK(!s_rights_alerted);
    tick(3 * n);
    CHECK_EQ_INT(sent(kOwner, "інше"), n);
    check_rights(1, 0);
    // Змінили налаштування Telegram
    rights_reset();
    tick(5);
    CHECK_EQ_INT(S.member_calls, 2);
    check_rights(2, 0);
}

// Частина звіту: власнику і в групу
static void rep_part(const std::string &text, uint32_t ttl)
{
    TgSendOpts o;
    o.html = text.c_str();
    o.temp = ttl;
    CHECK(telegram_send_ex(o));
}
static void temp_reboot()
{
    s_temp_loaded = false;
    s_temp_n = 0;
}
static void skip(int64_t sec) { g_timer_us += sec * 1000000; }
static bool both(const char *sub) { return bot_msg(kOwner, sub) && bot_msg(kGroup, sub); }
static bool none(const char *sub) { return !bot_msg(kOwner, sub) && !bot_msg(kGroup, sub); }
static size_t chats_total() { return S.chats[kGroup].size() + S.chats[kOwner].size(); }

static void test_temp_ttl()
{
    for (int min : {5, 30, 90, 1440}) {
        for (bool rb : {false, true}) {
            reset();
            rep_part("звіт", min * 60);
            tick(5);
            CHECK(both("звіт"));
            skip(min * 30);
            tick();
            if (rb) {
                temp_reboot();
            }
            skip(min * 30 - 15);
            tick();
            CHECK(both("звіт"));
            tick(20);
            CHECK(none("звіт"));
            CHECK_EQ_INT(s_temp_n, 0);
        }
    }
    // Час змінили: надіслане раніше — за старим, нове — за новим
    reset();
    rep_part("старий", 3600);
    tick(5);
    rep_part("новий", 300);
    rep_part("третій", 7200);
    tick(10);
    skip(300);
    tick(2);
    CHECK(both("старий") && none("новий") && both("третій"));
    skip(3300);
    tick(2);
    CHECK(none("старий") && both("третій"));
}

static void test_temp_no_ntp()
{
    for (int min : {60, 1440}) {
        reset();
        g_synced = false;
        rep_part("звіт", min * 60);
        tick(5);
        skip(3600);
        tick();
        CHECK(both("звіт"));
        g_synced = true;
        tick(5);
        CHECK(both("звіт"));
        skip(min * 60 - 10);
        tick();
        CHECK(both("звіт"));
        tick(10);
        CHECK(none("звіт"));
    }
}

// Переповнення переліку: зайве видаляється одразу, а не забувається
static void test_temp_overflow()
{
    reset();
    for (int i = 0; i < 100; i++) {
        rep_part("частина " + std::to_string(i), 86400);
        tick(4);
        CHECK(chats_total() <= cfg::kTempMsgMax);
        CHECK(visible(kOwner, S.chats[kOwner].back().id) && both(("частина " + std::to_string(i)).c_str()));
    }
    CHECK_EQ_INT(chats_total(), cfg::kTempMsgMax);
    CHECK_EQ_INT(g_nvs["tg_tmp"].size(), cfg::kTempMsgMax * sizeof(TempMsg));
    temp_reboot();
    skip(86400);
    tick(60);
    CHECK_EQ_INT(chats_total(), 0);
    // Прохання пароля з коротким строком не зникає одразу, хоч і настає першим
    for (int i = 0; i < 80; i++) {
        rep_part("частина " + std::to_string(i), 86400);
        tick(4);
    }
    dm(kOwner, "/report");
    CHECK(bot_msg(kOwner, kAsk) != nullptr);
    // Видалити не вдається (збій Telegram): у запасі, видаляється, коли Telegram відповідає
    reset();
    for (int i = 0; i < 80; i++) {
        rep_part("частина " + std::to_string(i), 86400);
        tick(4);
    }
    S.del_fail = 500;
    for (int i = 80; i < 85; i++) {
        rep_part("частина " + std::to_string(i), 86400);
        tick(4);
    }
    CHECK_EQ_INT(chats_total(), 170);
    CHECK_EQ_INT(s_temp_n, 170);
    CHECK_EQ_INT(g_nvs["tg_tmp"].size(), cfg::kTempMsgMax * sizeof(TempMsg));
    TempMsg last;   // у NVS — найновіші: зі 170 записів бракує лише тих, що чекають видалення
    memcpy(&last, g_nvs["tg_tmp"].data() + (cfg::kTempMsgMax - 1) * sizeof(TempMsg), sizeof(last));
    CHECK_EQ_INT(last.msg_id, S.log.back().second.id);
    S.del_fail = 0;
    skip(cfg::kTgDelPauseMs / 1000 + 60);
    tick(10);
    CHECK_EQ_INT(chats_total(), 160);
    CHECK(S.chats[kOwner].front().text == "частина 5" && S.chats[kGroup].front().text == "частина 5" && both("частина 84"));
    S.del_fail = 500;   // і запас скінчився — без виходу за межі
    for (int i = 0; i < 20; i++) {
        rep_part("ще " + std::to_string(i), 86400);
        tick(4);
    }
    CHECK(s_temp_n <= cfg::kTempMsgMax + cfg::kTempMsgSpare);
    S.del_fail = 0;
    // Без NTP: зайве чекає в запасі або видаляється, решта — за строком
    reset();
    g_synced = false;
    for (int i = 0; i < 90; i++) {
        rep_part("частина " + std::to_string(i), 86400);
        tick(4);
    }
    CHECK_EQ_INT(chats_total(), 160);
    g_synced = true;
    tick(5);
    CHECK_EQ_INT(chats_total(), 160);
}

// Прохання пароля і кнопки /report — 30 хвилин за будь-якого часу звіту; 0 — звіт лишається
static void test_temp_report_off()
{
    for (uint32_t ttl : {86400u, 0u}) {
        reset();
        rep_part("давній", 3600);
        tick(5);
        dm(kOwner, "/report");
        const SrvMsg *q = bot_msg(kOwner, kAsk);
        CHECK(q != nullptr);
        dm(kOwner, kPw, q ? q->id : 0);
        say(kGroup, kAnna, "/report");
        CHECK(bot_msg(kOwner, kMenu) && bot_msg(kGroup, kAsk));
        rep_part("звіт", ttl);
        tick(5);
        CHECK(telegram_send_chat(kOwner, "відповідь на версію"));
        tick(5);
        skip(1740);
        tick(2);
        CHECK(bot_msg(kOwner, kMenu) && bot_msg(kGroup, kAsk));
        skip(60);
        tick(5);
        CHECK(!bot_msg(kOwner, kMenu) && !bot_msg(kGroup, kAsk));
        CHECK(both("звіт") && both("давній") && bot_msg(kOwner, "відповідь на версію"));
        skip(1800);
        tick(5);
        CHECK(both("звіт") && none("давній"));
        temp_reboot();
        skip(3 * 86400);
        tick(5);
        CHECK(ttl ? none("звіт") : both("звіт"));
        CHECK(bot_msg(kOwner, "відповідь на версію") != nullptr);
        // Знову ввімкнули: новий зникає, старий лишається
        rep_part("наступний", 300);
        tick(5);
        skip(300);
        tick(5);
        CHECK(none("наступний") && (ttl || both("звіт")));
    }
}

int main()
{
    g_nvs["tg_token"] = std::string("123456789:TEST-token") + '\0';
    g_nvs["tg_chat"] = std::string(kOwner) + '\0';
    g_nvs["tg_group"] = std::string(kGroup) + '\0';
    telegram_init();
    telegram_get_settings(&s_tg);
    const struct {
        const char *name;
        void (*fn)();
    } tests[] = {
        {"/report у групі", test_group_report},
        {"/report у чаті власника", test_owner_report},
        {"невірний пароль звіту; блокування", test_wrong_password},
        {"пароль звіту після 2 хв", test_expired},
        {"решта повідомлень під час очікування пароля", test_other_messages},
        {"PIN-код у групі", test_pin},
        {"/system: Health", test_system_health},
        {"права бота: є, забрали, повернули", test_rights},
        {"права бота: не в групі, не може писати, групу не задано", test_rights_no_group},
        {"права бота: збій запиту", test_rights_errors},
        {"права бота: черга повна, нові налаштування", test_rights_queue_and_settings},
        {"«продукт версія» у чаті", test_version},
        {"запит версії: повтори, поки бот шукає", test_version_repeat},
        {"запит версії: повтори, поки відповідь у черзі", test_version_queued},
        {"запит версії: група й чат власника, звіт", test_version_chats},
        {"запит версії: черга Telegram повна", test_version_queue_full},
        {"тимчасові повідомлення довгого звіту", test_temp_many},
        {"автоочищення: строки, перезапуск, зміна часу", test_temp_ttl},
        {"автоочищення: без NTP", test_temp_no_ntp},
        {"автоочищення: перелік повний, збій видалення", test_temp_overflow},
        {"автоочищення: вимкнено; прохання пароля — 30 хв", test_temp_report_off},
    };
    for (const auto &t : tests) {
        const int before = g_fail;
        t.fn();
        printf("%s %s\n", g_fail == before ? "[ок]     " : "[ПОМИЛКА]", t.name);
    }
    printf("telegram: перевірок: %d, помилок: %d\n", g_pass + g_fail, g_fail);
    return g_fail ? 1 : 0;
}
