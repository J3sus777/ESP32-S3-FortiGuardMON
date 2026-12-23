// Host-тести бота (main/telegram.cpp): пароль звіту лише в чаті з ботом, стеження за ним у групі, надійне видалення.
// Прошивковий код збирається без змін, ESP-IDF — заглушки (stub/), замість мережі — імітація сервера Telegram: чати,
// права бота, хто вже відкривав бота, відповіді 400 / 403 / 429 / обрив. Запуск — test/host/run.sh або run.ps1
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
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
bool time_is_synced() { return true; }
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
void health_summary_text(char *buf, size_t size) { util_copy(buf, size, ""); }
bool web_server_enabled() { return true; }
bool web_server_set_enabled(bool) { return true; }
bool ota_start(bool, const char *) { return true; }
void ota_version_text(char *buf, size_t size) { util_copy(buf, size, "1.3.0"); }
void ota_status_line(char *buf, size_t size) { util_copy(buf, size, ""); }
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
bool psirt_test_burst(int) { return true; }
int psirt_test_forget(int) { return 0; }
int psirt_test_rev(int) { return 0; }
void report_filter_text(char *buf, size_t size) { util_copy(buf, size, "RF"); }
void report_status_text(char *buf, size_t size, bool) { util_copy(buf, size, "МЕНЮ ЗВІТУ"); }

static std::vector<std::string> g_rep;   // замовлені звіти: "чат:вид"
RepReq report_request(const char *chat, RepKind kind)
{
    g_rep.push_back(std::string(chat) + (kind == kRepFull ? ":full" : kind == kRepLow ? ":low" : ":high"));
    return kRepReqOk;
}

// Паролі: лічильник спроб — як у auth.cpp
static const char *const kPw = "Qwerty123";
static std::string g_pw = kPw;
static std::string g_pin = "2468";
static int g_pw_fails = 0;
static bool g_pw_locked = false;
static int g_guard_checks = 0;   // скільки разів рахувався б PBKDF2 для стеження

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
bool auth_is_reppw(const char *text, bool *hashed)
{
    *hashed = strlen(text) >= cfg::kRepPwMinLen;
    g_guard_checks += *hashed;
    return *hashed && g_pw == text;
}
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
static const char *const kStranger = "3003";
static const char *const kGroup = "-1005550001";
static const char *const kAnonBot = "1087968824";   // from.id повідомлень від імені групи

struct SrvMsg {
    int64_t id;
    std::string from;   // "bot" — від бота
    std::string text;
    std::string url;    // кнопка-посилання
    std::vector<std::string> data;   // callback_data кнопок
    bool force_reply;
};
struct Srv {
    std::map<std::string, std::vector<SrvMsg>> chats;    // видимі повідомлення
    std::vector<std::pair<std::string, SrvMsg>> log;     // усе, що надсилав бот
    std::set<std::string> started;                       // хто відкривав бота
    int64_t next_id = 100;
    bool can_delete = true;                              // право видаляти в групі
    std::vector<int> del_fail;                           // відповіді на наступні deleteMessage: -1 — обрив, 429, 500
    bool net_down = false;
    int del_calls = 0;
    bool getme_ok = true;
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

static std::string err_json(int code, const std::string &desc, const std::string &extra = "")
{
    return "{\"ok\":false,\"error_code\":" + std::to_string(code) + ",\"description\":\"" + desc + "\"" + extra + "}";
}
static std::string id_of(cJSON *o)
{
    return cJSON_IsNumber(o) ? std::to_string(static_cast<long long>(o->valuedouble)) : cJSON_IsString(o) ? o->valuestring : "";
}

static int serve(const std::string &method, const std::string &body, std::string &out)
{
    cJSON *j = cJSON_Parse(body.c_str());
    const std::string chat = id_of(cJSON_GetObjectItem(j, "chat_id"));
    int st = 200;
    out = "{\"ok\":true,\"result\":true}";
    if (method == "getMe") {
        st = S.getme_ok ? 200 : 500;
        out = S.getme_ok ? "{\"ok\":true,\"result\":{\"id\":1,\"username\":\"FgTestBot\"}}" : err_json(500, "oops");
    } else if (method == "sendMessage") {
        if (chat[0] != '-' && !S.started.count(chat)) {
            st = 403;
            out = err_json(403, "Forbidden: bot can't initiate conversation with a user");
        } else {
            SrvMsg m = {S.next_id++, "bot", cJSON_GetObjectItem(j, "text")->valuestring, "", {}, false};
            cJSON *rm = cJSON_GetObjectItem(j, "reply_markup");
            m.force_reply = cJSON_IsTrue(cJSON_GetObjectItem(rm, "force_reply"));
            cJSON *row, *b;
            cJSON_ArrayForEach(row, cJSON_GetObjectItem(rm, "inline_keyboard"))
            {
                cJSON_ArrayForEach(b, row)
                {
                    if (cJSON *u = cJSON_GetObjectItem(b, "url")) {
                        m.url = u->valuestring;
                    }
                    if (cJSON *d = cJSON_GetObjectItem(b, "callback_data")) {
                        m.data.push_back(d->valuestring);
                    }
                }
            }
            S.chats[chat].push_back(m);
            S.log.push_back({chat, m});
            out = "{\"ok\":true,\"result\":{\"message_id\":" + std::to_string(m.id) + ",\"chat\":{\"id\":" + chat + "}}}";
        }
    } else if (method == "deleteMessage") {
        S.del_calls++;
        int fail = 0;
        if (!S.del_fail.empty()) {
            fail = S.del_fail.front();
            S.del_fail.erase(S.del_fail.begin());
        }
        const int64_t id = static_cast<int64_t>(cJSON_GetObjectItem(j, "message_id")->valuedouble);
        std::vector<SrvMsg> &v = S.chats[chat];
        auto it = std::find_if(v.begin(), v.end(), [&](const SrvMsg &m) { return m.id == id; });
        if (fail == 429) {
            st = 429;
            out = err_json(429, "Too Many Requests: retry after 7", ",\"parameters\":{\"retry_after\":7}");
        } else if (fail) {
            st = fail;
            out = fail > 0 ? err_json(fail, "Internal Server Error") : "";
        } else if (it == v.end()) {
            st = 400;
            out = err_json(400, "Bad Request: message to delete not found");
        } else if (chat[0] == '-' && it->from != "bot" && !S.can_delete) {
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
    if (S.net_down) {
        return ESP_FAIL;
    }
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
// Цикл задачі telegram без getUpdates: доставка з черги і видалення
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
        fast_tick();
        temp_tick();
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
    S.chats[chat].push_back({id, from, text, "", {}, false});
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
static bool pw_visible(const std::string &chat)
{
    for (const SrvMsg &m : S.chats[chat]) {
        if (m.text.find(g_pw) != std::string::npos) {
            return true;
        }
    }
    return false;
}

static const char *const kAsk = "Введіть пароль звіту";
static const char *const kLink = "Введіть його в чаті з ботом";
static const char *const kMenu = "МЕНЮ ЗВІТУ";

static void reset()
{
    tick();
    S = Srv();
    S.started = {kOwner, kAnna, kBohdan};
    g_timer_us += 3600LL * 1000000;   // паузи й хвилинні межі попереднього тесту минули
    memset(s_rpend, 0, sizeof(s_rpend));
    memset(s_rsess, 0, sizeof(s_rsess));
    memset(s_fast, 0, sizeof(s_fast));
    s_pend = {};
    s_temp_n = 0;
    g_rep.clear();
    g_pw = kPw;
    g_pw_fails = 0;
    g_pw_locked = false;
    g_guard_checks = 0;
    util_copy(s_bot_name, sizeof(s_bot_name), "FgTestBot");
}

// ---------------------------------------------------------------------------
// Запит пароля
// ---------------------------------------------------------------------------
static void test_group_report()
{
    reset();
    const int64_t cmd = say(kGroup, kAnna, "/report");
    const SrvMsg *l = bot_msg(kGroup, kLink);
    CHECK(l && l->url == "https://t.me/FgTestBot" && !l->force_reply);
    CHECK_EQ_INT(sent(kGroup, kAsk), 0);
    const SrvMsg *q = bot_msg(kAnna, kAsk);
    CHECK(q && q->force_reply);
    CHECK(cmd > 0);
    const int64_t q_id = q ? q->id : 0;
    const int64_t pw = dm(kAnna, kPw, q_id);
    CHECK(!visible(kAnna, pw) && !visible(kAnna, q_id));
    CHECK(!bot_msg(kGroup, kLink));
    const SrvMsg *m = bot_msg(kGroup, kMenu);
    CHECK(m && m->data == (std::vector<std::string>{"r:f", "r:h", "r:l"}));
    const SrvMsg *ok = bot_msg(kAnna, "✅ Пароль прийнято");
    CHECK(ok && m && ok->url == "https://t.me/c/5550001/" + std::to_string(m->id));
    const int64_t menu = m ? m->id : 0;
    // Кнопки — тому, хто ввів пароль; решті — спливаюче вікно
    press(kGroup, kBohdan, "r:h", menu);
    CHECK_EQ_INT(g_rep.size(), 0);
    press(kGroup, kAnna, "r:h", menu);
    press(kGroup, kAnna, "r:f", menu);
    CHECK(g_rep == (std::vector<std::string>{std::string(kGroup) + ":high", std::string(kGroup) + ":full"}));
    CHECK_EQ_INT(sent(kGroup, "⏳ Формую звіт вразливостей…"), 1);
    CHECK_EQ_INT(sent(kGroup, "⏳ Формую повний звіт вразливостей…"), 1);
    // Сесія діє: /report — одразу меню; через 10 хв — знову пароль
    say(kGroup, kAnna, "/report");
    CHECK_EQ_INT(sent(kGroup, kMenu), 2);
    g_timer_us += 11LL * 60 * 1000000;
    say(kGroup, kAnna, "/report");
    CHECK_EQ_INT(sent(kGroup, kMenu), 2);
    CHECK(bot_msg(kGroup, kLink) != nullptr);
}

static std::string start_param(const SrvMsg *l)
{
    const std::string pre = "https://t.me/FgTestBot?start=";
    return l && l->url.compare(0, pre.size(), pre) == 0 ? l->url.substr(pre.size()) : "";
}

static void test_deep_link()
{
    reset();
    S.started.erase(kAnna);
    say(kGroup, kAnna, "/report");
    const std::string code = start_param(bot_msg(kGroup, kLink));
    CHECK(code.size() == 9 && code[0] == 'r');
    S.started.insert(kAnna);
    dm(kAnna, "/start " + code);
    CHECK_EQ_INT(sent(kAnna, kAsk), 1);
    dm(kAnna, "/start " + code);   // посилання одноразове
    CHECK_EQ_INT(sent(kAnna, kAsk), 1);
    CHECK_EQ_INT(g_pw_fails, 0);
    dm(kAnna, kPw);   // і не «відповіддю»
    CHECK(bot_msg(kGroup, kMenu) != nullptr);
    CHECK(!bot_msg(kGroup, kLink) && !pw_visible(kAnna));
}

static void test_anonymous()
{
    reset();
    say(kGroup, kAnonBot, "/report", 0, true);
    const std::string code = start_param(bot_msg(kGroup, kLink));
    CHECK_EQ_INT(code.size(), 9);
    dm(kBohdan, "/start " + code);
    dm(kBohdan, kPw);
    const SrvMsg *m = bot_msg(kGroup, kMenu);
    CHECK(m != nullptr);
    const int64_t menu = m ? m->id : 0;
    press(kGroup, kAnna, "r:l", menu);
    CHECK_EQ_INT(g_rep.size(), 0);
    press(kGroup, kBohdan, "r:l", menu);
    CHECK_EQ_INT(g_rep.size(), 1);
}

static void test_owner()
{
    reset();
    // У чаті з ботом
    dm(kOwner, "/report");
    const SrvMsg *q = bot_msg(kOwner, kAsk);
    CHECK(q && q->force_reply);
    dm(kOwner, "привіт");   // інший текст — не спроба
    CHECK_EQ_INT(g_pw_fails, 0);
    dm(kOwner, kPw);        // не «відповіддю», але збігається
    CHECK(bot_msg(kOwner, kMenu) && !pw_visible(kOwner));
    CHECK_EQ_INT(sent(kOwner, "🧹"), 0);
    CHECK_EQ_INT(sent(kOwner, "✅ Пароль прийнято"), 0);
    CHECK_EQ_INT(sent_total(kGroup), 0);
    // У групі
    reset();
    say(kGroup, kOwner, "/report");
    q = bot_msg(kOwner, kAsk);
    CHECK(q != nullptr);
    dm(kOwner, "wrong", q ? q->id : 0);
    CHECK_EQ_INT(g_pw_fails, 1);
    q = bot_msg(kOwner, kAsk);
    dm(kOwner, kPw, q ? q->id : 0);
    CHECK(bot_msg(kGroup, kMenu) && !bot_msg(kOwner, kMenu));
}

static void test_wrong_then_right()
{
    reset();
    say(kGroup, kAnna, "/report");
    const int64_t q1 = bot_msg(kAnna, kAsk)->id;
    const int64_t w = dm(kAnna, "nopass", q1);
    CHECK(!visible(kAnna, w) && !visible(kAnna, q1));
    const SrvMsg *q = bot_msg(kAnna, kAsk);
    CHECK(q && q->force_reply && q->text.find("Залишилось спроб: 4.") != std::string::npos);
    g_timer_us += 100LL * 1000000;   // 2 хв — від появи нового запиту
    dm(kAnna, "nopass2");
    g_timer_us += 100LL * 1000000;
    const int64_t r = dm(kAnna, kPw);
    CHECK(!visible(kAnna, r) && bot_msg(kGroup, kMenu) && !bot_msg(kAnna, kAsk));
    // П'ять невірних — блокування
    reset();
    say(kGroup, kAnna, "/report");
    for (int i = 0; i < 5; i++) {
        dm(kAnna, "nopass");
    }
    tick(10);
    CHECK_EQ_INT(sent(kAnna, "🔒 Звіт тимчасово заблоковано через невірні паролі."), 1);
    CHECK_EQ_INT(sent(kOwner, "Захист звіту"), 1);
    CHECK(!bot_msg(kGroup, kLink));
    const int n = sent_total(kAnna);
    dm(kAnna, "ще щось");
    CHECK_EQ_INT(sent_total(kAnna), n);
}

static void test_two_people()
{
    reset();
    say(kGroup, kAnna, "/report");
    say(kGroup, kBohdan, "/reportlowcve");
    dm(kAnna, kPw);
    CHECK_EQ_INT(sent(kGroup, kMenu), 1);
    CHECK_EQ_INT(g_rep.size(), 0);
    dm(kBohdan, kPw);
    CHECK(g_rep == std::vector<std::string>{std::string(kGroup) + ":low"});
    CHECK(!bot_msg(kGroup, kLink));
    // Новий /report тієї самої людини замінює попередній
    reset();
    say(kGroup, kAnna, "/report");
    const int64_t old = bot_msg(kGroup, kLink)->id;
    say(kGroup, kAnna, "/report");
    CHECK(!visible(kGroup, old) && bot_msg(kGroup, kLink));
    // П'ятий — замість найстарішого
    reset();
    for (int i = 0; i < 5; i++) {
        const std::string u = std::to_string(5000 + i);
        S.started.insert(u);
        g_timer_us += 1000000;
        say(kGroup, u, "/report");
    }
    dm("5000", kPw);
    CHECK_EQ_INT(sent(kGroup, kMenu), 0);
    dm("5004", kPw);
    dm("5001", kPw);
    CHECK_EQ_INT(sent(kGroup, kMenu), 2);
}

static void test_expired()
{
    reset();
    say(kGroup, kAnna, "/report");
    g_timer_us += 130LL * 1000000;
    const int64_t p = dm(kAnna, kPw);
    CHECK(!visible(kAnna, p));
    CHECK_EQ_INT(sent(kAnna, "⌛ Час на введення пароля звіту вийшов"), 1);
    CHECK_EQ_INT(sent(kGroup, kMenu), 0);
    dm(kAnna, "ой");
    CHECK_EQ_INT(sent(kAnna, "⌛"), 1);
    // Прострочене посилання
    reset();
    S.started.erase(kAnna);
    say(kGroup, kAnna, "/report");
    const std::string code = start_param(bot_msg(kGroup, kLink));
    S.started.insert(kAnna);
    g_timer_us += 130LL * 1000000;
    dm(kAnna, "/start " + code);
    CHECK_EQ_INT(sent(kAnna, "⌛"), 1);
    CHECK_EQ_INT(sent(kAnna, kAsk), 0);
}

static void test_private_rules()
{
    reset();
    // /start, поки бот чекає на пароль, — не спроба; команди в чужому чаті — без відповіді
    say(kGroup, kAnna, "/report");
    const int n = sent_total(kAnna);
    dm(kAnna, "/start");
    dm(kAnna, "/cve");
    CHECK_EQ_INT(sent_total(kAnna), n);
    CHECK_EQ_INT(g_pw_fails, 0);
    // Пароль із «/» на початку — спроба, лише якщо збігається
    g_pw = "/secret1";
    dm(kAnna, "/secret1");
    CHECK(bot_msg(kGroup, kMenu) != nullptr);
    // Незнайома людина
    reset();
    S.started.insert(kStranger);
    dm(kStranger, "/report");
    dm(kStranger, kPw);
    dm(kStranger, "/start r00000000");
    dm(kStranger, "/start r");
    dm(kStranger, "FortiOS 6.0.12");
    CHECK_EQ_INT(sent_total(kStranger), 0);
    CHECK_EQ_INT(S.del_calls, 0);
}

static void test_no_bot_name()
{
    reset();
    s_bot_name[0] = '\0';
    S.getme_ok = false;
    say(kGroup, kAnna, "/report");
    const SrvMsg *l = bot_msg(kGroup, kLink);
    CHECK(l && l->url.empty());
    CHECK(bot_msg(kAnna, kAsk) != nullptr);
    S.getme_ok = true;
    say(kGroup, kAnna, "/report");
    l = bot_msg(kGroup, kLink);
    CHECK(l && l->url == "https://t.me/FgTestBot");
}

// ---------------------------------------------------------------------------
// Стеження за паролем і видалення
// ---------------------------------------------------------------------------
static const char *const kGroupNote = "⚠️ Повідомлення з паролем звіту видалено";

static void test_leak()
{
    for (const char *t : {"Qwerty123", "  Qwerty123 \n", "пароль: Qwerty123", "ось пароль: Qwerty123", "/report Qwerty123"}) {
        reset();
        const int64_t id = say(kGroup, kAnna, t);
        tick(10);
        CHECK(!visible(kGroup, id));
        CHECK_EQ_INT(sent(kGroup, kGroupNote), 1);
        CHECK_EQ_INT(sent(kOwner, "повідомлення видалено, але"), 1);
        CHECK_EQ_INT(sent(kGroup, kMenu) + sent(kGroup, kLink), 0);
        CHECK_EQ_INT(g_rep.size(), 0);
        CHECK_EQ_INT(g_pw_fails, 0);
    }
    // Чотири слова, інший текст — ні
    reset();
    const int64_t a = say(kGroup, kAnna, "це не той пароль Qwerty123x");
    tick(5);
    CHECK(visible(kGroup, a));
    CHECK_EQ_INT(sent_total(kGroup) + sent_total(kOwner), 0);
    // Бот чекає на пароль в особистому чаті, а його написали в групу
    reset();
    say(kGroup, kAnna, "/report");
    const int64_t b = say(kGroup, kAnna, kPw);
    CHECK(!visible(kGroup, b));
    CHECK_EQ_INT(sent(kGroup, kMenu), 0);
    dm(kAnna, kPw);
    CHECK_EQ_INT(sent(kGroup, kMenu), 1);
    // У чаті власника, коли бот не чекає
    reset();
    const int64_t c = dm(kOwner, kPw);
    CHECK(!visible(kOwner, c));
    CHECK_EQ_INT(sent(kOwner, "🧹 Повідомлення з паролем звіту видалено."), 1);
    CHECK_EQ_INT(sent(kOwner, kMenu), 0);
}

static void test_leak_retry()
{
    for (int fail : {-1, 500, 429}) {
        reset();
        S.del_fail = {fail, fail == -1 ? -1 : 0};   // обрив — ще й друга спроба в тому самому http_call
        if (fail != -1) {
            S.del_fail = {fail};
        }
        const int64_t id = say(kGroup, kAnna, kPw);
        CHECK(visible(kGroup, id));
        tick(3);
        CHECK_EQ_INT(sent_total(kGroup), 0);   // поки пароль видно — в групі мовчки
        tick(10);
        CHECK(!visible(kGroup, id));
        CHECK_EQ_INT(sent(kOwner, "буде видалено, щойно Telegram відповість"), 1);
        CHECK_EQ_INT(sent(kGroup, kGroupNote), 1);
        CHECK_EQ_INT(s_temp_n, 1);   // лишилося саме попередження
    }
    // Довший збій і перезапуск: повідомлення — в NVS
    reset();
    S.del_fail = {500};
    const int64_t id = say(kGroup, kAnna, kPw);
    memset(s_fast, 0, sizeof(s_fast));
    s_temp_loaded = false;
    s_temp_n = 0;
    tick(1);
    CHECK(!visible(kGroup, id));
}

static void test_leak_refused()
{
    reset();
    S.can_delete = false;
    const int64_t id = say(kGroup, kAnna, kPw);
    tick(20);
    CHECK(visible(kGroup, id));
    CHECK_EQ_INT(sent(kOwner, "Пароль звіту лишився в груповому чаті"), 1);
    CHECK_EQ_INT(sent_total(kOwner), 1);
    CHECK_EQ_INT(sent_total(kGroup), 0);
    // Спершу збій, потім відмова
    reset();
    S.can_delete = false;
    S.del_fail = {500};
    say(kGroup, kAnna, kPw);
    tick(20);
    CHECK_EQ_INT(sent(kOwner, "буде видалено"), 1);
    CHECK_EQ_INT(sent(kOwner, "лишився"), 1);
    CHECK_EQ_INT(sent_total(kGroup), 0);
}

static void test_pin()
{
    reset();
    g_pw = g_pin;
    say(kGroup, kOwner, "/system");
    S.del_fail = {500};
    const int64_t id = say(kGroup, kOwner, g_pin);
    CHECK(bot_msg(kGroup, "FortiGuard Monitor") != nullptr);
    tick(10);
    CHECK(!visible(kGroup, id));   // і PIN-код — з повтором
    CHECK_EQ_INT(sent_total(kOwner), 0);
    CHECK_EQ_INT(sent(kGroup, kGroupNote), 0);
}

static void test_guard_limit()
{
    reset();
    for (int i = 0; i < 200; i++) {
        say(kGroup, kAnna, "слово" + std::to_string(i) + " word" + std::to_string(i));
        g_timer_us += 250 * 1000;
    }
    CHECK(g_guard_checks <= cfg::kRepPwGuardPerMin);
    CHECK_EQ_INT(g_pw_fails, 0);
    CHECK_EQ_INT(sent_total(kGroup), 0);
    g_timer_us += 61LL * 1000000;
    const int64_t id = say(kGroup, kAnna, kPw);
    CHECK(!visible(kGroup, id));
}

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
    dm(kOwner, "/info");
    CHECK_EQ_INT(sent(kOwner, "🔎 Вразливості версії — напишіть продукт і версію, наприклад FortiOS 7.4.8"), 1);
}

// Повний звіт при 33 версіях: 70 частин у два чати — через 35 хв не лишилося жодної, видалення — не більше 5 за прохід
static void test_temp_many()
{
    reset();
    for (int i = 0; i < 70; i++) {
        TgSendOpts o;
        const std::string t = "частина " + std::to_string(i);
        o.html = t.c_str();
        o.temp = true;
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

int main()
{
    g_nvs["tg_token"] = std::string("T\0", 2);
    g_nvs["tg_chat"] = std::string(kOwner) + '\0';
    g_nvs["tg_group"] = std::string(kGroup) + '\0';
    telegram_init();
    telegram_get_settings(&s_tg);
    const struct {
        const char *name;
        void (*fn)();
    } tests[] = {
        {"/report у групі: пароль — в особистому чаті", test_group_report},
        {"/report у групі: бота ще не відкривали", test_deep_link},
        {"/report від імені групи", test_anonymous},
        {"/report власника: в групі і в чаті з ботом", test_owner},
        {"невірний пароль, потім правильний; блокування", test_wrong_then_right},
        {"кілька людей одночасно", test_two_people},
        {"пароль і посилання після 2 хв", test_expired},
        {"особисті чати: /start, незнайомі", test_private_rules},
        {"ім'я бота невідоме", test_no_bot_name},
        {"пароль у групі й у чаті власника", test_leak},
        {"видалення пароля: збій мережі, 5xx, 429, перезапуск", test_leak_retry},
        {"видалення пароля: Telegram відмовив", test_leak_refused},
        {"PIN-код збігається з паролем звіту", test_pin},
        {"«продукт версія» у чаті", test_version},
        {"тимчасові повідомлення довгого звіту", test_temp_many},
        {"стеження: не більше 20 перевірок на хвилину", test_guard_limit},
    };
    for (const auto &t : tests) {
        const int before = g_fail;
        t.fn();
        printf("%s %s\n", g_fail == before ? "[ок]     " : "[ПОМИЛКА]", t.name);
    }
    printf("telegram: перевірок: %d, помилок: %d\n", g_pass + g_fail, g_fail);
    return g_fail ? 1 : 0;
}
