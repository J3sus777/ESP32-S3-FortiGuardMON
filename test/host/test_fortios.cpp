// Host-тести релізів (main/fortios.cpp): стрічка прошивок, повторні випуски, Product Lifecycle, сторінки docs.
// Прошивковий код збирається без змін, ESP-IDF — заглушки (stub/), мережа, NVS, Telegram і час — у пам'яті цього файлу.
// fortios_start() не викликати: xTaskCreate() у заглушці виконує задачу одразу, а fortios_task() — нескінченний цикл
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <string>
#include <vector>

static int64_t g_now = 0;
static time_t test_time(time_t *) { return static_cast<time_t>(g_now); }
#define time(p) test_time(p)
#include "../../main/fortios.cpp"
#undef time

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

#define CHECK_EQ_STR(a, b)                                                                                             \
    do {                                                                                                               \
        std::string sa_(a), sb_(b);                                                                                    \
        if (sa_ == sb_) {                                                                                              \
            g_pass++;                                                                                                  \
        } else {                                                                                                       \
            g_fail++;                                                                                                  \
            printf("  ПОМИЛКА %s:%d: %s\n    є:  «%s»\n    має: «%s»\n", __FILE__, __LINE__, #a, sa_.c_str(),          \
                   sb_.c_str());                                                                                       \
        }                                                                                                              \
    } while (0)

// ---------------------------------------------------------------------------
// Заглушки модулів прошивки
// ---------------------------------------------------------------------------
int64_t g_timer_us = 3600LL * 1000000;
std::atomic<bool> g_have_ip{true};
static std::map<std::string, std::string> g_nvs;
static std::map<std::string, std::string> g_web;   // адреса -> тіло відповіді; немає — 404
static size_t g_chunk = 1000;
static ReportSettings g_rep;                       // версії обладнання
static bool g_tg_on = true;

struct Msg {
    std::string text;
    uint8_t origin;
    uint8_t targets;
    std::vector<uint32_t> refs;
};
static std::vector<Msg> g_tg;
static std::map<int, TgDoneCb> g_tg_cb;
static bool g_tg_full = false;      // черга повна
static bool g_tg_later = false;     // колбек — не одразу, а в tg_deliver()
static size_t g_tg_done = 0;

static void tg_deliver()
{
    for (; g_tg_done < g_tg.size(); g_tg_done++) {
        const Msg m = g_tg[g_tg_done];
        if (g_tg_cb.count(m.origin)) {
            g_tg_cb[m.origin](m.origin, m.refs.data(), m.refs.size(), true);
        }
    }
}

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
esp_err_t storage_get_i64(const char *key, int64_t *v)
{
    size_t n = sizeof(*v);
    return storage_get_blob(key, v, &n);
}
esp_err_t storage_set_i64(const char *key, int64_t v) { return storage_set_blob(key, &v, sizeof(v)); }
esp_err_t storage_get_str(const char *key, char *buf, size_t size)
{
    auto it = g_nvs.find(key);
    if (it == g_nvs.end()) {
        return ESP_ERR_NVS_NOT_FOUND;
    }
    util_copy(buf, size, it->second.c_str());
    return ESP_OK;
}
esp_err_t storage_set_str(const char *key, const char *v)
{
    g_nvs[key] = v;
    return ESP_OK;
}
esp_err_t storage_erase(const char *key)
{
    g_nvs.erase(key);
    return ESP_OK;
}

int https_get(const char *url, HttpsChunkCb cb, void *ctx, char *err, size_t err_size)
{
    auto it = g_web.find(url);
    if (it == g_web.end()) {
        if (err) {
            snprintf(err, err_size, "немає");
        }
        return 404;
    }
    const std::string body = it->second;
    for (size_t o = 0; o < body.size(); o += g_chunk) {   // порціями, як з мережі
        if (!cb(body.data() + o, std::min(g_chunk, body.size() - o), ctx)) {
            break;
        }
    }
    return 200;
}

bool telegram_configured() { return g_tg_on; }
void telegram_set_done_cb(uint8_t origin, TgDoneCb cb) { g_tg_cb[origin] = cb; }
bool telegram_send_ex(const TgSendOpts &o)
{
    if (g_tg_full) {
        return false;
    }
    g_tg.push_back({o.html, o.origin, o.targets, std::vector<uint32_t>(o.refs, o.refs + o.nrefs)});
    if (!g_tg_later) {
        tg_deliver();
    }
    return true;
}
bool telegram_send(const char *html, uint8_t targets)
{
    TgSendOpts o;
    o.html = html;
    o.targets = targets;
    return telegram_send_ex(o);
}
bool telegram_send_chat(const char *, const char *) { return true; }

void health_report(HealthSrc, bool, const char *, bool) {}
void health_task_beat(HealthTask) {}
int64_t time_now() { return g_now; }
bool time_is_synced() { return true; }
void psirt_get_settings(PsirtSettings *out)
{
    *out = {};
    out->interval_min = 60;
}
int psirt_run(char *summary, size_t)
{
    summary[0] = '\0';
    return 1;
}
void psirt_poll_test() {}
void report_get_settings(ReportSettings *out) { *out = g_rep; }

// ---------------------------------------------------------------------------
// Допоміжне
// ---------------------------------------------------------------------------
static bool has(const std::string &s, const std::string &sub) { return s.find(sub) != std::string::npos; }


struct Fw {
    const char *title;
    const char *build;
    const char *date;   // "22 Oct 2026 23:59:03"
};
static std::string fw_feed(const std::vector<Fw> &v)
{
    std::string o = "<rss><channel>";
    for (const Fw &f : v) {
        o += std::string("<item><title>") + f.title + "</title><description><![CDATA[<p>" + f.title + " " + f.build +
             " is available.</p>]]></description><pubDate>Thu, " + f.date + " GMT</pubDate></item>";
    }
    return o + "</channel></rss>";
}
static void set_fw(const std::vector<Fw> &v) { g_web[cfg::kFwFeedUrl] = fw_feed(v); }

static int64_t at(const char *rfc) { return util_parse_rfc822(rfc); }

// Перезапуск плати: у пам'яті — лише те, що в NVS; недоставлене — втрачено
static void reboot()
{
    free(s_known);
    free(s_work);
    s_known_n = s_fly_n = s_rn_fly_n = s_re_fly_n = s_latest_n = s_pend_n = s_eol_n = 0;
    s_eol_ms = s_flc_checked_ms = 0;
    memset(s_docs_ms, 0, sizeof(s_docs_ms));
    fortios_init();
    g_tg.clear();
    g_tg_done = 0;
    g_tg_later = false;
    g_tg_full = false;
}

// Чиста плата, час — 23.10.2026
static void reset()
{
    g_nvs.clear();
    g_web.clear();
    memset(&g_rep, 0, sizeof(g_rep));
    g_chunk = 1000;
    g_tg_on = true;
    g_now = at("Fri, 23 Oct 2026 06:00:00 GMT");
    reboot();
}

static void clear_tg()
{
    g_tg.clear();
    g_tg_done = 0;
}

static std::string latest(int grp)
{
    std::vector<char> b(cfg::kTgMsgSize);
    fortios_latest_text(grp, b.data(), b.size());
    return b.data();
}

// ---------------------------------------------------------------------------
// 1. Повторний випуск версії
// ---------------------------------------------------------------------------
static const Fw kFos = {"FortiOS 7.6.8", "B3700", "01 Oct 2026 10:00:00"};
static const Fw kSoar = {"FortiSOAR 7.6.7", "B5700", "01 Sep 2026 10:00:00"};
static const Fw kA3 = {"FortiAuthenticator 8.0.3", "B0170", "01 Sep 2026 10:00:00"};
static const Fw kA187 = {"FortiAuthenticator 8.0.4", "B0187", "02 Oct 2026 23:04:33"};
static const Fw kA191 = {"FortiAuthenticator 8.0.4", "B0191", "22 Oct 2026 23:59:03"};

static void test_reissue()
{
    reset();
    g_now = at("Sat, 3 Oct 2026 06:00:00 GMT");
    set_fw({kFos, kA3, kSoar});
    do_check(1);
    clear_tg();
    set_fw({kA187, kFos, kA3, kSoar});
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK(!g_tg.empty() && has(g_tg[0].text, "🆕 <b>Новий реліз FortiAuthenticator 8.0.4</b>") && has(g_tg[0].text, "B0187"));
    clear_tg();

    g_now = at("Fri, 23 Oct 2026 06:00:00 GMT");
    set_fw({kA191, kA187, kFos, kA3, kSoar});
    g_tg_later = true;
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    const std::string want =
        "🔁 <b>Повторний випуск FortiAuthenticator 8.0.4</b>\nЗбірка <b>B0191</b> замість B0187 · 23.10.2026 02:59\n"
        "Якщо цю версію вже встановлено — звірте номер збірки на пристрої.\n\n"
        "📄 <a href=\"https://docs.fortinet.com/document/fortiauthenticator/8.0.4/release-notes\">FortiAuthenticator 8.0.4 Release "
        "Notes</a>\n⬇️ <a href=\"" + std::string(cfg::kFwDownloadUrl) + "\">Завантажити (Fortinet Support)</a>\n";
    CHECK_EQ_STR(g_tg.empty() ? "" : g_tg[0].text, want);
    CHECK_EQ_INT(g_tg.empty() ? 0 : g_tg[0].origin, kTgOrigReissue);
    do_check(1);   // повтор після збою docs — повідомлення ще в дорозі
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK(has(latest(kFortiAuth), "B0187"));

    reboot();      // до доставки — надіслати знову
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK_EQ_STR(g_tg.empty() ? "" : g_tg[0].text, want);
    CHECK(has(latest(kFortiAuth), "B0191") && !has(latest(kFortiAuth), "B0187"));
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    reboot();
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 0);
}

static void test_same_build()
{
    reset();
    g_now = at("Fri, 30 Oct 2026 06:00:00 GMT");
    set_fw({kFos, kSoar, kA3});
    do_check(1);
    clear_tg();
    // Три записи однієї збірки — одне повідомлення
    set_fw({{"FortiSOAR 8.0.1", "B6095", "29 Oct 2026 21:13:39"}, {"FortiSOAR 8.0.1", "B6095", "29 Oct 2026 20:41:26"},
            {"FortiSOAR 8.0.1", "B6095", "29 Oct 2026 20:24:30"}, kFos, kSoar, kA3});
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK_EQ_INT(g_tg.empty() ? 0 : g_tg[0].refs.size(), 1);
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    // Дві збірки нової версії між перевірками (у стрічці — в будь-якому порядку): одне повідомлення, за найновішою
    for (int order = 0; order < 2; order++) {
        reset();
        set_fw({kFos, kSoar, kA3});
        do_check(1);
        clear_tg();
        set_fw(order ? std::vector<Fw>{kA187, kA191, kFos} : std::vector<Fw>{kA191, kA187, kFos});
        do_check(1);
        do_check(1);
        CHECK_EQ_INT(g_tg.size(), 1);
        CHECK(!g_tg.empty() && has(g_tg[0].text, "Новий реліз") && has(g_tg[0].text, "B0191"));
        CHECK(has(latest(kFortiAuth), "B0191"));
    }
}

static void test_reissue_quiet()
{
    const std::vector<Fw> before = {kA187, kFos}, after = {kA191, kA187, kFos};
    const struct {
        const char *name;
        std::function<void()> prep;
        bool sent;
    } k[] = {
        {"звичайно", [] {}, true},
        {"сповіщення вимкнено", [] { s_set.notify &= ~product_bit(kFortiAuth); }, false},
        {"Telegram не налаштовано", [] { g_tg_on = false; }, false},
        {"старіше за 14 днів", [] { g_now += 15 * 86400; }, false},
    };
    for (const auto &c : k) {
        reset();
        set_fw(before);
        do_check(1);
        clear_tg();
        c.prep();
        set_fw(after);
        do_check(1);
        CHECK_EQ_INT(g_tg.size(), c.sent ? 1 : 0);
        CHECK(has(latest(kFortiAuth), "B0191"));
        g_tg_on = true;
        do_check(1);
        CHECK_EQ_INT(g_tg.size(), c.sent ? 1 : 0);
    }
    // Черга повна — наступного разу
    reset();
    set_fw(before);
    do_check(1);
    clear_tg();
    set_fw(after);
    g_tg_full = true;
    do_check(1);
    CHECK(has(latest(kFortiAuth), "B0187"));
    g_tg_full = false;
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    // Кілька одразу — одним повідомленням
    set_fw({{"FortiAuthenticator 8.0.4", "B0195", "23 Oct 2026 01:00:00"}, {"FortiOS 7.6.8", "B3711", "23 Oct 2026 01:00:00"}, kA191, kFos});
    clear_tg();
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    const std::string t = g_tg.empty() ? "" : g_tg[0].text;
    CHECK(has(t, "🔁 <b>Повторні випуски (2)</b>\n"));
    CHECK(has(t, "• <b>FortiAuthenticator 8.0.4</b> — збірка <b>B0195</b> замість B0191 · 23.10.2026 04:00"));
    CHECK(has(t, "• <b>FortiOS 7.6.8</b> — збірка <b>B3711</b> замість B3700"));
    CHECK_EQ_INT(g_tg.empty() ? 0 : g_tg[0].refs.size(), 2);
}



int main()
{
    setenv("TZ", cfg::kTimezone, 1);
    tzset();
    fortios_init();
    const struct {
        const char *name;
        void (*fn)();
    } tests[] = {
        {"повторний випуск: B0187, потім B0191", test_reissue},
        {"кілька записів однієї версії — одне повідомлення", test_same_build},
        {"повторний випуск: коли мовчки, черга, список", test_reissue_quiet},
    };
    for (const auto &t : tests) {
        const int before = g_fail;
        t.fn();
        printf("%s %s\n", g_fail == before ? "[ок]     " : "[ПОМИЛКА]", t.name);
    }
    printf("fortios: перевірок: %d, помилок: %d\n", g_pass + g_fail, g_fail);
    return g_fail ? 1 : 0;
}
