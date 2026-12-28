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
static bool g_docs_down = false;                   // docs.fortinet.com не відповідає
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
    if (g_docs_down && !strncmp(url, cfg::kDocsBaseUrl, strlen(cfg::kDocsBaseUrl))) {
        snprintf(err, err_size, "HTTP 503");
        return 503;
    }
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
static std::string g_chat;            // остання відповідь у чат
bool telegram_send_chat(const char *, const char *html)
{
    g_chat = html;
    return true;
}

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
static int g_kev_checks = 0;
void psirt_kev_check() { g_kev_checks++; }
void psirt_poll_test() {}
void report_get_settings(ReportSettings *out) { *out = g_rep; }
int report_split(const char *in, char out[][16], int max)
{
    int n = 0;
    for (const char *p = in; *p && n < max; n++) {
        const size_t l = strcspn(p, ", ");
        snprintf(out[n], 16, "%.*s", static_cast<int>(l), p);
        p += l;
        p += strspn(p, ", ");
    }
    return n;
}

// ---------------------------------------------------------------------------
// Допоміжне
// ---------------------------------------------------------------------------
static bool has(const std::string &s, const std::string &sub) { return s.find(sub) != std::string::npos; }

static std::string data_file(const std::string &name)
{
    std::string path = __FILE__;
    path = path.substr(0, path.find_last_of("/\\") + 1) + "data/" + name;
    std::string o;
    FILE *f = fopen(path.c_str(), "rb");
    CHECK(f != nullptr);
    for (int c; f && (c = fgetc(f)) != EOF;) {
        o += static_cast<char>(c);
    }
    if (f) {
        fclose(f);
    }
    return o;
}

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
    free(s_result_text);
    s_known_n = s_fly_n = s_rn_fly_n = s_re_fly_n = s_latest_n = s_pend_n = s_eol_n = 0;
    s_eol_ms = s_flc_checked_ms = 0;
    memset(s_docs_ms, 0, sizeof(s_docs_ms));
    s_eol_fly_n = 0;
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
    g_docs_down = false;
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
        {"перша перевірка після 1.1.0", [] { g_nvs.erase("eol_sent"); reboot(); }, false},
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

// ---------------------------------------------------------------------------
// 2. Кінець підтримки гілок
// ---------------------------------------------------------------------------
static void set_hw(int p, const char *v) { util_copy(g_rep.ver[p], sizeof(g_rep.ver[p]), v); }

static std::string day()
{
    char b[16];
    util_fmt_date(g_now, b, sizeof(b));
    return b;
}

// Перевіряти релізи щодня days днів; повертає "ДД.ММ.РРРР рядок; " для кожного нагадування. reboot_every — перезапуски
static std::string eol_days(int days, int reboot_every, int step = 1)
{
    std::string o;
    for (int i = 0; i < days; i += step) {
        if (reboot_every && i % reboot_every == 0) {
            reboot();
        }
        clear_tg();
        do_check(1);
        for (const Msg &m : g_tg) {
            if (m.origin != kTgOrigEol) {
                continue;
            }
            CHECK_EQ_INT(m.targets, kTgAll);
            const std::string head = "📅 <b>Кінець підтримки гілок вашого обладнання</b>\n• ";
            CHECK_EQ_INT(m.text.find(head), 0);
            o += day() + " " + m.text.substr(head.size());
        }
        g_now += 86400 * step;
        g_timer_us += 86400LL * 1000000 * step;
    }
    return o;
}

// Лише нагадування: перша перевірка надсилає ще й «моніторинг запущено»
static std::vector<Msg> eol_msgs()
{
    std::vector<Msg> o;
    for (const Msg &m : g_tg) {
        if (m.origin == kTgOrigEol) {
            o.push_back(m);
        }
    }
    return o;
}

static void eol_reset()
{
    reset();
    g_now = at("Tue, 22 Dec 2026 07:00:00 GMT");
    g_web[cfg::kLifecycleUrl] = data_file("software.xml");
    set_fw({kFos});
}

static void test_eol_days()
{
    eol_reset();
    set_hw(kFortiNac, "7.2.9");
    set_hw(kFortiClient, "7.2.12");
    set_hw(kFortiOS, "7.2.11, 7.4.14");
    CHECK_EQ_STR(eol_days(375, 9),
                 "16.02.2027 <b>FortiNAC-F 7.2</b> — до 17.05.2027, залишилось днів: 90\n"
                 "17.04.2027 <b>FortiNAC-F 7.2</b> — до 17.05.2027, залишилось днів: 30\n"
                 "03.05.2027 <b>FortiClient 7.2</b> — до 01.08.2027, залишилось днів: 90\n"
                 "10.05.2027 <b>FortiNAC-F 7.2</b> — до 17.05.2027, залишилось днів: 7\n"
                 "17.05.2027 <b>FortiNAC-F 7.2</b> — підтримка завершилась 17.05.2027\n"
                 "02.07.2027 <b>FortiClient 7.2</b> — до 01.08.2027, залишилось днів: 30\n"
                 "25.07.2027 <b>FortiClient 7.2</b> — до 01.08.2027, залишилось днів: 7\n"
                 "01.08.2027 <b>FortiClient 7.2</b> — підтримка завершилась 01.08.2027\n");
}

static void test_eol_rules()
{
    // Плату вимкнули на 50 днів: пропущено кілька порогів — одне повідомлення за найближчим
    eol_reset();
    set_hw(kFortiNac, "7.2.9, 7.2.1");
    g_now = at("Mon, 1 Mar 2027 07:00:00 GMT");
    CHECK_EQ_STR(eol_days(120, 0, 70), "01.03.2027 <b>FortiNAC-F 7.2</b> — до 17.05.2027, залишилось днів: 77\n"
                                       "10.05.2027 <b>FortiNAC-F 7.2</b> — до 17.05.2027, залишилось днів: 7\n");
    // Перезапуск до доставки — знову; в дорозі — без повтору; черга повна — наступного разу
    eol_reset();
    set_hw(kFortiNac, "7.2.9");
    g_now = at("Mon, 1 Mar 2027 07:00:00 GMT");
    g_tg_full = true;
    do_check(1);
    g_tg_full = false;
    g_tg_later = true;
    do_check(1);
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    reboot();
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    clear_tg();
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 0);
    // Дату перенесено — відлік заново
    std::string &lc = g_web[cfg::kLifecycleUrl];
    lc.replace(lc.find("2027-05-17"), 10, "2027-05-20");
    g_timer_us += 86400LL * 1000000;
    do_check(1);
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK(!g_tg.empty() && has(g_tg[0].text, "до 20.05.2027, залишилось днів: 80"));
    // Без Telegram нічого не губиться
    eol_reset();
    set_hw(kFortiNac, "7.2.9");
    g_now = at("Mon, 1 Mar 2027 07:00:00 GMT");
    g_tg_on = false;
    do_check(1);
    CHECK_EQ_INT(eol_msgs().size(), 0);
    g_tg_on = true;
    do_check(1);
    CHECK_EQ_INT(eol_msgs().size(), 1);
    // FortiClient — дата першої вибраної платформи (у Linux вона інша)
    eol_reset();
    set_hw(kFortiClient, "7.2.12");
    s_set.fct_plat = 0x0C;   // Linux, EMS
    g_now = at("Mon, 24 May 2027 07:00:00 GMT");
    do_check(1);
    CHECK(eol_msgs().size() == 1 && has(eol_msgs()[0].text, "FortiClient 7.2</b> — до 24.07.2027, залишилось днів: 61"));
    // Версій немає — ключ однаково є (ознака «не перша перевірка»)
    eol_reset();
    do_check(1);
    CHECK_EQ_INT(g_nvs["eol_sent"].size(), 16);
    reboot();
    CHECK_EQ_INT(s_eol_sent_n, 0);
    CHECK(!s_first_run);
}

// ---------------------------------------------------------------------------
// 3. Розбір стрічок і сторінок
// ---------------------------------------------------------------------------
static int feed(const std::string &body, std::vector<FosItem> *out)
{
    g_web[cfg::kFwFeedUrl] = body;
    out->assign(cfg::kFosMaxItems, FosItem{});
    char err[96] = "";
    const int n = fetch_feed(out->data(), out->size(), err, sizeof(err));
    CHECK_EQ_INT(n < 0, err[0] != '\0');
    out->resize(n > 0 ? static_cast<size_t>(n) : 0);
    return n;
}

static void test_feed()
{
    reset();
    std::vector<FosItem> v;
    const std::string body = data_file("firmware.xml");
    CHECK_EQ_INT(feed(body, &v), 33);   // 35 записів, з них 2 — FortiAnalyzer-BigData
    int fips = 0, fac = 0;
    for (const FosItem &i : v) {
        fips += i.fips;
        CHECK(i.ts > 0 && i.build[0] == 'B');
        if (!strcmp(i.title, "FortiAuthenticator 8.0.4")) {
            CHECK_EQ_STR(i.build, fac++ ? "B0187" : "B0191");
            CHECK_EQ_INT(i.ts, fac == 1 ? at("Thu, 22 Oct 2026 23:59:03 GMT") : at("Fri, 2 Oct 2026 23:04:33 GMT"));
        }
        CHECK(i.prod != kProdFortiAnalyzer);
    }
    CHECK_EQ_INT(fips, 3);
    CHECK_EQ_INT(fac, 2);
    // Обірвана стрічка — повні записи; порожня і HTML — «формат»; немає — «мережа»
    CHECK_EQ_INT(feed(body.substr(0, body.find("FortiOS 7.4.14") + 20), &v), 11);
    CHECK_EQ_INT(feed("", &v), -2);
    CHECK_EQ_INT(feed("<rss><channel></channel></rss>", &v), -2);
    CHECK_EQ_INT(feed("<!DOCTYPE html><html><body>Maintenance</body></html>", &v), -2);
    CHECK_EQ_INT(feed(fw_feed({kA3}), &v), -2);   // FortiOS у стрічці є завжди
    g_web.clear();
    char err[96] = "";
    v.resize(4);
    CHECK_EQ_INT(fetch_feed(v.data(), v.size(), err, sizeof(err)), -1);
    // Збірки: 3–5 цифр
    const struct {
        const char *in, *out;
    } k[] = {{"X 7.6.2 B784 and", "B784"}, {"X B12345.", "B12345"}, {"X B12 and", ""}, {"X B123456", ""}, {"X AB1234", ""},
             {"X b9563-FIPS", "B9563"}, {"no build", ""}};
    for (const auto &c : k) {
        char b[kBuildLen];
        parse_build(c.in, b, sizeof(b));
        CHECK_EQ_STR(b, c.out);
    }
}

static void test_lifecycle()
{
    const std::string body = data_file("software.xml");
    LcScan *s = static_cast<LcScan *>(malloc(sizeof(LcScan)));
    for (size_t chunk : {1, 7, 333, 2047, 2048, 2049, 100000}) {   // запис розривається між порціями будь-де
        for (size_t pad = 0; pad < (chunk == 2048 ? 700u : 1u); pad += 13) {
            memset(s, 0, sizeof(*s));
            const std::string b = std::string(pad, ' ') + body;
            for (size_t o = 0; o < b.size(); o += chunk) {
                lc_chunk(b.data() + o, std::min(chunk, b.size() - o), s);
            }
            CHECK_EQ_INT(s->n, 8);   // усі, крім FortiADC
        }
    }
    bool found = false;
    for (size_t i = 0; i < s->n; i++) {
        const FosEol &e = s->out[i];
        if (e.prod == kProdFortiNac && e.maj == 7 && e.min == 2) {
            found = true;
            CHECK_EQ_INT(e.eol, at("Mon, 17 May 2027 12:00:00 GMT"));
            CHECK_EQ_INT(e.support, at("Mon, 17 Nov 2025 12:00:00 GMT"));
        }
    }
    CHECK(found);
    // Дати: N/A і зіпсовані — невідомо; давно закінчена гілка не зберігається
    memset(s, 0, sizeof(*s));
    s->min_eol = at("Thu, 1 Jan 2026 00:00:00 GMT");
    for (const char *d : {"End of Engineering Support: N/A, End of Support: N/A", "End of Support: 2027-13-40", "",
                          "End of Support: 2025-12-31"}) {
        util_copy(s->title, sizeof(s->title), "FortiOS 9.1 ");
        lc_item(s, d);
    }
    CHECK_EQ_INT(s->n, 3);
    CHECK(s->out[0].eol == 0 && s->out[1].eol == 0 && s->out[2].eol == 0);
    free(s);
}

static void test_doc_links()
{
    static const DocRn kRn[] = {{"/release-notes", 0}, {nullptr, 0}};
    DocScan *s = static_cast<DocScan *>(malloc(sizeof(DocScan)));
    const std::string links = "<a href=\"/product/fortinac-f/7.4\">7.4</a><a href=\"/document/fortinac-f/7.4.12/release-notes\">RN</a>"
                              "<a href=\"/document/fortinac-f/7.4.9/release-notes/1/x\">RN</a>"
                              "<a href=\"/document/fortinac-f/8.0.1/fortilink-compatibility\">C</a>";
    for (size_t pad = 1700; pad < 2100; pad += 3) {   // посилання — на межі порцій по 2 КБ
        doc_init(s, "/document/fortinac-f/", kRn, "/product/fortinac-f/");
        const std::string b = std::string(pad, 'x') + links + std::string(200, 'y');
        for (size_t o = 0; o < b.size(); o += 2048) {
            doc_chunk(b.data() + o, std::min<size_t>(2048, b.size() - o), s);
        }
        const DocVer *v = doc_best(s, 0, 7, 4);
        CHECK(v && v->pat == 12);
        CHECK(s->nbr == 1 && s->br[0].maj == 7 && s->br[0].min == 4);
        CHECK(s->flc.maj == 8 && s->flc.pat == 1);
    }
    free(s);
}

// ---------------------------------------------------------------------------
// 4. Історія відомих релізів: давні гілки, яких немає у стрічці, не витісняються
// ---------------------------------------------------------------------------
static std::string doc_links(const std::string &product, const std::vector<std::string> &branches)
{
    std::string o = "<html>";
    for (const std::string &b : branches) {
        o += "<a href=\"/product/" + product + "/" + b + "\">" + b + "</a>";
    }
    return o + "</html>";
}

// Гілки FortiSwitchOS, FortiClient, FortiNAC-F і FortiSIEM — лише на docs.fortinet.com
static void set_docs()
{
    g_web[std::string(cfg::kFswDocsUrl) + "7.6"] = "<a href=\"/document/fortiswitch/7.6.4/fortiswitchos-release-notes\">RN</a>";
    g_web[std::string(cfg::kFswDocsUrl) + "7.0"] = "<a href=\"/document/fortiswitch/7.0.9/release-notes\">RN</a>";
    g_web[cfg::kFctDocsUrl] = doc_links("forticlient", {"7.4", "7.2"});
    g_web[std::string(cfg::kFctDocsUrl) + "7.4"] = "<a href=\"/document/forticlient/7.4.5/windows-release-notes\">RN</a>";
    g_web[std::string(cfg::kFctDocsUrl) + "7.2"] = "<a href=\"/document/forticlient/7.2.12/ems-release-notes\">RN</a>";
    g_web[cfg::kNacDocsUrl] = doc_links("fortinac-f", {"7.4", "7.2"});
    g_web[std::string(cfg::kNacDocsUrl) + "7.4"] = "<a href=\"/document/fortinac-f/7.4.4/release-notes\">RN</a>";
    g_web[std::string(cfg::kNacDocsUrl) + "7.2"] = "<a href=\"/document/fortinac-f/7.2.9/release-notes\">RN</a>";
    g_web[cfg::kSiemDocsUrl] = doc_links("fortisiem", {"7.5", "7.4"});
    g_web[std::string(cfg::kSiemDocsUrl) + "7.5"] = "<a href=\"/document/fortisiem/7.5.1/release-notes\">RN</a>";
    g_web[std::string(cfg::kSiemDocsUrl) + "7.4"] = "<a href=\"/document/fortisiem/7.4.2/release-notes\">RN</a>";
    for (auto &w : g_web) {
        w.second += std::string(1000, ' ');   // посилання — не в останніх байтах сторінки
    }
}

static void known_run(bool with_reboot)
{
    constexpr int kOld = 8;     // версій з docs.fortinet.com
    reset();
    set_docs();
    // FortiOS 7.0 — щоб плата шукала FortiSwitchOS 7.0; решта стрічки — останні 30 релізів
    const Fw old_fos = {"FortiOS 7.0.17", "B0700", "01 Sep 2026 10:00:00"};
    std::vector<std::string> names;
    for (int i = 0; i < 30 + 300; i++) {
        names.push_back(std::string(i % 2 ? "FortiWeb 8.0." : "FortiManager 7.6.") + std::to_string(i));
    }
    auto feed_at = [&](int last) {
        std::vector<Fw> v;
        for (int i = last; i > last - 30; i--) {
            v.push_back({names[i].c_str(), "B1234", "01 Oct 2026 10:00:00"});
        }
        v.push_back(kFos);
        v.push_back(old_fos);
        set_fw(v);
    };
    feed_at(29);
    do_check(1);
    CHECK_EQ_INT(s_known_n, 30 + 2 + kOld);
    for (uint32_t i = 0; s_known_n < cfg::kFosKnownMax; i++) {   // список повний
        known_add(0xF0000000u + i);
    }
    save_known();
    int wrong = 0;
    for (int i = 30; i < 330; i++) {
        g_now += 86400;
        g_timer_us += 86400LL * 1000000;
        if (with_reboot) {
            reboot();
        }
        clear_tg();
        feed_at(i);
        do_check(1);
        int fw = 0, right = 0;
        for (const Msg &m : g_tg) {
            fw += m.origin == kTgOrigFw;
            right += m.origin == kTgOrigFw && has(m.text, "Новий реліз " + names[i] + "</b>");
        }
        wrong += fw != 1 || right != 1;
    }
    CHECK_EQ_INT(wrong, 0);
    CHECK_EQ_INT(s_known_n, cfg::kFosKnownMax);
}

static void test_known_old_branches()
{
    known_run(false);
    known_run(true);
}

// ---------------------------------------------------------------------------
// 5. Підсумок перевірки: усі продукти
// ---------------------------------------------------------------------------
static std::string check_text(int scope = 1)
{
    g_chat.clear();
    s_check_req = false;
    CHECK(fortios_request_check("77", scope));
    s_check_req = false;   // задачі в тесті немає — перевірка напряму
    do_check(scope);
    std::vector<char> b(cfg::kFosSumLen);
    CHECK_EQ_INT(fortios_check_result(b.data(), b.size()), 2);
    CHECK_EQ_STR(g_chat, std::string("✅ ") + b.data());   // у Telegram і на сторінці — той самий текст
    return b.data();
}

static void test_summary()
{
    reset();
    set_docs();
    set_fw({kFos});
    std::string t = check_text();   // перший запуск
    for (const ProductInfo &p : kProducts) {
        CHECK(has("\n" + t, "\n" + std::string(p.name) + ": запам'ятовано "));
    }
    t = check_text();
    CHECK_EQ_STR(t, "Релізи: нових релізів не виявлено");
    // docs.fortinet.com не відповідає всім, хто від нього залежить; у FortiWeb — новий реліз
    g_docs_down = true;
    memset(s_docs_ms, 0, sizeof(s_docs_ms));
    set_fw({{"FortiWeb 8.0.7", "B0100", "22 Oct 2026 10:00:00"}, kFos});
    t = check_text();
    for (const char *n : {"FortiSwitchOS", "FortiClient", "FortiNAC-F", "FortiSIEM"}) {
        CHECK(has("\n" + t, "\n" + std::string(n) + ": нових релізів немає (у стрічці 0) (docs.fortinet.com недоступний: "));
    }
    CHECK(has(t, "\nFortiWeb: нових релізів — 1, сповіщення поставлено в чергу"));
    CHECK(!has(t, "не виявлено") && !has(t, "FortiOS:") && !has(t, "FortiPAM"));
    // Те саме без новин: рядки про docs.fortinet.com і підсумок
    memset(s_docs_ms, 0, sizeof(s_docs_ms));
    t = check_text();
    CHECK(has(t, "FortiSIEM: нових релізів немає (у стрічці 0) (docs.fortinet.com недоступний: "));
    CHECK(has(t, ")\nРелізи: нових релізів не виявлено") && !has(t, "FortiWeb"));
    // Новий реліз лише в одного продукту — тільки його рядок
    g_docs_down = false;
    set_fw({{"FortiPAM 1.9.9", "B0200", "22 Oct 2026 11:00:00"}, {"FortiWeb 8.0.7", "B0100", "22 Oct 2026 10:00:00"}, kFos});
    CHECK_EQ_STR(check_text(), "FortiPAM: нових релізів — 1, сповіщення поставлено в чергу");
    // Сповіщення вимкнено — окремим рядком
    s_set.notify &= ~product_bit(kFortiSoar);
    CHECK_EQ_STR(check_text(), "FortiSOAR: сповіщення вимкнено\nРелізи: нових релізів не виявлено");
    // У /api/fortios тексту немає — сторінка бере його з /api/fortios/check
    std::vector<char> j(64 * 1024);
    CHECK(fortios_json(j.data(), j.size()) && !has(j.data(), "\"text\""));
}

// ---------------------------------------------------------------------------
// 6. Порада для версії: гілки, яких уже немає у стрічці
// ---------------------------------------------------------------------------
static std::string advice(int prod, int maj, int min)
{
    char v[24], note[200];
    const bool ok = fortios_branch_newest(prod, maj, min, v, sizeof(v), note, sizeof(note));
    CHECK(ok || (!v[0] && !note[0]));
    return std::string(ok ? "+" : "-") + v + "|" + note;
}

static void test_old_branches()
{
    reset();
    g_now = at("Tue, 22 Dec 2026 07:00:00 GMT");
    auto lc = [](const char *name, const char *eos) {
        return std::string("<item><title>") + name + "</title><description>Release: 2020-01-01, &lt;br/&gt;End of Engineering "
               "Support: 2023-01-01, &lt;br/&gt;End of Support: " + eos + "</description></item>";
    };
    g_web[cfg::kLifecycleUrl] = lc("FortiOS 6.4", "2024-09-30") + lc("FortiOS 7.0", "2025-09-30") + lc("FortiOS 7.2", "2026-09-30") +
                                lc("FortiOS 7.4", "2027-11-11") + lc("FortiOS 7.6", "2029-01-25") + lc("FortiOS 7.5", "N/A") +
                                lc("FortiWeb 7.4", "2027-02-28") + std::string(1000, ' ');
    set_fw({kFos, {"FortiOS 7.2.14", "B1700", "01 Sep 2026 10:00:00"}});
    CHECK_EQ_STR(advice(kProdFortiOS, 7, 0), "-|");   // дат ще немає
    do_check(1);
    CHECK_EQ_STR(advice(kProdFortiOS, 7, 2), "+7.2.14|гілка застаріла: підтримку завершено 30.09.2026");
    CHECK_EQ_STR(advice(kProdFortiOS, 7, 6), "+7.6.8|підтримка до 25.01.2029 (лише критичні виправлення)");
    CHECK_EQ_STR(advice(kProdFortiOS, 7, 0), "+|гілка застаріла: підтримку завершено 30.09.2025");
    CHECK_EQ_STR(advice(kProdFortiOS, 6, 4), "+|гілка застаріла: підтримку завершено");   // понад 2 роки тому
    CHECK_EQ_STR(advice(kProdFortiOS, 7, 4), "-|");   // ще підтримується
    CHECK_EQ_STR(advice(kProdFortiOS, 7, 5), "-|");   // дата невідома (N/A)
    CHECK_EQ_STR(advice(kProdFortiOS, 7, 7), "-|");   // новішої гілки з датою немає
    CHECK_EQ_STR(advice(kProdFortiWeb, 7, 0), "-|");  // новіша гілка ще підтримується
    CHECK_EQ_STR(advice(kProdFortiSiem, 6, 7), "-|"); // даних про продукт немає
    reboot();   // з NVS
    CHECK_EQ_STR(advice(kProdFortiOS, 6, 4), "+|гілка застаріла: підтримку завершено");
}

// Звірка з каталогом CISA KEV — після кожної перевірки вразливостей, але не після перевірки лише релізів
static void test_kev_after_check()
{
    reset();
    g_kev_checks = 0;
    do_check(1);
    CHECK_EQ_INT(g_kev_checks, 0);
    do_check(0);
    do_check(2);
    CHECK_EQ_INT(g_kev_checks, 2);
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
        {"кінець підтримки: по днях, з перезапусками", test_eol_days},
        {"кінець підтримки: пропуски, перенесення, збої", test_eol_rules},
        {"звірка з каталогом CISA KEV — після вразливостей", test_kev_after_check},
        {"стрічка прошивок", test_feed},
        {"Product Lifecycle: дати й межі порцій", test_lifecycle},
        {"docs.fortinet.com: посилання на межі порцій", test_doc_links},
        {"підсумок перевірки: усі 11 продуктів", test_summary},
        {"порада: гілки, яких немає у стрічці", test_old_branches},
        {"давні гілки з docs: без повторного «Новий реліз»", test_known_old_branches},
    };
    for (const auto &t : tests) {
        const int before = g_fail;
        t.fn();
        printf("%s %s\n", g_fail == before ? "[ок]     " : "[ПОМИЛКА]", t.name);
    }
    printf("fortios: перевірок: %d, помилок: %d\n", g_pass + g_fail, g_fail);
    return g_fail ? 1 : 0;
}
