// Host-тести сповіщень про вразливості (main/psirt.cpp): CSAF 2.0 і 2.1, порядок сповіщень і зведення, переліки версій.
// Прошивковий код збирається без змін, ESP-IDF — заглушки (stub/), мережа, NVS і Telegram — у пам'яті цього файлу.
// Запуск — test/host/run.sh або run.ps1
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

// «Мало пам'яті»: блоки розміром рівно g_alloc_size байтів закінчуються після g_alloc_left виділень
static size_t g_alloc_size = 0;   // 0 — не обмежувати
static int g_alloc_left = 0;
static void *test_malloc(size_t n)
{
    if (g_alloc_size && n == g_alloc_size && g_alloc_left-- <= 0) {
        return nullptr;
    }
    return malloc(n);
}
#include "esp_heap_caps.h"
#define heap_caps_malloc(n, caps) test_malloc(n)
#define malloc(n) test_malloc(n)
#include "../../main/psirt.cpp"
#undef malloc
#undef heap_caps_malloc
#include "../../main/kev.h"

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
static std::map<std::string, std::string> g_nvs;
static std::map<std::string, std::string> g_web;   // адреса -> тіло відповіді

static std::vector<std::string> g_urls;            // звернення до мережі
static std::set<std::string> g_http_fail;          // адреси, що відповідають 503
static void (*g_on_http)(const std::string &) = nullptr;   // подія під час завантаження
static size_t g_chunk = 1000;                      // порція відповіді, байтів
static bool g_reppw = false;
static std::map<std::string, std::string> g_newest;   // "FwProduct:гілка" -> найновіша версія ("" — невідома)
static std::map<std::string, std::string> g_note;     // … -> «гілка застаріла: …» / «підтримка до …»

struct Health {
    HealthSrc src;
    bool ok;
    bool fmt;
    std::string err;
};
static std::vector<Health> g_health;

struct Msg {
    std::string text;    // власнику і в групу — той самий
    uint8_t origin;
    std::vector<uint32_t> refs;
    std::string chat;    // конкретний чат ("" — власнику і в групу)
    uint8_t kb;
    uint32_t temp;
};
static std::vector<Msg> g_tg;                  // надіслані повідомлення
static std::map<int, TgDoneCb> g_tg_cb;
static size_t g_tg_room = SIZE_MAX;            // скільки повідомлень ще вміщує черга
static bool g_tg_later = false;                // колбек — не одразу, а в tg_deliver()
static size_t g_tg_done = 0;                   // для скількох повідомлень колбек уже викликано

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
esp_err_t storage_erase(const char *key)
{
    g_nvs.erase(key);
    return ESP_OK;
}

int https_get(const char *url, HttpsChunkCb cb, void *ctx, char *err, size_t err_size)
{
    g_urls.push_back(url);
    if (g_on_http) {
        g_on_http(url);
    }
    if (g_http_fail.count(url)) {
        if (err) {
            snprintf(err, err_size, "HTTP 503");
        }
        return 503;
    }
    auto it = g_web.find(url);
    std::string body;
    if (it != g_web.end()) {
        body = it->second;
    } else if (!strncmp(url, cfg::kPsirtListUrl, strlen(cfg::kPsirtListUrl))) {
        body = "<html>No results</html>";
    } else {
        if (err) {
            snprintf(err, err_size, "HTTP 404");
        }
        return 404;
    }
    for (size_t o = 0; o < body.size(); o += g_chunk) {   // порціями, як з мережі
        if (!cb(body.data() + o, std::min<size_t>(g_chunk, body.size() - o), ctx)) {
            break;
        }
    }
    return 200;
}

std::atomic<bool> g_have_ip{true};
static std::string g_chat;                         // остання відповідь telegram_send_chat
bool telegram_send_chat(const char *, const char *html)
{
    g_chat = html;
    return true;
}
bool telegram_configured() { return true; }
void telegram_set_done_cb(uint8_t origin, TgDoneCb cb) { g_tg_cb[origin] = cb; }
bool telegram_send_ex(const TgSendOpts &o)
{
    if (!g_tg_room) {
        return false;
    }
    if (g_tg_room != SIZE_MAX) {
        g_tg_room--;
    }
    g_tg.push_back({o.html, o.origin, std::vector<uint32_t>(o.refs, o.refs + o.nrefs),
                    o.chat ? o.chat : "", o.kb, o.temp});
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

void health_report(HealthSrc src, bool ok, const char *err, bool fmt) { g_health.push_back({src, ok, fmt, err ? err : ""}); }
static int g_beats = 0;
void health_task_beat(HealthTask t) { g_beats += t == kTaskReport; }
static int g_done = 0;                             // скільки разів вимкнено нагляд за звітом
void health_task_done(HealthTask t) { g_done += t == kTaskReport; }
bool auth_has_reppw() { return g_reppw; }
int64_t time_now() { return 1797900000; }
bool time_is_synced() { return true; }
static uint8_t g_fct_plat = kFctPlatAll;
uint8_t fortios_fct_platforms() { return g_fct_plat; }
void fortios_get_settings(FosSettings *out)
{
    *out = {};
    out->fct_plat = g_fct_plat;
}
bool fortios_branch_newest(int prod, int maj, int min, char *ver, size_t vs, char *note, size_t ns)
{
    char k[32];
    snprintf(k, sizeof(k), "%d:%d.%d", prod, maj, min);
    if (!g_newest.count(k)) {
        return false;
    }
    util_copy(ver, vs, g_newest[k].c_str());
    util_copy(note, ns, g_note[k].c_str());
    return true;
}
void fortios_fct_plat_text(char *buf, size_t size) { util_copy(buf, size, ""); }
int64_t fortios_ps_next_sec() { return -1; }

// ---------------------------------------------------------------------------
// Фікстури: лише поля, які читає код
// ---------------------------------------------------------------------------
typedef std::vector<std::string> Strs;

struct Vuln {
    std::string cve;
    Strs products;        // products оцінки
    double score;         // < 0 — без оцінки
    std::string sev;      // baseSeverity ("" — поля немає)
    Strs affected;        // known_affected
    std::string fixed;    // details виправлень (рядки через \n)
    std::string summary;  // references[].summary
};

static std::string jstr(const std::string &s)
{
    std::vector<char> b(s.size() * 6 + 16);
    util_json_escape(b.data(), b.size(), s.c_str());
    return "\"" + std::string(b.data()) + "\"";
}
static std::string jarr(const Strs &v)
{
    std::string o = "[";
    for (const std::string &s : v) {
        o += (o.size() > 1 ? "," : "") + jstr(s);
    }
    return o + "]";
}

static std::string make_csaf(bool v21, const std::vector<Vuln> &vulns)
{
    std::string o = std::string("{\"document\":{\"csaf_version\":\"") + (v21 ? "2.1" : "2.0") +
                    "\"},\"product_tree\":{\"branches\":[]},\"vulnerabilities\":[";
    for (size_t i = 0; i < vulns.size(); i++) {
        const Vuln &v = vulns[i];
        o += std::string(i ? "," : "") + "{\"cve\":" + jstr(v.cve);
        if (v.score >= 0) {
            char num[16];
            snprintf(num, sizeof(num), "%.1f", v.score);
            const std::string c3 = std::string("\"cvss_v3\":{\"baseScore\":") + num +
                                   (v.sev.empty() ? "" : ",\"baseSeverity\":" + jstr(v.sev)) + "}";
            o += v21 ? ",\"metrics\":[{\"content\":{" + c3 + "},\"products\":" + jarr(v.products) + "}]"
                     : ",\"scores\":[{" + c3 + ",\"products\":" + jarr(v.products) + "}]";
        }
        o += ",\"product_status\":{\"known_affected\":" + jarr(v.affected) + "}";
        o += ",\"threats\":[{\"category\":\"impact\",\"details\":\"Denial of service\"}]";
        o += ",\"remediations\":[{\"category\":\"vendor_fix\",\"details\":" + jstr(v.fixed) + "}]";
        o += ",\"references\":[{\"summary\":" + jstr(v.summary) + "}]}";
    }
    return o + "]}";
}

struct FeedItem {
    std::string id;
    std::string title;
    int day;              // грудень 2026
    std::string cvss;     // "" — у стрічці немає
    std::string desc;
    std::string csaf;     // тіло CSAF
    std::string rev = "";   // дата перегляду "2026-12-18"
    std::string pub = "";   // дата публікації "11 Mar 2025" (замість day)
};

static void set_feed(const std::vector<FeedItem> &items)
{
    std::string f = "<rss><channel>";
    for (const FeedItem &i : items) {
        const std::string url = std::string(cfg::kPsirtCsafPrefix) + i.id + ".json";
        g_web[url] = i.csaf;
        char date[48];
        snprintf(date, sizeof(date), "Wed, %02d Dec 2026 00:00:00 -0700", i.day);
        if (!i.pub.empty()) {
            snprintf(date, sizeof(date), "Wed, %s 00:00:00 -0700", i.pub.c_str());
        }
        f += "<item><title>" + i.title + "</title><link>" + cfg::kPsirtArticleUrl + i.id + "</link><description><![CDATA[<p>" +
             (i.cvss.empty() ? "" : "<strong>\nCVSSv3 Score:\n</strong>\n" + i.cvss + "\n</p><p>") + i.desc +
             (i.rev.empty() ? "" : "</p>\n<p>\n <em>\n  Revised on " + i.rev + " 00:00:00\n </em>\n") + "</p>]]></description><pubDate>" + date + "</pubDate><csaf:link>" + url + "</csaf:link></item>";
    }
    g_web[cfg::kPsirtFeedUrl] = f + "</channel></rss>";
}

// Каталог, у якому є один давній запис Fortinet, якого немає в жодній стрічці тестів
static const char *const kKevStub = "{\"vulnerabilities\":[{\"cveID\":\"CVE-2001-0001\",\"vendorProject\":\"Fortinet\","
                                    "\"dateAdded\":\"2021-11-03\",\"notes\":\"\"}]}";

// Стан «плата вже працює»: стрічку колись бачили, нічого не відомо, пробне завантаження CSAF і каталог сьогодні вже були
static void reset()
{
    g_web.clear();
    g_note.clear();
    g_health.clear();
    g_tg.clear();
    g_tg_done = 0;
    g_tg_room = SIZE_MAX;
    g_tg_later = false;
    g_alloc_size = 0;
    s_known_n = 0;
    s_inflight_n = 0;
    s_rev_n = 0;
    s_rev_fly_n = 0;
    s_rev_ready = true;
    s_rev_dirty = false;
    g_nvs.clear();
    s_seeded = true;
    s_csaf_ms = g_timer_us / 1000;
    memset(s_fail, 0, sizeof(s_fail));
    for (int p = 0; p < kProductCount; p++) {
        s_rseeded[p] = true;
        s_recent_n[p] = 0;
        s_list_ms[p] = g_timer_us / 1000;
    }
    s_set.notify = kAllProducts;
    s_set.min_cvss10 = 0;
    memset(s_rep.ver, 0, sizeof(s_rep.ver));
    g_fct_plat = kFctPlatAll;
    g_urls.clear();
    g_http_fail.clear();
    g_newest.clear();
    g_reppw = true;
    for (RepCache &c : s_rcache) {
        free(c.items);
        c = {};
    }
    s_rd = {};
    s_rep_retry_ms = 0;
    s_rep_last_key = 0;
    s_rep_last_ts = 0;
    s_rep_parts = kRepPartAll;
    g_chunk = 1000;
    free(s_kev_sent);
    free(s_kev_fly);
    s_kev_sent = nullptr;
    kev_sent_load();
    kev_init();
    g_web[cfg::kKevUrl] = kKevStub;
    kev_update();
    g_nvs.clear();
    g_health.clear();
    g_urls.clear();
}

static std::string run_check()
{
    char sum[300];
    CHECK_EQ_INT(psirt_run(sum, sizeof(sum)), 1);
    return sum;
}

static bool has(const std::string &s, const std::string &sub) { return s.find(sub) != std::string::npos; }

static int count(const std::string &s, const std::string &sub)
{
    int n = 0;
    for (size_t p = s.find(sub); p != std::string::npos; p = s.find(sub, p + sub.size())) {
        n++;
    }
    return n;
}

static std::string all_text()
{
    std::string t;
    for (const Msg &m : g_tg) {
        t += m.text;
    }
    return t;
}

static int fmt_fails()
{
    int n = 0;
    for (const Health &h : g_health) {
        n += h.src == kSrcCsaf && !h.ok && h.fmt;
    }
    return n;
}

struct Adv {   // Advisory — великий: не на стеку, як і в прошивці
    Advisory *a = static_cast<Advisory *>(calloc(1, sizeof(Advisory)));
    Adv() { a->cvss10 = -1; }
    ~Adv() { free(a); }
    Adv(const Adv &) = delete;
    Adv &operator=(const Adv &) = delete;
};

// ---------------------------------------------------------------------------
// 1. CSAF 2.0 і 2.1
// ---------------------------------------------------------------------------
static const Vuln kV296 = {"CVE-2026-149138", {"FortiAuthenticator"}, 9.1, "CRITICAL",
                           {"FortiAuthenticator >=8.0.0|<=8.0.4", "FortiAuthenticator >=6.6.0|<=6.6.11"},
                           "FortiAuthenticator 8.0: Upgrade to 8.0.5 or above\nFortiAuthenticator 6.6: Upgrade to 6.6.12 or above",
                           "Weak password recovery lets an attacker take over accounts."};

static void test_csaf_same()
{
    // Друга вразливість — про невідстежуваний продукт з вищим балом: відбір за products оцінки працює в обох форматах
    const std::vector<Vuln> vulns = {kV296, {"CVE-2026-1", {"FortiMail"}, 9.9, "CRITICAL", {"FortiMail 7.6.1"}, "", ""}};
    Adv x, y;
    CHECK_EQ_INT(parse_csaf(make_csaf(false, vulns).c_str(), x.a), kCsafOk);
    CHECK_EQ_INT(parse_csaf(make_csaf(true, vulns).c_str(), y.a), kCsafOk);
    CHECK_EQ_INT(y.a->mask, product_bit(kFortiAuth));
    CHECK_EQ_INT(y.a->cvss10, 91);
    CHECK_EQ_STR(y.a->sev, "CRITICAL");
    CHECK_EQ_INT(x.a->mask, y.a->mask);
    CHECK_EQ_INT(x.a->cvss10, y.a->cvss10);
    CHECK_EQ_STR(x.a->sev, y.a->sev);
    CHECK_EQ_STR(x.a->cves, y.a->cves);
    CHECK_EQ_STR(x.a->affected, y.a->affected);
    CHECK_EQ_STR(x.a->fixed, y.a->fixed);
    // Відстежуваний продукт — лише в products оцінки (без known_affected)
    std::vector<Vuln> only = vulns;
    only[0].affected.clear();
    Adv z;
    parse_csaf(make_csaf(true, only).c_str(), z.a);
    CHECK_EQ_STR(z.a->cves, "CVE-2026-149138");
}

static void test_csaf21_message()
{
    reset();
    set_feed({{"FG-IR-26-296", "Weak password recovery", 9, "9.1", "Short text.", make_csaf(true, {kV296})}});
    run_check();
    CHECK_EQ_INT(g_tg.size(), 1);
    if (g_tg.empty()) {
        return;
    }
    CHECK(has(g_tg[0].text, "🔴 CVSS 9.1 (CRITICAL)"));
    CHECK_EQ_INT(count(g_tg[0].text, "• FortiAuthenticator 8.0.0 – 8.0.4\n"), 1);
    CHECK_EQ_INT(count(g_tg[0].text, "• FortiAuthenticator 6.6.0 – 6.6.11\n"), 1);
    CHECK_EQ_INT(fmt_fails(), 0);
}

static void test_sev_by_score()
{
    const struct {
        double score;
        const char *sev;
    } k[] = {{10.0, "CRITICAL"}, {9.0, "CRITICAL"}, {8.9, "HIGH"}, {7.0, "HIGH"}, {6.9, "MEDIUM"}, {4.0, "MEDIUM"}, {3.9, "LOW"}, {0.0, "LOW"}};
    for (const auto &c : k) {
        for (bool v21 : {false, true}) {
            Vuln v = kV296;
            v.score = c.score;
            v.sev = "";
            Adv x;
            parse_csaf(make_csaf(v21, {v}).c_str(), x.a);
            CHECK_EQ_STR(x.a->sev, c.sev);
        }
    }
}

static void test_no_score()
{
    Vuln v = kV296;
    v.score = -1;
    reset();
    set_feed({{"FG-IR-26-296", "Weak password recovery", 9, "9.1", "Short text.", make_csaf(true, {v})}});
    run_check();
    CHECK_EQ_INT(fmt_fails(), 1);
    CHECK(!g_health.empty() && g_health.back().err == "FG-IR-26-296: у CSAF немає оцінки CVSS");
    CHECK_EQ_INT(g_tg.size(), 1);   // сповіщення однаково йде — з балом зі стрічки
    CHECK(!g_tg.empty() && has(g_tg[0].text, "🔴 CVSS 9.1\n"));
    // У стрічці оцінки теж немає — це не зміна формату
    reset();
    set_feed({{"FG-IR-26-296", "Weak password recovery", 9, "", "Short text.", make_csaf(true, {v})}});
    run_check();
    CHECK_EQ_INT(fmt_fails(), 0);
    CHECK(!g_tg.empty() && has(g_tg[0].text, "CVSS невідомий"));
}


// ---------------------------------------------------------------------------
// 2. Порядок: найнебезпечніше — повним текстом
// ---------------------------------------------------------------------------
struct Dec {
    const char *num;
    const char *title;
    Strs products;
    double cvss;
    bool exploited;
    int day;
};
// Груднева пачка в порядку, який стрічка має зараз (назви й описи — скорочені власні)
static const std::vector<Dec> kDec = {
    {"280", "Path confusion in GUI", {"FortiWeb"}, 9.8, true, 9},
    {"292", "Concurrent execution in httpd", {"FortiManager", "FortiAnalyzer"}, 7.5, false, 9},
    {"293", "Incorrect comparison in clusterd", {"FortiManager", "FortiAnalyzer"}, 8.2, false, 9},
    {"291", "Missing release of memory in iked", {"FortiOS"}, 7.5, false, 9},
    {"281", "Out-of-bound write", {"FortiMail"}, 7.7, false, 10},
    {"290", "Authentication bypass in administrative interface", {"FortiManager", "FortiAnalyzer"}, 9.6, true, 9},
    {"288", "Denial of service in SSLVPN", {"FortiOS"}, 5.9, false, 9},
    {"294", "Improper authentication in OFTP", {"FortiManager", "FortiAnalyzer"}, 8.3, false, 9},
    {"286", "Improper input validation in agent template", {"FortiSIEM"}, 2.2, false, 9},
    {"295", "Improper limitation of a pathname", {"FortiManager", "FortiAnalyzer"}, 9.8, false, 9},
    {"283", "Multiple improper access control", {"FortiSIEM"}, 7.5, false, 9},
    {"284", "OS command injection in SNMP trap", {"FortiSIEM"}, 8.2, false, 9},
    {"289", "Out of bound write in capwap", {"FortiOS"}, 5.0, false, 9},
    {"287", "Session hijacking in SSO", {"FortiOS"}, 4.9, false, 9},
    {"285", "Stored XSS in administrative interface", {"FortiSIEM"}, 4.2, false, 9},
    {"282", "Unauthenticated resource exhaustion in GUI", {"FortiSandbox"}, 7.3, false, 9},
    {"296", "Weak password recovery", {"FortiAuthenticator"}, 9.1, false, 9},
};
static const Strs kFull = {"280", "290", "295", "296", "294"};
static const Strs kRest = {"293", "284", "292", "291", "283", "288", "289", "287", "285", "286"};

static FeedItem dec_item(const Dec &d)
{
    char score[8];
    snprintf(score, sizeof(score), "%.1f", d.cvss);
    const std::string desc = std::string("Short own description of the problem.") +
                             (d.exploited ? " It was found being exploited\nin the <b>wild</b>." : "");
    Strs aff;
    for (const std::string &p : d.products) {
        aff.push_back(p + " >=7.4.0|<=7.4.5");
    }
    return {std::string("FG-IR-26-") + d.num, d.title, d.day, score, desc,
            make_csaf(false, {{std::string("CVE-2026-10") + d.num, d.products, d.cvss, "", aff, "", "Short summary of the problem."}})};
}

static std::vector<FeedItem> dec_feed(const std::vector<Dec> &d)
{
    std::vector<FeedItem> f;
    for (const Dec &x : d) {
        f.push_back(dec_item(x));
    }
    return f;
}

// Номери оголошень у тексті за порядком (кожне посилання — один раз)
static Strs ids_in(const std::string &t)
{
    Strs o;
    const std::string mark = "\">FG-IR-26-";
    for (size_t p = t.find(mark); p != std::string::npos; p = t.find(mark, p + 1)) {
        o.push_back(t.substr(p + mark.size(), 3));
    }
    return o;
}

static std::string join(const Strs &v)
{
    std::string o;
    for (const std::string &s : v) {
        o += (o.empty() ? "" : " ") + s;
    }
    return o;
}

static uint32_t ref_of(const std::string &num) { return util_fnv1a(("FG-IR-26-" + num).c_str()); }

// Надіслане: повні — за номером у заголовку, зведення — за рядками; refs — рівно ці ж оголошення
static void sent(Strs *full, Strs *rest)
{
    full->clear();
    rest->clear();
    for (const Msg &m : g_tg) {
        Strs ids;
        if (has(m.text, "Ще нові вразливості")) {
            ids = ids_in(m.text);
            rest->insert(rest->end(), ids.begin(), ids.end());
        } else {
            ids.push_back(m.text.substr(m.text.find("<b>FG-IR-26-") + 12, 3));
            full->push_back(ids[0]);
        }
        std::vector<uint32_t> want;
        for (const std::string &i : ids) {
            want.push_back(ref_of(i));
        }
        CHECK(want == m.refs);
    }
}

static void check_december(std::vector<Dec> d)
{
    reset();
    set_feed(dec_feed(d));
    run_check();
    Strs full, rest;
    sent(&full, &rest);
    CHECK_EQ_STR(join(full), join(kFull));
    CHECK_EQ_STR(join(rest), join(kRest));
    CHECK_EQ_INT(s_known_n, 17);
    CHECK_EQ_INT(s_inflight_n, 0);
    g_tg.clear();
    g_tg_done = 0;
    run_check();
    CHECK_EQ_INT(g_tg.size(), 0);
}

static void test_order_now() { check_december(kDec); }
static void test_order_title()
{
    std::vector<Dec> d = kDec;
    std::sort(d.begin(), d.end(), [](const Dec &a, const Dec &b) { return strcmp(a.title, b.title) < 0; });
    check_december(d);
}
static void test_order_random()
{
    std::mt19937 rnd(26);
    std::vector<Dec> d = kDec;
    for (int i = 0; i < 20; i++) {
        std::shuffle(d.begin(), d.end(), rnd);
        check_december(d);
    }
}

static void test_order_ties()
{
    // Однаковий бал: новіша дата, далі більший номер (як число, а не як текст); невідомий бал — останнім
    std::vector<FeedItem> f;
    const struct {
        const char *num;
        double cvss;
        int day;
    } k[] = {{"999", 7.0, 9}, {"998", 7.0, 10}, {"997", -1, 11}, {"996", 0.0, 1}, {"1000", 7.0, 9}};
    for (const auto &x : k) {
        Dec d = {x.num, "Title", {"FortiOS"}, x.cvss, false, x.day};
        FeedItem i = dec_item(d);
        if (x.cvss < 0) {
            i.cvss = "";
        }
        f.push_back(i);
    }
    reset();
    set_feed(f);
    run_check();
    std::string got;
    for (const Msg &m : g_tg) {
        const size_t p = m.text.find("<b>FG-IR-26-") + 12;
        got += m.text.substr(p, m.text.find("</b>", p) - p) + " ";
    }
    CHECK_EQ_STR(got, "998 1000 999 996 997 ");
}

static void test_overflow_line()
{
    reset();
    std::vector<Dec> d = kDec;
    for (Dec &x : d) {
        x.exploited = true;
        if (std::string(x.num) != "290" && x.products[0] != "FortiMail") {
            x.cvss = 9.9;   // 290 опиняється у зведенні
        }
    }
    std::vector<FeedItem> f = dec_feed(d);
    // Найдовший рядок: усі продукти, три платформи FortiClient, назва з екрануванням
    Strs all;
    for (int p = 0; p < kProductCount; p++) {
        if (p != kFortiClient) {
            all.push_back(kProducts[p].csaf);
        }
    }
    all.insert(all.end(), {"FortiClientWindows", "FortiClientMac", "FortiClientLinux"});
    std::string title;
    while (title.size() < 190) {
        title += "&lt;long&gt; ";
    }
    f.push_back(dec_item({"100", title.c_str(), all, 1.0, false, 9}));
    f.push_back(dec_item({"101", "Unknown score", {"FortiPAM"}, -1, false, 9}));
    f.back().cvss = "";
    set_feed(f);
    run_check();
    std::string t;
    for (const Msg &m : g_tg) {
        if (has(m.text, "Ще нові вразливості")) {
            t += m.text;
        }
        CHECK(util_tg_visible_len(m.text.c_str()) <= cfg::kTgVisibleMax);
    }
    CHECK(has(t, "• 🔥🔴 9.6 <a href=\"https://fortiguard.fortinet.com/psirt/FG-IR-26-290\">FG-IR-26-290</a> · FortiManager, "
                 "FortiAnalyzer — Authentication bypass in administrative interface\n"));
    CHECK(has(t, "FG-IR-26-100</a> · FortiOS, FortiSwitchOS, FortiClient (Windows, macOS, Linux), FortiAuthenticator, "
                 "FortiManager, FortiNAC-F, FortiWeb, FortiAnalyzer, FortiSIEM, FortiPAM, FortiSOAR — &lt;long&gt; "));
    CHECK(has(t, "\n• ⚪ <a href=\"https://fortiguard.fortinet.com/psirt/FG-IR-26-101\">FG-IR-26-101</a> · FortiPAM — Unknown score\n"));
}

static void test_exploited()
{
    // Фраза — після 700-го байта опису
    reset();
    Dec d = kDec[3];
    FeedItem i = dec_item(d);
    i.desc = std::string(900, 'x') + " This was exploited in the wild.";
    set_feed({i});
    run_check();
    CHECK(!g_tg.empty() && has(g_tg[0].text, "🔥"));
    CHECK_EQ_INT(s_recent_n[kFortiOS], 1);
    CHECK_EQ_INT(s_recent[kFortiOS][0].exploited, 1);
    // Фраза — лише в CSAF (з переносом рядка і тегом), «останні» вже мають це оголошення зі списку FortiGuard
    reset();
    i = dec_item(d);
    i.csaf = make_csaf(true, {{"CVE-2026-1", {"FortiOS"}, 7.5, "HIGH", {"FortiOS 7.4.1"}, "",
                               "Short summary of it.<br/>This issue is under active\nexploitation."}});
    set_feed({i});
    s_recent_n[kFortiOS] = 1;
    s_recent[kFortiOS][0] = {};
    util_copy(s_recent[kFortiOS][0].id, sizeof(s_recent[kFortiOS][0].id), "FG-IR-26-291");
    run_check();
    CHECK(!g_tg.empty() && has(g_tg[0].text, "🔥"));
    CHECK_EQ_INT(s_recent[kFortiOS][0].exploited, 1);
    // Ніде не згадано
    reset();
    set_feed({dec_item(d)});
    run_check();
    CHECK(!g_tg.empty() && !has(g_tg[0].text, "🔥"));
}

// Формулювання Fortinet: 🔥 — лише коли про атаки сказано ствердно
static void test_exploited_phrases()
{
    const char *const yes[] = {
        "Fortinet is aware of an instance where this vulnerability was exploited, and recommends immediately validating your systems.",
        "At this time one issue (FG-IR-23-097) may have been exploited in a limited number of cases",
        "Reports have shown this vulnerability to be exploited in the wild.",
        "This vulnerability was found being exploited in the wild on FortiManager",
        "This vulnerability is currently under active exploitation.",
        "FortiOS 7.4.8 was exploited by an unknown actor.",
        "The issue is not enabled by default. It has been exploited since May.",
        "Several devices were exploited.",
        "It is ACTIVELY <b>being\n exploited</b>!",
        "Fortinet has observed exploitation in the wild",
        "The flaw was&nbsp;exploited.",
        "The flaw was&amp;nbsp;exploited.",
        "The flaw was\xC2\xA0""exploited.",
        "Is it not known? It was exploited.",
        "A specific identified device was exploited.",   // «specific», «identified» — не «if»
    };
    const char *const no[] = {
        "Practical exploit code for this vulnerability was found in the wild.",
        "Fortinet is not aware of any instance where this vulnerability was exploited.",
        "Fortinet is not aware of this vulnerability being exploited in the wild.",
        "There is no evidence, at this time, that this vulnerability has been exploited.",
        "This vulnerability is not known to be exploited in the wild.",
        "This vulnerability has not been exploited.",
        "There is no active exploitation of this issue.",
        "Fortinet is unaware of any active exploitation of this issue.",
        "If you suspect the device has been exploited, contact support.",
        "Check whether the appliance was exploited using the following commands.",
        "To prevent this vulnerability from being exploited, disable the feature.",
        "In order for this vulnerability to be exploited, SSL-VPN must be enabled.",
        "The issue is not actively exploited.",
        "This has never been exploited.",
        "No reports of it being exploited.",
        "It is not being exploited.",
        "The device, if it was exploited, must be reset.",
        "There is no evidence in 7.4.8 that it was exploited.",   // крапки у версії речення не розривають
        "",
    };
    for (const char *t : yes) {
        if (!text_exploited(t, strlen(t))) {
            printf("  без 🔥: %s\n", t);
        }
        CHECK(text_exploited(t, strlen(t)));
    }
    for (const char *t : no) {
        if (text_exploited(t, strlen(t))) {
            printf("  хибна 🔥: %s\n", t);
        }
        CHECK(!text_exploited(t, strlen(t)));
    }
}

static void test_queue_full()
{
    for (bool later : {false, true}) {
        reset();
        set_feed(dec_feed(kDec));
        g_tg_room = 2;
        g_tg_later = later;
        run_check();
        Strs full, rest;
        sent(&full, &rest);
        CHECK_EQ_STR(join(full), "280 290");
        CHECK(rest.empty());
        CHECK_EQ_INT(s_known_n, later ? 2 : 4);   // 281, 282 — не за фільтром
        g_tg_room = SIZE_MAX;
        run_check();   // доставку перших двох (later) ще не підтверджено — вдруге не надсилати
        sent(&full, &rest);
        CHECK_EQ_STR(join(full), "280 290 295 296 294 293 284");
        CHECK_EQ_STR(join(rest), "292 291 283 288 289 287 285 286");
        tg_deliver();
        CHECK_EQ_INT(s_known_n, 17);
        CHECK_EQ_INT(s_inflight_n, 0);
    }
    // Не вмістилося лише зведення
    reset();
    set_feed(dec_feed(kDec));
    g_tg_room = 5;
    run_check();
    g_tg_room = SIZE_MAX;
    run_check();
    Strs full, rest;
    sent(&full, &rest);
    CHECK_EQ_INT(std::set<std::string>(full.begin(), full.end()).size() + std::set<std::string>(rest.begin(), rest.end()).size(), 15);
    CHECK_EQ_INT(full.size() + rest.size(), 15);
}

static void test_low_memory()
{
    // Пам'яті — лише на робочий розбір і два повних: решта найважливіших — на початку зведення, нічого не губиться
    reset();
    set_feed(dec_feed(kDec));
    g_alloc_size = sizeof(Advisory);
    g_alloc_left = 3;
    run_check();
    Strs full, rest;
    sent(&full, &rest);
    CHECK(full.size() <= 5);
    CHECK_EQ_INT(full.size() + rest.size(), 15);
    Strs all = kFull;
    all.insert(all.end(), kRest.begin(), kRest.end());
    Strs left;
    for (const std::string &i : all) {
        if (std::find(full.begin(), full.end(), i) == full.end()) {
            left.push_back(i);
        }
    }
    CHECK_EQ_STR(join(rest), join(left));
}

static void test_feed_duplicate()
{
    reset();
    set_feed({dec_item(kDec[0]), dec_item(kDec[1]), dec_item(kDec[0])});
    run_check();
    CHECK_EQ_INT(g_tg.size(), 2);
    CHECK_EQ_STR(run_check(), "Вразливості: нових вразливостей не виявлено");
}

static void test_burst()
{
    reset();
    CHECK(psirt_test_burst(35));
    int lines = 0;
    for (const Msg &m : g_tg) {
        CHECK(util_tg_visible_len(m.text.c_str()) <= cfg::kTgVisibleMax);
        lines += count(m.text, "\">FG-IR-99-");
    }
    CHECK_EQ_INT(lines, 30);
}

// ---------------------------------------------------------------------------
// 3. Переліки версій і CVE — без тихого обрізання
// ---------------------------------------------------------------------------
// Рядки розділу повідомлення «title» (до порожнього рядка)
static Strs section(const std::string &t, const std::string &title)
{
    Strs o;
    const std::string h = "<b>" + title + "</b>\n";
    size_t p = t.find(h);
    if (p == std::string::npos) {
        return o;
    }
    p += h.size();
    while (p < t.size() && t[p] != '\n') {
        const size_t e = t.find('\n', p);
        o.push_back(t.substr(p, e - p));
        p = e + 1;
    }
    return o;
}

static const char *const kAffTitle = "Уражені версії:";
static const char *const kFixTitle = "Виправлення:";

// Одне оголошення -> текст сповіщення
static std::string one_message(const std::vector<Vuln> &v, const std::string &desc = "Short text.")
{
    reset();
    set_feed({{"FG-IR-26-900", "Test title", 9, "5.7", desc, make_csaf(true, v)}});
    run_check();
    CHECK_EQ_INT(g_tg.size(), 1);
    const std::string t = g_tg.empty() ? "" : g_tg[0].text;
    CHECK(util_tg_visible_len(t.c_str()) <= cfg::kTgVisibleMax);
    CHECK(t.size() < cfg::kTgMsgSize);
    CHECK(has(t, "📄 <a href=\"https://fortiguard.fortinet.com/psirt/FG-IR-26-900\">Стаття FortiGuard PSIRT FG-IR-26-900</a>"));
    return t;
}

// Продукт -> гілки "7.0", "7.1", … (по рядку уражених версій і виправлень на гілку), окремою вразливістю на продукт
static std::vector<Vuln> many(const Strs &products, int branches, const std::string &summary)
{
    std::vector<Vuln> o;
    for (const std::string &p : products) {
        Vuln v = {"CVE-2026-1", {p}, 5.7, "MEDIUM", {}, "", summary};
        for (int b = 0; b < branches; b++) {
            const std::string br = "7." + std::to_string(b);
            v.affected.push_back(p + " >=" + br + ".0|<=" + br + ".12");
            v.fixed += (b ? "\n" : "") + p + " " + br + ": Upgrade to " + br + ".13 or above";
        }
        o.push_back(v);
    }
    return o;
}

static const std::string kLongText = [] {
    std::string s;
    while (s.size() < 600) {
        s += "Long description of the problem. ";
    }
    return s;
}();

static void test_lists_122()
{
    // FG-IR-25-122 (OpenSSH): продукти й версії — як у справжньому CSAF
    const std::string mig = ": Migrate to a fixed release", na = ": Not Applicable";
    const std::string t = one_message({
        {"CVE-2025-26466", {"FortiADC"}, 5.7, "MEDIUM", {"FortiADC 7.6.1"}, "FortiADC 7.6: Upgrade to 7.6.2 or above", ""},
        {"CVE-2025-26466", {"FortiAnalyzer"}, 5.7, "MEDIUM",
         {"FortiAnalyzer >=7.6.0|<=7.6.2", "FortiAnalyzer >=7.4.3|<=7.4.6", "FortiAnalyzer >=7.2.5|<=7.2.10",
          "FortiAnalyzer >=7.0.12|<=7.0.16", "FortiAnalyzer >=6.4.14|<=6.4.15"},
         "FortiAnalyzer 7.6: Upgrade to 7.6.3 or above\nFortiAnalyzer 7.4: Upgrade to 7.4.7 or above\n"
         "FortiAnalyzer 7.2: Upgrade to 7.2.11 or above\nFortiAnalyzer 7.0" + mig + "\nFortiAnalyzer 6.4" + mig, kLongText},
        {"CVE-2025-26466", {"FortiManager"}, 5.7, "MEDIUM",
         {"FortiManager >=7.6.0|<=7.6.2", "FortiManager >=7.4.3|<=7.4.6", "FortiManager >=7.2.5|<=7.2.10",
          "FortiManager >=7.0.12|<=7.0.16"},
         "FortiManager 7.6: Upgrade to 7.6.3 or above\nFortiManager 7.4: Upgrade to 7.4.7 or above\n"
         "FortiManager 7.2: Upgrade to 7.2.11 or above\nFortiManager 7.0" + mig, ""},
        {"CVE-2025-26466", {"FortiSwitch"}, 5.7, "MEDIUM",
         {"FortiSwitch >=7.6.0|<=7.6.4", "FortiSwitch >=7.4.4|<=7.4.7", "FortiSwitch >=7.2.8|<=7.2.10"},
         "FortiSwitch 7.6: Upgrade to 7.6.5 or above\nFortiSwitch 7.4: Upgrade to 7.4.8 or above\n"
         "FortiSwitch 7.2" + mig + "\nFortiSwitch 7.0" + na, ""},
        {"CVE-2025-26466", {"FortiWeb"}, 5.7, "MEDIUM",
         {"FortiWeb >=7.6.0|<=7.6.4", "FortiWeb >=7.4.3|<=7.4.8", "FortiWeb >=7.2.8|<=7.2.13"},
         "FortiWeb 8.0" + na + "\nFortiWeb 7.6: Upgrade to 7.6.5 or above\nFortiWeb 7.4: Upgrade to 7.4.9 or above\n"
         "FortiWeb 7.2" + mig + "\nFortiWeb 7.0" + na + "\nFortiWeb 6.4" + na, ""},
    });
    CHECK_EQ_INT(section(t, kAffTitle).size(), 15);
    CHECK_EQ_INT(section(t, kFixTitle).size(), 19);
    CHECK(has(t, "• FortiWeb 6.4: Not Applicable\n"));
    CHECK(!has(t, "повністю у статті"));
    CHECK(has(t, "CVE: CVE-2025-26466\n"));
}

static void test_lists_30()
{
    const std::string t = one_message(
        many({"FortiOS", "FortiManager", "FortiAnalyzer", "FortiSwitch", "FortiWeb", "FortiAuthenticator"}, 5, kLongText));
    CHECK_EQ_INT(section(t, kAffTitle).size(), 30);
    CHECK_EQ_INT(section(t, kFixTitle).size(), 30);
    CHECK(has(t, "• FortiAuthenticator 7.4.0 – 7.4.12\n"));
    CHECK(!has(t, "повністю у статті"));
}

static void test_lists_77()
{
    Strs all;
    for (int p = 0; p < kProductCount; p++) {
        all.push_back(p == kFortiClient ? "FortiClientWindows" : kProducts[p].csaf);
    }
    const std::string t = one_message(many(all, 7, kLongText));
    // Заголовок — усі 11 продуктів
    CHECK(has(t, "Нова вразливість FortiOS, FortiSwitchOS, FortiClient (Windows), FortiAuthenticator, FortiManager, "
                 "FortiNAC-F, FortiWeb, FortiAnalyzer, FortiSIEM, FortiPAM, FortiSOAR</b>"));
    for (const char *title : {kAffTitle, kFixTitle}) {
        Strs l = section(t, title);
        CHECK(!l.empty());
        if (l.empty()) {
            continue;
        }
        int n = 0;
        CHECK_EQ_INT(sscanf(l.back().c_str(), "… і ще %d — повністю у статті", &n), 1);
        CHECK(has(l.back(), "повністю у статті"));
        CHECK_EQ_INT(l.size() - 1 + n, 77);
        CHECK_EQ_INT(std::set<std::string>(l.begin(), l.end()).size(), l.size());
        for (size_t i = 0; i < all.size(); i++) {   // спершу — по рядку на продукт, у порядку переліку
            CHECK(i < l.size() && has(l[i], "• " + all[i] + " 7.0"));
        }
        CHECK(l.size() > 15);   // місце не марнується: крім обов'язкових рядків є й інші
    }
}

static void test_lists_over_buffer()
{
    // Рядків більше, ніж вміщує буфер, і всі повторюються у двох вразливостях: N однаково точне
    std::vector<Vuln> v = many({"FortiAuthenticator"}, 130, "");
    v.push_back(v[0]);
    const std::string t = one_message(v);
    for (const char *title : {kAffTitle, kFixTitle}) {
        const Strs l = section(t, title);
        int n = 0;
        CHECK(!l.empty() && sscanf(l.back().c_str(), "… і ще %d", &n) == 1);
        CHECK_EQ_INT(l.size() - 1 + n, 130);
    }
}

static void test_cves()
{
    const auto msg = [](int n) {
        std::vector<Vuln> v;
        for (int i = 0; i < n; i++) {
            Vuln x = kV296;
            x.cve = "CVE-2026-1" + std::to_string(10000 + i);
            v.push_back(x);
        }
        v.push_back(v[0]);   // повтор
        const std::string t = one_message(v);
        const size_t p = t.find("CVE: ");
        return p == std::string::npos ? std::string() : t.substr(p, t.find('\n', p) - p);
    };
    const std::string ten = "CVE: CVE-2026-110000, CVE-2026-110001, CVE-2026-110002, CVE-2026-110003, CVE-2026-110004, "
                            "CVE-2026-110005, CVE-2026-110006, CVE-2026-110007, CVE-2026-110008, CVE-2026-110009";
    CHECK_EQ_STR(msg(10), ten);
    CHECK_EQ_STR(msg(11), ten + " і ще 1");
    CHECK_EQ_STR(msg(30), ten + " і ще 20");
    CHECK_EQ_STR(msg(90), ten + " і ще 80");   // більше, ніж вміщує буфер
    // Коротший номер — не частина довшого
    std::vector<Vuln> v = {kV296, kV296};
    v[0].cve = "CVE-2026-12345";
    v[1].cve = "CVE-2026-1234";
    CHECK(has(one_message(v), "CVE: CVE-2026-12345, CVE-2026-1234\n"));
}

static void test_short_desc_first()
{
    // Задовге — спершу коротшає опис, переліки ще повні
    const Strs p = {"FortiOS", "FortiManager", "FortiAnalyzer", "FortiSwitch", "FortiWeb", "FortiAuthenticator"};
    bool shortened = false;
    for (int b = 5; b <= 10; b++) {
        const std::string t = one_message(many(p, b, kLongText));
        const size_t a = t.find("<i>"), e = t.find("</i>");
        const size_t desc = a == std::string::npos ? 0 : e - a;
        if (desc < 300) {
            shortened = true;
        }
        if (has(t, "повністю у статті")) {
            CHECK_EQ_INT(desc, 0);
        }
    }
    CHECK(shortened);
}

// ---------------------------------------------------------------------------
// 4. Чи зачіпає вразливість версії обладнання
// ---------------------------------------------------------------------------
// Файл фікстури test/host/data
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

static void set_hw(int p, const char *vers) { util_copy(s_rep.ver[p], sizeof(s_rep.ver[p]), vers); }

// Рядки «Впливає на» / ✅ / ❔ для CSAF json і введених версій
static std::string hw_of(const std::string &json)
{
    hw_load();
    Adv x;
    parse_csaf(json.c_str(), x.a);
    char b[cfg::kPsirtHwLen] = "";
    hw_lines(x.a->mask, x.a->hw, false, b, sizeof(b));
    return b;
}

static std::string hw_rows(const Strs &rows)
{
    return hw_of(make_csaf(false, {{"CVE-2026-1", {}, 5.0, "", rows, "", ""}}));
}

static void test_hw_table()
{
    reset();
    const std::string hit = "Впливає на: ", no = "✅ Не в переліку уражених: ", unk = "❔ Не вдалося перевірити: ",
                      see = " — дивіться статтю\n";
    set_hw(kFortiOS, "7.6.9, 7.4.14, 8.0.1");
    CHECK_EQ_STR(hw_of(data_file("csaf-26-182.json")), hit + "FortiOS 7.6.9, 7.4.14\n" + no + "FortiOS 8.0.1\n");
    set_hw(kFortiOS, "7.6.9");
    CHECK_EQ_STR(hw_rows({"FortiOS >=8.0.0|<=8.0.3"}), no + "FortiOS 7.6.9\n");
    set_hw(kFortiOS, "");
    set_hw(kFortiWeb, "7.2.12, 7.4.9");
    CHECK_EQ_STR(hw_of(data_file("csaf-25-122.json")), hit + "FortiWeb 7.2.12\n" + no + "FortiWeb 7.4.9\n");
    CHECK_EQ_STR(hw_rows({"FortiWeb >=7.4.3|<=7.4.8", "FortiWeb 7.2.8 and above"}),
                 hit + "FortiWeb 7.2.12\n" + no + "FortiWeb 7.4.9\n");
    set_hw(kFortiWeb, "");
    set_hw(kFortiSoar, "7.6.2, 7.4.1");
    CHECK_EQ_STR(hw_of(data_file("csaf-26-101.json")), hit + "FortiSOAR 7.6.2\n" + no + "FortiSOAR 7.4.1\n");
    // Числа, а не рядки: 7.4.9 < 7.4.13
    set_hw(kFortiOS, "7.4.9, 7.4.13, 7.4.14");
    CHECK_EQ_STR(hw_rows({"FortiOS >=7.4.10|<=7.4.13"}), hit + "FortiOS 7.4.13\n" + no + "FortiOS 7.4.9, 7.4.14\n");
    // Незнайомі форми — «не знаю», якщо інший рядок не каже «так»
    set_hw(kFortiOS, "7.4.9");
    for (const char *s : {"FortiOS 7.4", "FortiOS 7.4.x", "FortiOS 7.4.9 build 5", "FortiOS >=7.4|<=7.6", "FortiOS FIPS 7.4.1",
                          "FortiOS", "FortiOS >=7.4.0|", "FortiOS >=7.2.0", "FortiOS 7.4.1 and below", "FortiOS 7.4.9.1",
                          "FortiOS-6K7K >=7.0.0|<=7.6.9"}) {
        const bool ok_end = !strcmp(s, "FortiOS >=7.4.0|");   // зайва «|» у кінці — межа без верхньої у тій самій гілці
        CHECK_EQ_STR(hw_rows({s}), ok_end ? hit + "FortiOS 7.4.9\n" : unk + "FortiOS 7.4.9" + see);
        CHECK_EQ_STR(hw_rows({s, "FortiOS 7.4 all versions"}), hit + "FortiOS 7.4.9\n");
    }
    CHECK_EQ_STR(hw_rows({"FortiOS-6K7K >=7.0.0|<=7.6.9", "FortiOS 7.2.1"}), no + "FortiOS 7.4.9\n");
    CHECK_EQ_STR(hw_rows({"FortiOS >=7.4.0|<7.4.9"}), no + "FortiOS 7.4.9\n");
    CHECK_EQ_STR(hw_rows({"FortiOS >=7.5.0"}), no + "FortiOS 7.4.9\n");
    // Версій ураженого продукту не введено
    CHECK_EQ_STR(hw_rows({"FortiWeb 7.4.1"}), "");
    // FortiClient — лише вибрані платформи
    set_hw(kFortiClient, "7.4.3");
    g_fct_plat = 1;
    CHECK_EQ_STR(hw_rows({"FortiClientWindows >=7.4.0|<=7.4.5", "FortiClientMac 7.2.1"}), hit + "FortiClient 7.4.3\n");
    CHECK_EQ_STR(hw_rows({"FortiClientMac >=7.4.0|<=7.4.5", "FortiClientWindows 7.2.1"}), no + "FortiClient 7.4.3\n");
    // Кілька продуктів
    set_hw(kFortiMgr, "7.4.7");
    CHECK_EQ_STR(hw_rows({"FortiOS 7.4 all versions", "FortiManager 7.4.7"}), hit + "FortiOS 7.4.9; FortiManager 7.4.7\n");
}

// Повідомлення з даними про обладнання — власнику і в групу той самий текст
static void test_hw_message()
{
    reset();
    set_hw(kFortiOS, "7.4.77, 7.6.66");
    set_hw(kFortiWeb, "8.0.55");
    set_feed({
        {"FG-IR-26-501", "Both", 9, "9.0", "Text.", make_csaf(true, {{"CVE-2026-1", {}, 9.0, "", {"FortiOS 7.4 all versions"}, "", ""}})},
        {"FG-IR-26-278", "FortiWeb stub", 9, "", "FortiWeb text.", data_file("csaf-26-278.json")},
        {"FG-IR-26-502", "No CSAF for FortiWeb", 9, "5.0", "Text.", "{}"},
    });
    g_web.erase(std::string(cfg::kPsirtCsafPrefix) + "FG-IR-26-502.json");
    for (int i = 0; i < cfg::kPsirtCsafRetries; i++) {
        run_check();
    }
    CHECK_EQ_INT(g_tg.size(), 3);
    if (g_tg.size() != 3) {
        return;
    }
    CHECK(has(g_tg[0].text, "🚨 <b>Нова вразливість FortiOS</b>\nВпливає на: FortiOS 7.4.77\n"
                            "✅ Не в переліку уражених: FortiOS 7.6.66\n\n<b>FG-IR-26-501"));
    CHECK(has(g_tg[1].text, "❔ Не вдалося перевірити: FortiWeb 8.0.55 — дивіться статтю\n"));
    CHECK(has(g_tg[2].text, "❔ Не вдалося перевірити: FortiWeb 8.0.55 — дивіться статтю\n"));
    CHECK(!has(all_text(), "🎯"));
    // «Телеграм тест» — ті самі рядки
    CHECK(psirt_request_test(kFortiOS));
    psirt_poll_test();
    CHECK(has(g_tg.back().text, "🧪") && has(g_tg.back().text, "Впливає на: FortiOS 7.4.77\n✅ Не в переліку уражених: FortiOS 7.6.66\n"));
}

static void test_hw_overflow()
{
    reset();
    std::vector<FeedItem> f = dec_feed(kDec);
    // Найнижчий бал, але зачіпає введену версію — перше, повним текстом; друге таке — теж
    set_hw(kFortiSiem, "7.4.3");
    set_hw(kFortiOS, "7.4.4");
    set_feed(f);
    run_check();
    Strs full, rest;
    sent(&full, &rest);
    CHECK_EQ_STR(join(full), "284 291 283 288 289");
    CHECK_EQ_STR(join(rest), "287 285 286 280 290 295 296 294 293 292");
    const std::string t = all_text();
    CHECK_EQ_INT(count(t, "\n• 🟡 4.9 <a"), 1);
    CHECK_EQ_INT(count(t, "Впливає на: "), 8);
    CHECK(!has(t, "🎯"));
    // Зведення: рядок — під записом, який зачіпає введені версії, і лише там
    std::string ov;
    for (const Msg &m : g_tg) {
        ov += has(m.text, "Ще нові вразливості") ? m.text : "";
    }
    CHECK_EQ_INT(count(ov, "\n  Впливає на: FortiSIEM 7.4.3\n") + count(ov, "\n  Впливає на: FortiOS 7.4.4\n"), 3);
    CHECK_EQ_INT(count(ov, "Впливає на"), 3);
    CHECK(ov.find("Впливає на") < ov.find("FG-IR-26-280") && ov.rfind("Впливає на") < ov.find("FG-IR-26-280"));
}

// Усі версії й продукти: рядок «Впливає на» — у кожному виді повідомлень, ліміт Telegram дотримано
static void test_hw_all()
{
    reset();
    std::vector<FeedItem> f;
    for (int p = 0; p < kProductCount; p++) {
        char v[40];
        snprintf(v, sizeof(v), "91.%d.71, 92.%d.72, 93.%d.73", p, p, p);
        set_hw(p, v);
    }
    std::string big;
    while (big.size() < 180) {
        big += "Long title ";
    }
    for (int i = 0; i < 70; i++) {   // зведення на кілька частин
        Strs aff;
        for (int p = 0; p < kProductCount; p++) {
            const char *n = p == kFortiClient ? "FortiClientMac" : kProducts[p].csaf;
            aff.push_back(std::string(n) + " >=91.0.0|<=92.99.0");
            aff.push_back(std::string(n) + " strange form");
        }
        f.push_back({"FG-IR-26-" + std::to_string(200 + i), big, 9, "5.0", "Text.",
                     make_csaf(true, {{"CVE-2026-1", {}, 5.0, "", aff, "", ""}})});
    }
    set_feed(f);
    run_check();
    CHECK(psirt_request_test(kFortiWeb));
    psirt_poll_test();
    CHECK(g_tg.size() > 8);
    CHECK(has(g_tg.back().text, "🧪"));
    int marks = 0;
    for (const Msg &m : g_tg) {
        marks += count(m.text, "Впливає на: ");
        CHECK(util_tg_visible_len(m.text.c_str()) <= cfg::kTgVisibleMax);
        CHECK(m.text.size() < cfg::kTgMsgSize);
    }
    CHECK_EQ_INT(marks, 71);
}

static void test_fmt_affected()
{
    reset();
    set_feed({{"FG-IR-26-101", "Token replay", 9, "6.0", "Text.", data_file("csaf-26-101.json")}});
    run_check();
    CHECK_EQ_INT(g_tg.size(), 1);
    const std::string t = g_tg.empty() ? "" : g_tg[0].text;
    CHECK(has(t, "• FortiSOAR on-premise 7.6.0 – 7.6.3\n"));
    CHECK(has(t, "• FortiSOAR on-premise 7.5.0 – 7.5.2\n"));
    CHECK(!has(t, "PaaS"));
    const struct {
        const char *in, *out;
    } k[] = {{"FortiOS >=7.6.0|<=7.6.7", "FortiOS 7.6.0 – 7.6.7"}, {"FortiOS 8.0.0", "FortiOS 8.0.0"},
             {"FortiOS 7.0 all versions", "FortiOS 7.0 (усі версії)"}, {"FortiWeb 7.2.8 and above", "FortiWeb 7.2.8 and above"},
             {"FortiOS >=7.6.0", "FortiOS 7.6.0+"}, {"FortiOS-6K7K >=7.0.1|<=7.0.2", "FortiOS-6K7K 7.0.1 – 7.0.2"}};
    for (const auto &c : k) {
        char b[96];
        fmt_affected(c.in, b, sizeof(b));
        CHECK_EQ_STR(b, c.out);
    }
}

// ---------------------------------------------------------------------------
// 5. Оновлені вразливості
// ---------------------------------------------------------------------------
// Перезапуск плати: у пам'яті — лише те, що в NVS
static void reboot()
{
    free(s_known);
    free(s_hw);
    free(s_rev);
    free(s_rev_fly);
    free(s_kev_sent);
    free(s_kev_fly);
    s_kev_sent = nullptr;
    s_known_n = 0;
    s_inflight_n = 0;
    memset(s_fail, 0, sizeof(s_fail));
    psirt_init();
    s_csaf_ms = g_timer_us / 1000;
    g_tg.clear();
    g_tg_done = 0;
    g_tg_later = false;
}

static std::string csaf_of(double score, const Strs &aff, const std::string &fix, const std::string &sum = "Short.")
{
    return make_csaf(true, {{"CVE-2026-7", {}, score, "", aff, fix, sum}});
}

static const std::string kUpd = "🔄 <b>Оновлені вразливості (";

static void test_rev_upgrade()
{
    // 1.1.0 -> 1.2.0: оголошення відомі, ключа ps_rev немає — усе мовчки
    reset();
    s_rev_ready = false;
    std::vector<FeedItem> f = dec_feed(kDec);
    for (size_t i = 0; i < f.size(); i++) {
        f[i].rev = i % 2 ? "2026-12-09" : "2026-12-18";
        known_add(util_fnv1a(f[i].id.c_str()));
    }
    f.push_back({"FG-IR-26-278", "Stub FortiOS", 10, "", "Text.", data_file("csaf-26-278.json"), "2026-12-14"});
    known_add(util_fnv1a("FG-IR-26-278"));
    save_state();
    set_feed(f);
    run_check();
    CHECK_EQ_INT(g_tg.size(), 0);
    CHECK_EQ_INT(g_nvs["ps_rev"].size(), f.size() * 20);
    int csaf = 0;
    for (size_t i = 0; i < s_rev_n; i++) {
        csaf += (s_rev[i].flags & kRevCsaf) != 0;
    }
    CHECK_EQ_INT(csaf, f.size());
    run_check();
    reboot();
    run_check();
    CHECK_EQ_INT(g_tg.size(), 0);
    // CSAF недоступний під час заповнення: 3 спроби, далі — зі стрічки; теж мовчки
    reset();
    s_rev_ready = false;
    for (const FeedItem &i : f) {
        known_add(util_fnv1a(i.id.c_str()));
    }
    set_feed(f);
    for (const FeedItem &i : f) {
        g_web.erase(std::string(cfg::kPsirtCsafPrefix) + i.id + ".json");
    }
    run_check();
    CHECK_EQ_INT(g_tg.size(), 0);
    CHECK_EQ_INT(s_rev_n, f.size());
    CHECK_EQ_INT(g_health.size(), 1 + cfg::kPsirtSeedFailMax);   // стрічка + три невдалі CSAF
    // «Забути вразливості» — стерти й заповнити знову мовчки
    psirt_reset_history();
    set_feed(f);
    run_check();
    CHECK_EQ_INT(g_tg.size(), 0);
    CHECK_EQ_INT(s_rev_n, f.size());
    // Відкат на 1.1.0 і назад: оголошення, які бачила лише стара прошивка й ніхто не переглядав, — мовчки
    s_rev_n = 0;
    for (FeedItem &i : f) {
        i.rev = "2026-12-" + std::string(i.day < 10 ? "0" : "") + std::to_string(i.day);
    }
    set_feed(f);
    run_check();
    CHECK_EQ_INT(g_tg.size(), 0);
    CHECK_EQ_INT(s_rev_n, f.size());
}

static void test_rev_message()
{
    reset();
    set_hw(kFortiWeb, "8.0.5");
    FeedItem w = {"FG-IR-26-280", "Path confusion in GUI", 9, "9.8", "Text.", csaf_of(9.8, {"FortiWeb >=8.0.2|<=8.0.5"}, "FortiWeb 8.0: Upgrade to upcoming 8.0.6"), "2026-12-09"};
    FeedItem o = {"FG-IR-26-182", "Double free", 9, "2.1", "Text.",
                  csaf_of(2.1, {"FortiOS >=7.6.0|<=7.6.6", "FortiOS 7.4 all versions", "FortiOS 7.2 all versions", "FortiSwitch >=7.6.0|<=7.6.6", "FortiSwitch 7.4 all versions"}, ""), "2026-12-09"};
    FeedItem a = {"FG-IR-26-300", "Only text", 9, "6.5", "Text.", csaf_of(6.5, {"FortiOS 7.4.1", "FortiOS 7.4.3"}, "FortiOS 7.4: A\nFortiOS 7.2: B"), "2026-12-09"};
    FeedItem b = {"FG-IR-26-301", "Score", 9, "6.5", "Text.", csaf_of(6.5, {"FortiPAM 1.9.1"}, ""), "2026-12-09"};
    FeedItem m = {"FG-IR-26-302", "Mail", 9, "6.5", "Text.", csaf_of(6.5, {"FortiMail 1.9.1"}, ""), "2026-12-09"};
    set_feed({w, o, a, b, m});
    run_check();
    CHECK_EQ_INT(g_tg.size(), 4);
    CHECK_EQ_INT(s_rev_n, 5);
    g_tg.clear();
    g_tg_done = 0;
    run_check();
    CHECK_EQ_INT(g_tg.size(), 0);

    w.csaf = csaf_of(9.8, {"FortiWeb >=8.0.2|<=8.0.5"}, "FortiWeb 8.0: Upgrade to 8.0.6 or above", "It is under active exploitation.");
    o.csaf = csaf_of(2.1, {"FortiOS >=7.6.0|<=7.6.9", "FortiOS 7.4 all versions", "FortiOS 7.2 all versions", "FortiSwitch >=7.6.0|<=7.6.6", "FortiSwitch 7.4 all versions"}, "");
    a.csaf = csaf_of(6.5, {"FortiOS 7.4.3", "FortiOS 7.4.1"}, "FortiOS 7.2: B\nFortiOS 7.4: A");   // лише порядок
    b.csaf = csaf_of(9.1, {"FortiPAM 1.9.1"}, "");
    w.rev = "2026-12-18";
    o.rev = a.rev = b.rev = m.rev = "2026-12-10";
    set_feed({w, o, a, b, m});
    g_tg_later = true;
    const std::string sum = run_check();
    CHECK(has(sum, "; оновлених — 4"));
    CHECK_EQ_INT(g_tg.size(), 1);
    if (g_tg.empty()) {
        return;
    }
    const std::string t = g_tg[0].text;
    CHECK_EQ_INT(t.find(kUpd + "4)</b>\n\n• 🔥🔴 9.8 <a href=\"https://fortiguard.fortinet.com/psirt/FG-IR-26-280\">FG-IR-26-280</a> · FortiWeb — "
                                      "Path confusion in GUI (почали експлуатувати · змінилися виправлення)\n"
                                      "  Впливає на: FortiWeb 8.0.5\n• 🔴 9.1"), 0);
    CHECK(has(t, "Score (CVSS 6.5 → 9.1)\n"));
    CHECK(has(t, "FortiOS — Only text (змінився опис)\n"));
    CHECK(has(t, "FortiOS, FortiSwitchOS — Double free (змінився перелік уражених версій)\n"));
    CHECK_EQ_STR(join(ids_in(t)), "280 301 300 182");
    CHECK(!has(t, "🎯"));
    CHECK_EQ_INT(g_tg[0].origin, kTgOrigPsirtUpd);
    CHECK_EQ_INT(s_recent[kFortiPam][0].cvss10, 91);
    CHECK_EQ_INT(s_recent[kFortiWeb][0].exploited, 1);
    // Ще в дорозі — вдруге не ставити
    run_check();
    CHECK_EQ_INT(g_tg.size(), 1);
    // Перезапуск до доставки — надіслати знову, з тим самим змістом
    reboot();
    set_hw(kFortiWeb, "8.0.5");
    run_check();
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK_EQ_STR(g_tg.empty() ? "" : g_tg[0].text, t);
    // Доставлено — тиша, і після перезапуску теж
    run_check();
    reboot();
    run_check();
    CHECK_EQ_INT(g_tg.size(), 0);
    // /testrev
    CHECK_EQ_INT(psirt_test_rev(2), 2);
    run_check();
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK(!g_tg.empty() && g_tg[0].refs.size() == 2 && has(g_tg[0].text, "FG-IR-26-280") && !has(g_tg[0].text, "FG-IR-26-302"));
    CHECK(!g_tg.empty() && count(g_tg[0].text, " (змінився опис)\n") == 2);
}

static void test_rev_rules()
{
    // CSAF недоступний: повтори, далі — за стрічкою; CVSS зі стрічки з CVSS із CSAF не порівнюється
    reset();
    FeedItem a = {"FG-IR-26-300", "Some", 9, "6.4", "FortiOS text.", csaf_of(6.5, {"FortiOS 7.4.1"}, ""), "2026-12-09"};
    set_feed({a});
    run_check();
    a.rev = "2026-12-12";
    a.cvss = "8.0";
    a.desc += " It is actively exploited.";
    set_feed({a});
    g_web.erase(std::string(cfg::kPsirtCsafPrefix) + a.id + ".json");
    for (int i = 0; i < cfg::kPsirtCsafRetries; i++) {
        CHECK_EQ_INT(g_tg.size(), 1);
        run_check();
    }
    CHECK_EQ_INT(g_tg.size(), 2);
    CHECK(has(g_tg.back().text, "Some (почали експлуатувати)\n"));
    // Збережене зі стрічки — порівнюється зі стрічкою
    a.rev = "2026-12-13";
    a.cvss = "9.0";
    set_feed({a});
    run_check();
    CHECK(has(g_tg.back().text, "Some (CVSS 8.0 → 9.0)\n"));

    // Фільтр: мовчки; потім фільтр знято — стара зміна не приходить
    const size_t before = g_tg.size();
    s_set.min_cvss10 = 95;
    a.rev = "2026-12-14";
    set_feed({a});
    run_check();
    s_set.min_cvss10 = 0;
    run_check();
    CHECK_EQ_INT(g_tg.size(), before);

    // Черга повна — наступного разу
    a.rev = "2026-12-15";
    set_feed({a});
    g_tg_room = 0;
    CHECK(has(run_check(), "решта — наступного разу"));
    CHECK_EQ_INT(s_rev_fly_n, 0);
    g_tg_room = SIZE_MAX;
    run_check();
    CHECK_EQ_INT(g_tg.size(), before + 1);

    // Зникло зі стрічки й повернулося після перегляду
    const FeedItem z = {"FG-IR-26-310", "Other", 9, "5.0", "Text.", csaf_of(5.0, {"FortiMail 1.1.1"}, ""), "2026-12-09"};
    set_feed({z});
    run_check();
    CHECK_EQ_INT(s_rev_n, 1);
    a.rev = "2026-12-16";
    set_feed({a, z});
    run_check();
    CHECK_EQ_INT(g_tg.size(), before + 2);
    // Обірвана стрічка записів не прибирає
    const std::string full = g_web[cfg::kPsirtFeedUrl];
    g_web[cfg::kPsirtFeedUrl] = full.substr(0, full.find("</item>") + 7);
    run_check();
    CHECK_EQ_INT(s_rev_n, 2);
    g_web[cfg::kPsirtFeedUrl] = full;
    run_check();
    CHECK_EQ_INT(g_tg.size(), before + 2);
}

static void test_rev_old_new()
{
    // Нове для плати, але давнє оголошення — «Оновлена», з обома датами
    reset();
    set_feed({{"FG-IR-25-122", "OpenSSH", 0, "5.7", "Text.", data_file("csaf-25-122.json"), "2026-11-18", "11 Mar 2025"},
              {"FG-IR-26-280", "Path", 9, "9.8", "Text.", data_file("csaf-26-280.json"), "2026-12-18"},
              {"FG-IR-26-300", "Fresh", 9, "1.0", "Text.", csaf_of(1.0, {"FortiOS 7.4.1"}, ""), "2026-12-09"}});
    run_check();
    CHECK_EQ_INT(g_tg.size(), 3);
    if (g_tg.size() != 3) {
        return;
    }
    CHECK_EQ_INT(g_tg[0].text.find("🚨 <b>Нова вразливість FortiWeb</b>\n🔥"), 0);
    CHECK(has(g_tg[0].text, "Опубліковано: 09.12.2026 · переглянуто: 18.12.2026\n"));
    CHECK_EQ_INT(g_tg[1].text.find("🔄 <b>Оновлена вразливість FortiSwitchOS, FortiManager"), 0);
    CHECK(has(g_tg[1].text, "Опубліковано: 11.03.2025 · переглянуто: 18.11.2026\n"));
    CHECK(!has(g_tg[2].text, "переглянуто"));
}

static void test_rev_parts()
{
    // 80 оновлень — частинами, кожне рівно раз
    reset();
    set_hw(kFortiOS, "7.4.1");
    std::vector<FeedItem> f;
    for (int i = 0; i < 80; i++) {
        f.push_back({"FG-IR-26-" + std::to_string(200 + i), "Title of medium length for the list " + std::to_string(i), 9, "5.0", "Text.",
                     csaf_of(5.0, {"FortiOS 7.4.1"}, ""), "2026-12-09"});
    }
    set_feed(f);
    run_check();
    g_tg.clear();
    g_tg_done = 0;
    for (FeedItem &i : f) {
        i.rev = "2026-12-11";
    }
    set_feed(f);
    run_check();
    CHECK(g_tg.size() > 1);
    std::set<uint32_t> refs;
    size_t n = 0;
    for (const Msg &m : g_tg) {
        CHECK(has(m.text, kUpd + "80) · частина "));
        CHECK(util_tg_visible_len(m.text.c_str()) <= cfg::kTgVisibleMax);
        CHECK_EQ_INT(count(m.text, "\n  Впливає на: FortiOS 7.4.1\n"), m.refs.size());
        CHECK_EQ_INT(ids_in(m.text).size(), m.refs.size());
        refs.insert(m.refs.begin(), m.refs.end());
        n += m.refs.size();
    }
    CHECK_EQ_INT(n, 80);
    CHECK_EQ_INT(refs.size(), 80);
    g_tg.clear();
    g_tg_done = 0;
    run_check();
    CHECK_EQ_INT(g_tg.size(), 0);
}

// ---------------------------------------------------------------------------
// 6. Розбір стрічки, CSAF і сторінки списку
// ---------------------------------------------------------------------------
static int feed(const std::string &body, std::vector<PsItem> *out)
{
    g_web[cfg::kPsirtFeedUrl] = body;
    out->assign(cfg::kPsirtMaxItems, PsItem{});
    char err[96] = "";
    const int n = fetch_feed(out->data(), out->size(), err, sizeof(err));
    CHECK_EQ_INT(n < 0, err[0] != '\0');
    out->resize(n > 0 ? static_cast<size_t>(n) : 0);
    return n;
}

static std::string date_of(int64_t ts)
{
    char b[16];
    util_fmt_date(ts, b, sizeof(b));
    return b;
}

static void test_feed_parse()
{
    reset();
    std::vector<PsItem> v;
    const std::string body = data_file("ir.xml");
    CHECK_EQ_INT(feed(body, &v), 6);
    CHECK(s_feed_full);
    const struct {
        const char *id, *pub, *rev;
        int cvss10;
        bool ex;
    } k[] = {{"FG-IR-26-280", "09.12.2026", "18.12.2026", 98, true},  {"FG-IR-26-291", "09.12.2026", "10.12.2026", 75, false},
             {"FG-IR-26-278", "18.11.2026", "08.12.2026", 81, false}, {"FG-IR-26-182", "13.10.2026", "04.12.2026", 21, false},
             {"FG-IR-25-122", "11.03.2025", "18.11.2026", 57, false}, {"FG-IR-26-273", "10.11.2026", "16.11.2026", 90, false}};
    for (size_t i = 0; i < v.size() && i < 6; i++) {
        CHECK_EQ_STR(v[i].id, k[i].id);
        CHECK_EQ_STR(date_of(v[i].ts), k[i].pub);
        CHECK_EQ_STR(date_of(v[i].rev), k[i].rev);
        CHECK_EQ_INT(v[i].cvss10, k[i].cvss10);
        CHECK_EQ_INT(v[i].exploited, k[i].ex);
        CHECK(!strncmp(v[i].csaf, cfg::kPsirtCsafPrefix, strlen(cfg::kPsirtCsafPrefix)));
    }
    // Дата перегляду — після опису, довшого за PsItem::desc; без дати або із зіпсованою — дата публікації
    std::string longd = body;
    longd.insert(longd.find("Short description."), std::string(2000, 'z') + " ");
    feed(longd, &v);
    CHECK(!v.empty() && date_of(v[0].rev) == "18.12.2026");
    for (const char *bad : {"Revised on 2026-13-18 00:00:00", "Revised on soon", "Updated 2026-12-18"}) {
        std::string b = body;
        b.replace(b.find("Revised on 2026-12-18 00:00:00"), 30, bad);
        feed(b, &v);
        CHECK(!v.empty() && v[0].rev == v[0].ts);
    }
    // Обірвана, порожня, HTML замість RSS, немає відповіді
    CHECK_EQ_INT(feed(body.substr(0, body.find("FG-IR-26-182")), &v), 3);
    CHECK(!s_feed_full);
    CHECK_EQ_INT(feed("", &v), -2);
    CHECK_EQ_INT(feed("<rss><channel></channel></rss>", &v), -2);
    CHECK_EQ_INT(feed("<!DOCTYPE html><html><body>Maintenance</body></html>", &v), -2);
    g_web.clear();
    char err[96] = "";
    v.resize(4);
    CHECK_EQ_INT(fetch_feed(v.data(), v.size(), err, sizeof(err)), -1);
}

static void test_csaf_bad()
{
    {
        Adv x;
        CHECK_EQ_INT(parse_csaf(data_file("csaf-26-278.json").c_str(), x.a), kCsafEmpty);
        CHECK_EQ_STR(x.a->cves, "CVE-2026-114938");
        CHECK_EQ_INT(x.a->mask, 0);
    }
    for (const char *bad : {"", "<html>Not found</html>", "[]", "{}", "{\"document\":{}", "{\"document\":{},\"vulnerabilities\":{}}",
                            "{\"product_tree\":{},\"vulnerabilities\":\"x\"}"}) {
        Adv x;
        CHECK_EQ_INT(parse_csaf(bad, x.a), kCsafBad);
    }
    const std::string ok = data_file("csaf-26-280.json");
    Adv x;
    CHECK_EQ_INT(parse_csaf(ok.substr(0, ok.size() / 2).c_str(), x.a), kCsafBad);   // обірваний файл
}

// Довгий запис (багато продуктів, як FG-IR-25-122 — 13 077 байтів): і єдиний на сторінці, і між короткими
static void test_list_long_row()
{
    auto row = [](int i, size_t pad) {
        return "<div id=\"fwb_id_" + std::to_string(i) + "\"><b>FG-IR-25-12" + std::to_string(i) +
               " OpenSSH</b><b class=\"cve\">CVE-2025-26466</b><small>" + std::string(pad, 'x') +
               "</small>Published:</b> <br>Apr 8, 2025<p><b> Medium </b></p></div>";
    };
    ListScan *s = static_cast<ListScan *>(malloc(sizeof(ListScan)));
    for (size_t pad : {size_t{12900}, size_t{25000}}) {
        for (bool alone : {true, false}) {
            const std::string page = alone ? "<html>" + row(1, pad) : "<html>" + row(1, 100) + row(2, pad) + row(3, 100);
            for (size_t chunk : {size_t{512}, size_t{1460}, size_t{4096}}) {
                memset(s, 0, sizeof(*s));
                s->out = s->own;
                s->max = static_cast<int>(cfg::kPsirtRecentMax);
                for (size_t o = 0; o < page.size(); o += chunk) {
                    list_chunk(page.data() + o, std::min(chunk, page.size() - o), s);
                }
                list_row(s, s->buf);
                CHECK_EQ_INT(s->n, alone ? 1 : 3);
                for (int i = 0; i < s->n; i++) {
                    CHECK_EQ_STR(std::string(s->own[i].id), "FG-IR-25-12" + std::to_string(i + 1));
                    CHECK(s->own[i].sev == 2 && !strcmp(s->own[i].cve, "CVE-2025-26466") && s->own[i].ts > 0);
                }
            }
        }
    }
    free(s);
}

static void test_list_rows()
{
    // Рядки таблиці fortiguard.fortinet.com розриваються між порціями будь-де
    std::string page = "<html>";
    for (int i = 1; i <= 4; i++) {
        const std::string n = std::to_string(i);
        page += "<div id=\"fwb_id_" + n + "\"><b>FG-IR-26-10" + n + " Title &amp; more " + n + "</b> <span class=\"cve\">CVE-2026-500" + n +
                "</span><p>Published:<br> Dec 0" + n + ", 2026</p><p><b> High </b></p>" + std::string(700, ' ') + "</div>";
    }
    ListScan *s = static_cast<ListScan *>(malloc(sizeof(ListScan)));
    for (size_t chunk = 1; chunk < page.size(); chunk += chunk < 40 ? 1 : 97) {
        memset(s, 0, sizeof(*s));
        s->out = s->own;
        s->max = static_cast<int>(cfg::kPsirtRecentMax);
        for (size_t o = 0; o < page.size(); o += chunk) {
            list_chunk(page.data() + o, std::min(chunk, page.size() - o), s);
        }
        list_row(s, s->buf);   // останній рядок сторінки
        CHECK_EQ_INT(s->n, 4);
        for (int i = 0; i < s->n; i++) {
            const std::string n = std::to_string(i + 1);
            CHECK(!strcmp(s->own[i].id, ("FG-IR-26-10" + n).c_str()) && !strcmp(s->own[i].title, ("Title & more " + n).c_str()));
            CHECK(!strcmp(s->own[i].cve, ("CVE-2026-500" + n).c_str()) && s->own[i].sev == 3);
            CHECK_EQ_STR(date_of(s->own[i].ts), "0" + n + ".12.2026");
        }
    }
    free(s);
}

// ---------------------------------------------------------------------------
// Вразливості версії і звіт
// ---------------------------------------------------------------------------
struct Row {
    std::string id;
    int sev;            // 4 Critical … 1 Low
    std::string title = "Buffer overflow in daemon";
};

static std::string list_url(const std::string &prod, const std::string &ver, int page)
{
    return std::string(cfg::kPsirtListUrl) + prod + "&version=" + ver + "&page=" + std::to_string(page);
}

// Сторінки списку FortiGuard (по 15 рядків) для продукту й версії
static void set_list(const std::string &prod, const std::string &ver, const std::vector<Row> &rows)
{
    for (size_t page = 0; page * 15 <= rows.size(); page++) {
        std::string h = "<html>";
        for (size_t i = page * 15; i < rows.size() && i < page * 15 + 15; i++) {
            h += "<div id=\"fwb_id_" + std::to_string(i) + "\"><b>" + rows[i].id + " " + rows[i].title +
                 "</b><div class=\"cve\">CVE-2026-1</div>Published:<br>Dec 1, 2026<p><b> " + kSevName[rows[i].sev] +
                 " </b></p></div>";
        }
        g_web[list_url(prod, ver, static_cast<int>(page) + 1)] = h + (page * 15 == rows.size() ? "No results" : "") + "</html>";
    }
}

static std::vector<Row> make_rows(const std::string &pre, int crit, int high, int med, int low,
                                  const std::string &title = "Buffer overflow in daemon")
{
    std::vector<Row> r;
    const int c[5] = {0, low, med, high, crit};
    for (int s = 1; s <= 4; s++) {   // порядок сторінки — не за рівнем
        for (int i = 0; i < c[s]; i++) {
            char id[20];
            snprintf(id, sizeof(id), "FG-IR-%s-%d%02d", pre.c_str(), s, i);
            r.push_back({id, s, title});
        }
    }
    return r;
}

static void test_version_parse()
{
    const struct {
        const char *text;
        int prod;   // -1 — не відповідати
        const char *ver;
        uint8_t plat;
    } t[] = {
        {"FortiOS 6.0.12", kFortiOS, "6.0.12", 0},
        {"fortios 6.0.12", kFortiOS, "6.0.12", 0},
        {"  Forti OS   v6.0.12 \n", kFortiOS, "6.0.12", 0},
        {"FortiGate 6.0.12", kFortiOS, "6.0.12", 0},
        {"FORTIGATE V7.4.8", kFortiOS, "7.4.8", 0},
        {"FortiSIEM 7.5.1", kFortiSiem, "7.5.1", 0},
        {"FortiPAM 1.9.0", kFortiPam, "1.9.0", 0},
        {"FortiSOAR 7.6.8", kFortiSoar, "7.6.8", 0},
        {"FortiSwitch 7.6.2", kFortiSwitch, "7.6.2", 0},
        {"FortiSwitchOS 7.6.2", kFortiSwitch, "7.6.2", 0},
        {"FortiNAC 7.4.4", kFortiNac, "7.4.4", 0},
        {"FortiNAC-F 7.4.4", kFortiNac, "7.4.4", 0},
        {"fortinac f 7.4.4", kFortiNac, "7.4.4", 0},
        {"FortiClient 7.4.3", kFortiClient, "7.4.3", 0},
        {"FortiClient EMS 7.4.3", kFortiClient, "7.4.3", 8},
        {"FortiClientEMS 7.4.3", kFortiClient, "7.4.3", 8},
        {"FortiClientMac 7.4.3", kFortiClient, "7.4.3", 2},
        {"FortiClient macOS 7.4.3", kFortiClient, "7.4.3", 2},
        {"forticlient-linux 7.4.3", kFortiClient, "7.4.3", 4},
        {"FortiClient Windows 7.4.3", kFortiClient, "7.4.3", 1},
        {"FortiNAC 9.4.3", -1, "", 0},
        {"FortiProxy 7.4.3", -1, "", 0},
        {"FortiManager Cloud 7.4.7", -1, "", 0},
        {"FortiWebManager 7.2.1", -1, "", 0},
        {"FortiOS 7.4", -1, "", 0},
        {"6.0.12", -1, "", 0},
        {" 6.0.12", -1, "", 0},
        {"v6.0.12", -1, "", 0},
        {"FortiOS 7.4.8.1", -1, "", 0},
        {"FortiOS 7.4.8.", -1, "", 0},
        {"FortiOS 7..8", -1, "", 0},
        {"FortiOS 7.4.x", -1, "", 0},
        {"FortiOS 7.4.123456789", -1, "", 0},
        {"FortiOS7.4.8", -1, "", 0},
        {"оновили FortiOS 7.4.8", -1, "", 0},
        {"FortiOS 7.4.8 вийшла", -1, "", 0},
        {"FortiOS", -1, "", 0},
        {"", -1, "", 0},
    };
    for (const auto &c : t) {
        int prod = -1;
        uint8_t plat = 0;
        char ver[16] = "";
        const bool ok = product_version_parse(c.text, &prod, &plat, ver, sizeof(ver));
        if (ok != (c.prod >= 0) || (ok && (prod != c.prod || plat != c.plat || strcmp(ver, c.ver)))) {
            printf("  «%s»\n", c.text);
            CHECK(false);
        } else {
            g_pass++;
        }
    }
}

static void test_version_answer()
{
    reset();
    s_rep_busy = false;
    g_newest["0:7.4"] = "7.4.14";
    set_list("FortiOS", "7.4.8", make_rows("26", 5, 5, 4, 3));
    CHECK(psirt_ver_request("77", kFortiOS, 0, "7.4.8"));
    CHECK_EQ_INT(g_tg.size(), 1);
    const std::string t = g_tg.empty() ? "" : g_tg[0].text;
    CHECK(t.rfind("<b>FortiOS 7.4.8</b>\nВразливостей: 17 (🔴 5 · 🟠 5 · 🟡 4 · 🟢 3)\n🔴 ", 0) == 0);
    CHECK_EQ_INT(count(t, "\">FG-IR-26-"), 17);
    CHECK(t.find("🔴") < t.find("🟠 <a") && t.find("🟠 <a") < t.find("🟡 <a") && t.find("🟡 <a") < t.find("🟢 <a"));
    CHECK(has(t, "⬆️ Рекомендовано оновитися до <b>FortiOS 7.4.14</b> (найновіша в гілці 7.4)"));
    CHECK(!g_tg.empty() && g_tg[0].chat == "77");
    CHECK(!s_rep_busy && !s_ver_busy && !s_rd.seq);
    // Удруге за 30 хв — з кешу
    const size_t urls = g_urls.size();
    CHECK_EQ_INT(urls, 2);
    psirt_ver_request("77", kFortiOS, 0, "7.4.8");
    CHECK_EQ_INT(g_urls.size(), urls);
    CHECK(g_tg.size() == 2 && g_tg[1].text == t);
    // Зайнято звітом
    s_rep_busy = true;
    CHECK(!psirt_ver_request("77", kFortiOS, 0, "7.4.8"));
    s_ver_busy = true;
    CHECK_EQ_INT(report_request("77", kRepHigh), kRepReqVerBusy);
    s_ver_busy = false;
    CHECK_EQ_INT(report_request("77", kRepHigh), kRepReqBusy);
    s_rep_busy = false;
}

static void test_version_long()
{
    reset();
    const std::string title(110, 'x');
    set_list("FortiOS", "6.0.12", make_rows("25", 10, 30, 60, 30, title));
    psirt_ver_request("77", kFortiOS, 0, "6.0.12");
    CHECK_EQ_INT(g_tg.size(), 2);
    int shown = 0;
    for (const Msg &m : g_tg) {
        CHECK(util_tg_visible_len(m.text.c_str()) <= cfg::kTgVisibleMax && m.text.size() < cfg::kTgMsgSize);
        CHECK(has(m.text, "… і ще ") && has(m.text, "FortiOS&amp;version=6.0.12\">повний список"));
        shown += count(m.text, "\">FG-IR-25-");
    }
    CHECK(shown > 20);
    CHECK(g_tg.size() == 2 && !has(g_tg[0].text, "🟡 <a") && !has(g_tg[1].text, "🔴 <a") && has(g_tg[1].text, "🟡 <a"));
    CHECK(!has(g_tg[0].text, "⬆️"));   // гілки плата не знає
}

static void test_version_none()
{
    reset();
    psirt_ver_request("77", kFortiOS, 0, "9.9.9");
    CHECK(g_tg.size() == 1 && g_tg[0].text == "За даними FortiGuard для версії FortiOS 9.9.9 вразливостей не знайдено.");
    CHECK(g_tg.size() == 1 && g_tg[0].origin == kTgOrigVer && !psirt_busy());
    // Збій і сторінка, що не є списком
    g_http_fail.insert(list_url("FortiOS", "9.9.8", 1));
    psirt_ver_request("77", kFortiOS, 0, "9.9.8");
    g_web[list_url("FortiOS", "9.9.7", 1)] = "<html>Just a moment…</html>";
    psirt_ver_request("77", kFortiOS, 0, "9.9.7");
    CHECK_EQ_INT(g_tg.size(), 3);
    for (size_t i = 1; i < g_tg.size(); i++) {
        CHECK_EQ_STR(g_tg[i].text, "❌ Не вдалося отримати дані з fortiguard.fortinet.com. Спробуйте пізніше.");
    }
}

static void test_version_forticlient()
{
    reset();
    g_newest["5:7.4"] = "7.4.5";
    set_list("FortiClientEMS", "7.4.3", make_rows("24", 1, 0, 0, 80, std::string(110, 'y')));
    psirt_ver_request("77", kFortiClient, 8, "7.4.3");
    CHECK_EQ_INT(g_tg.size(), 2);
    for (const std::string &u : g_urls) {
        CHECK(has(u, "product=FortiClientEMS&"));
    }
    CHECK(!g_tg.empty() && has(g_tg[0].text, "<b>FortiClient (EMS) 7.4.3</b>") && has(g_tg[0].text, "7.4.5"));
    CHECK(g_tg.size() == 2 && has(g_tg[1].text, "product=FortiClientEMS&amp;version=7.4.3\">повний список"));
    // Без платформи — вибрані в налаштуваннях
    reset();
    g_fct_plat = 3;
    set_list("FortiClientWindows", "7.4.3", {{"FG-IR-24-001", 4}, {"FG-IR-24-002", 3}});
    set_list("FortiClientMac", "7.4.3", {{"FG-IR-24-002", 3}, {"FG-IR-24-003", 1}});
    psirt_ver_request("77", kFortiClient, 0, "7.4.3");
    CHECK(g_tg.size() == 1 && has(g_tg[0].text, "<b>FortiClient (Windows, macOS) 7.4.3</b>\nВразливостей: 3 "));
    CHECK_EQ_INT(g_urls.size(), 2);
}

// Шість версій, 140 вразливостей (49 Critical/High, 91 Medium/Low), перша — на кілька сторінок
static void set_report()
{
    reset();
    s_rep.freq = kRepDaily;
    s_rep.hour = s_rep.minute = 0;
    s_rep.wday = s_rep.mday = 1;
    util_copy(s_rep.ver[kFortiOS], sizeof(s_rep.ver[0]), "7.4.8, 7.2.11");
    util_copy(s_rep.ver[kFortiWeb], sizeof(s_rep.ver[0]), "8.0.5");
    util_copy(s_rep.ver[kFortiMgr], sizeof(s_rep.ver[0]), "7.6.1, 7.4.3");
    util_copy(s_rep.ver[kFortiSiem], sizeof(s_rep.ver[0]), "7.5.1");
    set_list("FortiOS", "7.4.8", make_rows("11", 9, 10, 20, 15));
    set_list("FortiOS", "7.2.11", make_rows("12", 5, 5, 10, 10));
    set_list("FortiWeb", "8.0.5", make_rows("13", 2, 3, 6, 4));
    set_list("FortiManager", "7.6.1", make_rows("14", 4, 4, 8, 7));
    set_list("FortiManager", "7.4.3", make_rows("15", 2, 5, 6, 5));
    set_list("FortiSIEM", "7.5.1", {});
    g_newest = {{"0:7.4", "7.4.14"}, {"0:7.2", "7.2.11"}, {"9:8.0", "8.0.5"}, {"7:7.6", "7.6.4"}, {"7:7.4", "7.4.3"}, {"11:7.5", "7.5.1"}};
    g_note = {{"0:7.2", "гілка застаріла: підтримку завершено 30.09.2026"}, {"7:7.6", "підтримка до 25.01.2029"}};
}

// Короткий звіт, яким він має бути за звітом Critical/High: ті самі блоки без рядків вразливостей
static std::string brief_of(const std::string &high)
{
    std::string o;
    for (size_t p = high.find("\n<b>"); p != std::string::npos;) {
        const size_t e = high.find("\n\n<b>", p + 1);
        const std::string blk = high.substr(p + 1, e == std::string::npos ? e : e + 1 - p - 1);
        std::string kept;
        for (size_t a = 0; a < blk.size();) {
            const size_t nl = blk.find('\n', a);
            const std::string line = blk.substr(a, nl - a);
            if (line.rfind("🔴 <a", 0) && line.rfind("🟠 <a", 0) && line.rfind("… і ще", 0)) {
                kept += line + "\n";
            }
            a = nl == std::string::npos ? blk.size() : nl + 1;
        }
        if (has(kept, "⬆️") || has(kept, "⚠️") || has(kept, "❌")) {
            o += "\n" + kept;
        }
        p = e == std::string::npos ? e : e + 1;
    }
    return o.empty() ? "✅ Рекомендацій щодо оновлення немає" : "<b>Потребує оновлення</b>\n" + o;
}

static std::string run_report(RepKind kind)
{
    g_tg.clear();
    g_tg_done = 0;
    CHECK_EQ_INT(report_request("77", kind), kRepReqOk);
    return all_text();
}

static void test_brief_exact()
{
    set_report();
    memset(s_rep.ver, 0, sizeof(s_rep.ver));
    util_copy(s_rep.ver[kFortiOS], sizeof(s_rep.ver[0]), "7.2.12, 7.4.14");
    util_copy(s_rep.ver[kFortiAnalyzer], sizeof(s_rep.ver[0]), "7.4.12");
    util_copy(s_rep.ver[kFortiPam], sizeof(s_rep.ver[0]), "1.9.3");
    set_list("FortiOS", "7.2.12", make_rows("11", 4, 3, 19, 13));
    set_list("FortiOS", "7.4.14", make_rows("12", 1, 0, 2, 0));   // найновіша версія чинної гілки — не показувати
    set_list("FortiAnalyzer", "7.4.12", make_rows("13", 0, 0, 1, 1));
    g_newest["0:7.2"] = "7.2.14";
    g_newest["10:7.4"] = "7.4.13";
    g_newest["12:1.9"] = "1.9.3";
    g_http_fail = {list_url("FortiPAM", "1.9.3", 1)};
    const std::string want =
        "<b>Потребує оновлення</b>\n"
        "\n<b>FortiOS 7.2.12</b>\n"
        "Вразливостей: 39 (🔴 4 · 🟠 3 · 🟡 19 · 🟢 13)\n"
        "⬆️ Рекомендовано оновитися до <b>FortiOS 7.2.14</b> (найновіша в гілці 7.2)\n"
        "⚠️ гілка застаріла: підтримку завершено 30.09.2026 — варто перейти на новішу гілку\n"
        "\n<b>FortiAnalyzer 7.4.12</b>\n"
        "Вразливостей: 2 (🔴 0 · 🟠 0 · 🟡 1 · 🟢 1)\n"
        "✅ Critical та High відсутні\n"
        "⬆️ Рекомендовано оновитися до <b>FortiAnalyzer 7.4.13</b> (найновіша в гілці 7.4)\n"
        "\n<b>FortiPAM 1.9.3</b>\n"
        "❌ Не вдалося отримати дані з fortiguard.fortinet.com\n";
    CHECK_EQ_STR(run_report(kRepUpdate), want);
    CHECK(g_tg.size() == 1 && g_tg[0].temp && !g_tg[0].kb && g_tg[0].chat == "77");
    CHECK_EQ_STR(brief_of(run_report(kRepHigh)), want);
    // Кнопка: ті самі сторінки, що й для Critical/High, — з кешу
    const size_t urls = g_urls.size();
    run_report(kRepUpdate);
    CHECK_EQ_INT(g_urls.size(), urls + 1);   // лише невдала FortiPAM
}

static void test_brief_rules()
{
    // Шість версій: блоки — як у Critical/High; у повному — останнє повідомлення
    set_report();
    std::string brief = run_report(kRepUpdate);
    CHECK_EQ_STR(brief, brief_of(run_report(kRepHigh)));
    CHECK(has(brief, "FortiOS 7.4.8</b>") && has(brief, "FortiOS 7.2.11</b>") && has(brief, "FortiManager 7.6.1</b>"));
    CHECK(has(brief, "✅ Це найновіша версія гілки 7.2\n⚠️ гілка застаріла"));
    CHECK(!has(brief, "FortiWeb") && !has(brief, "7.4.3") && !has(brief, "FortiSIEM"));
    CHECK(!has(brief, "FG-IR") && !has(brief, "Critical та High відсутні"));
    run_report(kRepFull);
    CHECK_EQ_STR(g_tg.back().text, brief);
    // Неповні дані — навіть якщо версія найновіша
    set_report();
    memset(s_rep.ver, 0, sizeof(s_rep.ver));
    util_copy(s_rep.ver[kFortiOS], sizeof(s_rep.ver[0]), "7.4.14");
    set_list("FortiOS", "7.4.14", make_rows("11", 4, 5, 15, 15));
    g_web[list_url("FortiOS", "7.4.14", 2)] = "<html>Just a moment…</html>";
    brief = run_report(kRepUpdate);
    CHECK(has(brief, "<b>FortiOS 7.4.14</b>") && has(brief, "перелік може бути неповним") && has(brief, "✅ Це найновіша версія"));
    CHECK_EQ_STR(brief, brief_of(run_report(kRepHigh)));
    // Показувати нічого — один рядок і на кнопку, і в повному звіті
    set_report();
    memset(s_rep.ver, 0, sizeof(s_rep.ver));
    util_copy(s_rep.ver[kFortiWeb], sizeof(s_rep.ver[0]), "8.0.5");
    CHECK_EQ_STR(run_report(kRepUpdate), "✅ Рекомендацій щодо оновлення немає");
    CHECK_EQ_INT(g_tg.size(), 1);
    run_report(kRepFull);
    CHECK_EQ_STR(g_tg.back().text, "✅ Рекомендацій щодо оновлення немає");
    // Давні гілки: найновішої версії плата не знає
    util_copy(s_rep.ver[kFortiOS], sizeof(s_rep.ver[0]), "7.0.17, 6.4.15");
    set_list("FortiOS", "7.0.17", make_rows("11", 1, 0, 0, 0));
    set_list("FortiOS", "6.4.15", make_rows("12", 0, 2, 0, 0));
    g_newest["0:7.0"] = g_newest["0:6.4"] = "";
    g_note["0:7.0"] = "гілка застаріла: підтримку завершено 30.09.2025";
    g_note["0:6.4"] = "гілка застаріла: підтримку завершено";
    brief = run_report(kRepUpdate);
    CHECK_EQ_STR(brief, "<b>Потребує оновлення</b>\n"
                        "\n<b>FortiOS 7.0.17</b>\nВразливостей: 1 (🔴 1 · 🟠 0 · 🟡 0 · 🟢 0)\n"
                        "⚠️ гілка застаріла: підтримку завершено 30.09.2025 — варто перейти на новішу гілку\n"
                        "\n<b>FortiOS 6.4.15</b>\nВразливостей: 2 (🔴 0 · 🟠 2 · 🟡 0 · 🟢 0)\n"
                        "⚠️ гілка застаріла: підтримку завершено — варто перейти на новішу гілку\n");
    CHECK_EQ_STR(brief, brief_of(run_report(kRepHigh)));
    // Версій не задано — наявний текст
    memset(s_rep.ver, 0, sizeof(s_rep.ver));
    CHECK(has(run_report(kRepUpdate), "Версії вашого обладнання не задано") && g_tg.size() == 1);
}

static void test_brief_33()
{
    set_report();
    for (int p = 0; p < kProductCount; p++) {
        util_copy(s_rep.ver[p], sizeof(s_rep.ver[0]), "7.4.1, 7.2.2, 7.0.3");
        for (const char *b : {"7.4", "7.2", "7.0"}) {
            const std::string k = std::to_string(rep_fw_prod(p, g_fct_plat)) + ":" + b;
            g_newest[k] = std::string(b) + ".19";
            g_note[k] = "гілка застаріла: немає релізів понад 12 міс., останній — 7.4.19 від ≈01.01.2025";
        }
    }
    run_report(kRepUpdate);
    CHECK(g_tg.size() > 1);
    const std::string t = all_text();
    CHECK_EQ_INT(count(t, "<b>Потребує оновлення</b>"), 1);
    CHECK_EQ_INT(t.find("<b>Потребує оновлення</b>\n\n<b>"), 0);
    CHECK_EQ_INT(count(t, "⬆️"), 33);
    for (const ProductInfo &p : kProducts) {
        for (const char *v : {"7.4.1", "7.2.2", "7.0.3"}) {
            CHECK_EQ_INT(count(t, "<b>" + std::string(p.name) + " " + v + "</b>\n"), 1);
        }
    }
    for (const Msg &m : g_tg) {
        CHECK(util_tg_visible_len(m.text.c_str()) <= 4096 && m.text.size() < cfg::kTgMsgSize);
    }
}

static void test_report_full()
{
    set_report();
    g_beats = 0;
    CHECK_EQ_INT(report_request("77", kRepFull), kRepReqOk);
    const std::string t = all_text();
    CHECK_EQ_INT(count(t, "\">FG-IR-"), 140);
    std::set<std::string> ids;
    for (size_t p = t.find("\">FG-IR-"); p != std::string::npos; p = t.find("\">FG-IR-", p + 1)) {
        ids.insert(t.substr(p + 2, t.find('<', p) - p - 2));
    }
    CHECK_EQ_INT(ids.size(), 140);
    CHECK_EQ_INT(std::set<std::string>(g_urls.begin(), g_urls.end()).size(), g_urls.size());
    CHECK_EQ_INT(count(t, "📊 <b>Загальний звіт"), 1);
    CHECK_EQ_INT(count(t, "📋 <b>Вразливості Medium та Low"), 1);
    CHECK_EQ_INT(count(t, "<b>Потребує оновлення</b>"), 1);
    CHECK(!g_tg.empty() && !g_tg.back().text.rfind("<b>Потребує оновлення</b>\n", 0));
    const size_t cut = t.find("📋 <b>");
    CHECK(cut != std::string::npos && t.rfind("🔴 <a") < cut && t.rfind("🟠 <a") < cut && t.find("🟡 <a") > cut && t.find("🟢 <a") > cut);
    CHECK(g_beats >= 12);
    for (const Msg &m : g_tg) {
        CHECK(m.temp && m.kb == 0 && m.chat == "77");
    }
    // Половини окремо — разом те саме, що й повний; кнопка — лише під Critical/High
    const std::vector<Msg> full = g_tg;
    g_tg.clear();
    g_tg_done = 0;
    report_request("77", kRepHigh);
    CHECK(!g_tg.empty() && g_tg.back().kb == kTgKbReportLow);
    report_request("77", kRepLow);
    report_request("77", kRepUpdate);
    CHECK_EQ_STR(all_text(), t);
    CHECK_EQ_INT(g_tg.size(), full.size());
}

static void test_report_no_minor()
{
    set_report();
    memset(s_rep.ver, 0, sizeof(s_rep.ver));
    util_copy(s_rep.ver[kFortiWeb], sizeof(s_rep.ver[0]), "8.0.5");
    set_list("FortiWeb", "8.0.5", make_rows("13", 2, 3, 0, 0));
    report_request("77", kRepFull);
    std::string t = all_text();
    CHECK_EQ_INT(g_tg.size(), 2);   // Critical/High і короткий
    CHECK(has(t, "\n✅ Medium та Low відсутні\n") && !has(t, "📋"));
    // Дані неповні — друга половина є
    g_tg.clear();
    g_tg_done = 0;
    util_copy(s_rep.ver[kFortiSiem], sizeof(s_rep.ver[0]), "7.5.1");
    g_http_fail.insert(list_url("FortiSIEM", "7.5.1", 1));
    report_request("77", kRepFull);
    CHECK_EQ_INT(count(all_text(), "📋"), 1);
}

static void test_report_failed_version()
{
    set_report();
    const std::string bad = list_url("FortiWeb", "8.0.5", 1), part = list_url("FortiOS", "7.4.8", 3);
    g_http_fail = {bad, part};
    report_request("77", kRepFull);
    std::string t = all_text();
    CHECK_EQ_INT(count(t, "<b>FortiWeb 8.0.5</b>\n❌ Не вдалося отримати дані"), 3);   // обидві половини і короткий
    CHECK_EQ_INT(count(t, "перелік може бути неповним"), 3);
    CHECK_EQ_INT(std::count(g_urls.begin(), g_urls.end(), bad), 1);
    CHECK_EQ_INT(std::count(g_urls.begin(), g_urls.end(), part), 1);
    // Наступний звіт пробує знову
    g_http_fail.clear();
    g_tg.clear();
    g_tg_done = 0;
    report_request("77", kRepFull);
    t = all_text();
    CHECK(!has(t, "❌") && !has(t, "неповним"));
    CHECK_EQ_INT(count(t, "\">FG-IR-"), 140);
    CHECK_EQ_INT(std::count(g_urls.begin(), g_urls.end(), bad), 2);
    CHECK_EQ_INT(std::count(g_urls.begin(), g_urls.end(), list_url("FortiManager", "7.6.1", 1)), 1);
}

// Друга сторінка — не список: зібране лишається, але з позначкою. Рівно 15 чи 30 вразливостей — кінець списку справжній
static void test_report_bad_page()
{
    const std::string mark = "⚠️ <i>Частину даних отримати не вдалося — перелік може бути неповним</i>";
    const std::string p2 = list_url("FortiOS", "7.4.8", 2);
    for (RepKind kind : {kRepFull, kRepHigh, kRepLow}) {
        set_report();
        memset(s_rep.ver, 0, sizeof(s_rep.ver));
        util_copy(s_rep.ver[kFortiOS], sizeof(s_rep.ver[0]), "7.4.8");
        set_list("FortiOS", "7.4.8", make_rows("11", 4, 5, 15, 15));
        const std::string good = g_web[p2];
        g_web[p2] = "<html>Just a moment…</html>";
        report_request("77", kind);
        CHECK_EQ_INT(count(all_text(), mark), kind == kRepFull ? 3 : 1);   // повний — у половинах і в короткому
        CHECK(has(all_text(), "Вразливостей: 15 "));
        CHECK_EQ_INT(std::count(g_urls.begin(), g_urls.end(), p2), 1);
        CHECK(std::any_of(g_health.begin(), g_health.end(), [](const Health &h) { return h.src == kSrcPsirtList && !h.ok && h.fmt; }));
        g_web[p2] = good;   // наступний звіт пробує знову
        g_tg.clear();
        g_tg_done = 0;
        report_request("77", kind);
        CHECK(!has(all_text(), mark) && has(all_text(), "Вразливостей: 39 "));
        CHECK_EQ_INT(std::count(g_urls.begin(), g_urls.end(), p2), 2);
    }
    reset();
    set_list("FortiOS", "7.4.8", make_rows("11", 4, 5, 15, 15));
    g_web[p2] = "<html>Just a moment…</html>";
    psirt_ver_request("77", kFortiOS, 0, "7.4.8");
    CHECK(g_tg.size() == 1 && has(g_tg[0].text, mark));
    for (int n : {15, 30}) {
        reset();
        set_list("FortiOS", "7.4.8", make_rows("11", 4, 5, n - 9, 0));
        psirt_ver_request("77", kFortiOS, 0, "7.4.8");
        CHECK(g_tg.size() == 1 && !has(g_tg[0].text, mark) && has(g_tg[0].text, "Вразливостей: " + std::to_string(n) + " "));
    }
}

static void test_report_cache_age()
{
    // Кеш, що застарів би між половинами, служить до кінця звіту; після 30 хв — нове завантаження
    set_report();
    report_request("77", kRepFull);
    const size_t n = g_urls.size();
    g_timer_us += 29LL * 60 * 1000000;
    report_request("77", kRepFull);
    CHECK_EQ_INT(g_urls.size(), n);
    g_timer_us += 2LL * 60 * 1000000;
    report_request("77", kRepFull);
    CHECK_EQ_INT(g_urls.size(), 2 * n);
}

static void test_report_sched()
{
    set_report();
    g_tg_later = true;
    report_tick();
    CHECK(has(all_text(), "щоденний") && has(all_text(), "📋"));
    CHECK(!g_tg.empty() && g_tg[0].chat.empty());
    // Доставлено все, крім останньої частини, — і перезапуск: звіт приходить знову
    CHECK(has(g_tg.back().text, "<b>Потребує оновлення</b>"));
    g_tg.pop_back();
    tg_deliver();
    CHECK(!g_nvs.count("rep_key"));
    s_rd = {};
    g_tg.clear();
    g_tg_done = 0;
    report_tick();
    CHECK(!g_tg.empty());
    tg_deliver();
    CHECK(g_nvs.count("rep_key") == 1);
}

// ---------------------------------------------------------------------------
// 6. Каталог CISA KEV
// ---------------------------------------------------------------------------
static size_t kev_calls() { return std::count(g_urls.begin(), g_urls.end(), std::string(cfg::kKevUrl)); }

// Завантажити такий каталог з чистого стану
static void kev_load(const std::string &body)
{
    g_web[cfg::kKevUrl] = body;
    kev_init();
    kev_update();
}

static std::string kev_day(int64_t ts)
{
    char d[16];
    util_fmt_date(ts, d, sizeof(d));
    return d;
}

static void test_kev_catalog()
{
    const std::string file = data_file("kev.json");
    std::string blob;
    for (size_t chunk : {1, 7, 2048}) {
        reset();
        g_chunk = chunk;
        kev_load(file);
        CHECK_EQ_INT(kev_count(), 34);
        CHECK(g_health.size() == 1 && g_health[0].src == kSrcKev && g_health[0].ok);
        CHECK(blob.empty() || g_nvs["kev"] == blob);
        blob = g_nvs["kev"];
    }
    CHECK_EQ_INT(blob.size(), 34 * 16);
    KevHit h;
    CHECK(kev_find("FG-IR-25-084", nullptr, &h));
    CHECK_EQ_STR(h.cves, "CVE-2025-25249");
    CHECK_EQ_STR(kev_day(h.added), "09.09.2026");
    CHECK(kev_find("FG-IR-99-999", "CVE-2020-1, CVE-2018-13379", &h));   // номера в записі немає — за CVE
    CHECK_EQ_STR(h.cves, "CVE-2018-13379");
    CHECK(kev_find("FG-IR-24-535", nullptr, &h));   // два записи: обидва CVE, дата — найдавніша
    CHECK_EQ_STR(h.cves, "CVE-2025-24472, CVE-2024-55591");
    CHECK_EQ_STR(kev_day(h.added), "14.01.2025");
    CHECK(kev_find("FG-IR-25-1142", nullptr));
    CHECK(!kev_find("FG-IR-26-296", nullptr, &h) && !h.cves[0] && !h.added);
    CHECK(!kev_find("FG-IR-25-08", nullptr) && !kev_find("FG-IR-25-0840", nullptr));
    CHECK(!kev_find(nullptr, "CVE-2018-133790, CVE-2018-1337"));
    CHECK(!kev_find("", "") && !kev_find(nullptr, nullptr));
    CHECK(!kev_find(nullptr, "CVE-2026-156442"));   // Quantum — чужий виробник
    // Перезапуск без інтернету — таблиця з NVS
    g_http_fail.insert(cfg::kKevUrl);
    kev_init();
    kev_update();
    CHECK_EQ_INT(kev_count(), 34);
    CHECK(kev_find("FG-IR-25-084", nullptr));
}

static void test_kev_strings()
{
    // Дужки й лапки в рядках, вкладений об'єкт, чужий виробник зі згадкою Fortinet, запис довший за буфер
    const std::string fg = "\"vendorProject\":\"Fortinet\",\"dateAdded\":\"2026-01-02\"";
    const std::string body =
        "{\"title\":\"a } { \\\" b\",\"meta\":[1,2],\"vulnerabilities\":["
        "{\"cveID\":\"CVE-2026-0011\"," + fg + ",\"shortDescription\":\"x } \\\" { \\\\\",\"notes\":\"FG-IR-x FG-IR-26-011\"},"
        "{\"cveID\":\"CVE-2026-0012\"," + fg + ",\"extra\":{\"a\":{\"b\":\"}\"}},\"notes\":\"\"},"
        "{\"cveID\":\"CVE-2026-0013\",\"vendorProject\":\"Apache\",\"notes\":\"Fortinet FG-IR-26-013\"},"
        "{\"cveID\":\"CVE-2026-0014\"," + fg + ",\"notes\":\"" + std::string(cfg::kKevRecBuf, 'x') + "\"},"
        "{\"cveID\":\"CVE-2026-0015\"," + fg + "}]}";
    for (size_t chunk : {1, 7, 2048}) {
        reset();
        g_chunk = chunk;
        kev_load(body);
        CHECK_EQ_INT(kev_count(), 3);
        CHECK(kev_find("FG-IR-26-011", nullptr) && kev_find(nullptr, "CVE-2026-0012") && kev_find(nullptr, "CVE-2026-0015"));
        CHECK(!kev_find("FG-IR-26-013", "CVE-2026-0013") && !kev_find(nullptr, "CVE-2026-0014"));
    }
    // Понад kKevMax — найновіші
    std::string many = "{\"vulnerabilities\":[";
    for (size_t i = 0; i < cfg::kKevMax + 5; i++) {
        many += std::string(i ? "," : "") + "{\"cveID\":\"CVE-2026-" + std::to_string(10000 + i) + "\"," + fg + "}";
    }
    reset();
    kev_load(many + "]}");
    CHECK_EQ_INT(kev_count(), cfg::kKevMax);
    CHECK(kev_find(nullptr, "CVE-2026-10000") && !kev_find(nullptr, "CVE-2026-10256"));
}

static void test_kev_fail()
{
    const std::string file = data_file("kev.json");
    const struct {
        std::string body;   // "" — HTTP 503
        bool fmt;
    } bad[] = {{"", false},
               {"<html><style>a{b:c}</style><script>f({\"x\":1})</script>Just a moment…</html>", true},
               {file.substr(0, file.size() / 2), true},
               {"{}", true},
               {"{\"vulnerabilities\":[{\"cveID\":\"CVE-2026-1\",\"vendorProject\":\"Apache\"}]}", true}};
    for (const auto &b : bad) {
        reset();
        kev_load(file);
        const std::string saved = g_nvs["kev"];
        set_feed({{"FG-IR-26-900", "x", 9, "5.0", "Text.", make_csaf(true, {{"CVE-2026-1", {}, 5.0, "", {"FortiMail 1.0.0"}, "", ""}})}});
        g_timer_us += static_cast<int64_t>(cfg::kKevEveryMs) * 1000;
        g_health.clear();
        g_urls.clear();
        g_web[cfg::kKevUrl] = b.body;
        if (b.body.empty()) {
            g_http_fail.insert(cfg::kKevUrl);
        }
        run_check();
        const Health *k = nullptr;
        for (const Health &h : g_health) {
            k = h.src == kSrcKev ? &h : k;
        }
        CHECK(k && !k->ok && k->fmt == b.fmt && !k->err.empty());
        CHECK_EQ_INT(kev_count(), 34);
        CHECK(g_nvs["kev"] == saved);
        CHECK_EQ_INT(g_tg.size(), 0);
        // Повтор — за годину, не раніше
        g_timer_us += 59LL * 60 * 1000000;
        run_check();
        CHECK_EQ_INT(kev_calls(), 1);
        g_timer_us += 60LL * 1000000;
        g_http_fail.clear();
        g_web[cfg::kKevUrl] = file;
        run_check();
        CHECK_EQ_INT(kev_calls(), 2);
        g_timer_us += static_cast<int64_t>(cfg::kKevEveryMs - 1000) * 1000;   // далі — раз на добу
        run_check();
        CHECK_EQ_INT(kev_calls(), 2);
        g_timer_us += 1000000;
        run_check();
        CHECK_EQ_INT(kev_calls(), 3);
        CHECK(g_nvs["kev"] == saved);
    }
}

// 🔥 в сповіщенні про нове оголошення без жодної фрази: за номером, за CVE, немає
static void test_kev_new()
{
    const struct {
        const char *id, *cve;
        bool csaf, fire;
    } k[] = {{"FG-IR-25-084", "CVE-2026-5", true, true},    {"FG-IR-26-901", "CVE-2018-13379", true, true},
             {"FG-IR-26-901", "CVE-2026-5", true, false},   {"FG-IR-25-084", "CVE-2026-5", false, true}};
    for (const auto &c : k) {
        reset();
        kev_load(data_file("kev.json"));
        const std::string js = make_csaf(true, {{c.cve, {}, 7.5, "", {"FortiOS 7.4.1"}, "", "Plain summary of the issue."}});
        set_feed({{c.id, "Heap overflow", 9, "7.5", "FortiOS text.", js}});
        if (!c.csaf) {
            g_web.erase(std::string(cfg::kPsirtCsafPrefix) + c.id + ".json");
        }
        for (int i = 0; i < (c.csaf ? 1 : cfg::kPsirtCsafRetries); i++) {
            run_check();
        }
        CHECK_EQ_INT(g_tg.size(), 1);
        CHECK(!g_tg.empty() && has(g_tg[0].text, "🔥 <b>Активно експлуатується!</b>") == c.fire);
        CHECK_EQ_INT(s_recent[kFortiOS][0].exploited, c.fire);
    }
    // Оголошення додали до каталогу, а потім переглянули — «почали експлуатувати»
    reset();
    FeedItem i = {"FG-IR-25-084", "Heap overflow", 9, "7.5", "Text.",
                  make_csaf(true, {{"CVE-2026-5", {}, 7.5, "", {"FortiOS 7.4.1"}, "", ""}}), "2026-12-09"};
    set_feed({i});
    run_check();
    kev_load(data_file("kev.json"));
    i.rev = "2026-12-12";
    set_feed({i});
    run_check();
    CHECK(g_tg.size() == 2 && has(g_tg[1].text, "• 🔥🟠 7.5 ") && has(g_tg[1].text, "(почали експлуатувати)"));
}

// 🔥 у списках і звіті: за каталогом; за текстом Fortinet, коли в каталозі запису ще немає; без 🔥
static void test_kev_lists()
{
    for (int c = 0; c < 4; c++) {   // 0 — каталог за номером, 1 — за CVE, 2 — текст Fortinet, 3 — немає
        const std::string id = c == 0 ? "FG-IR-25-084" : "FG-IR-26-901", cve = c == 1 ? "CVE-2018-13379" : "CVE-2026-5";
        const bool fire = c < 3;
        reset();
        kev_load(data_file("kev.json"));
        if (c == 2) {
            RevRec v = {};
            v.hash = util_fnv1a(id.c_str());
            v.flags = kRevExploited;
            rev_put(v);
        }
        Recent r = {};
        util_copy(r.id, sizeof(r.id), id.c_str());
        util_copy(r.title, sizeof(r.title), "Title");
        util_copy(r.cve, sizeof(r.cve), cve.c_str());
        r.cvss10 = -1;
        r.sev = 4;
        r.ts = time_now();
        s_recent[kFortiOS][0] = r;
        s_recent_n[kFortiOS] = 1;
        std::vector<char> b(cfg::kTgMsgSize);
        const std::string link = "\">" + id + "</a>";
        psirt_recent_text(kFortiOS, b.data(), b.size());
        CHECK(has(b.data(), link + (fire ? " 🔥 · Critical" : " · Critical")));
        std::vector<char> js(32768);
        CHECK(psirt_json(js.data(), js.size()));
        CHECK(has(js.data(), fire ? "\"ex\":true" : "\"ex\":false"));
        CHECK_EQ_INT(s_recent[kFortiOS][0].exploited, 0);   // збережене не змінюється
        // «Останні 5 Critical» у боті й на сторінці
        const std::string row = "<html>fwb_id_1 <b>" + id + " Title</b><span class=\"cve\">" + cve +
                                "</span><b>Published:</b><br>Dec 01, 2026<p><b> Critical </b></p></html>";
        g_web[std::string(cfg::kPsirtListUrl) + "FortiOS&severity=5"] = row;
        CHECK(psirt_sev_request("77", kFortiOS, 4));
        CHECK(has(g_chat, "🔴 <a href=\"https://fortiguard.fortinet.com/psirt/" + id + link + (fire ? " 🔥 · 01.12.2026\n" : " · 01.12.2026\n")));
        free(s_sev_cache);
        s_sev_cache = nullptr;
        psirt_sev_web(kFortiOS, 4, js.data(), js.size());
        psirt_sev_web(kFortiOS, 4, js.data(), js.size());
        CHECK(has(js.data(), "\"state\":\"ready\"") && has(js.data(), fire ? "\"ex\":true" : "\"ex\":false"));
        // Звіт і «FortiOS 7.4.8»; короткий звіт — без рядків вразливостей
        g_web[list_url("FortiOS", "7.4.8", 1)] = row;
        CHECK(psirt_ver_request("77", kFortiOS, 0, "7.4.8"));
        const std::string line = "🔴 <a href=\"https://fortiguard.fortinet.com/psirt/" + id + link + (fire ? " 🔥 " : " ") + "Title · " + cve + "\n";
        CHECK(!g_tg.empty() && has(g_tg.back().text, line));
        // Пояснення — одразу під лічильниками і лише там, де позначка є
        const std::string cnt = "Вразливостей: 1 (🔴 1 · 🟠 0 · 🟡 0 · 🟢 0)\n", note = "🔥 Використовують у реальних атаках: 1\n";
        CHECK(has(g_tg.back().text, cnt + (fire ? note : "") + line));
        set_hw(kFortiOS, "7.4.8");
        CHECK(has(run_report(kRepHigh), cnt + (fire ? note : "") + line));
        // Вразливість — Critical: у частині Medium/Low її не враховано
        CHECK(has(run_report(kRepLow), cnt + "✅ Medium та Low відсутні\n"));
        g_newest["0:7.4"] = "7.4.14";
        const std::string brief = run_report(kRepUpdate);
        CHECK(has(brief, cnt + (fire ? note : "") + "⬆️") && !has(brief, "FG-IR"));
        if (c == 0) {   // кілька 🔥 різних рівнів і одна без позначки
            const auto li = [](const char *i, const char *lv) {
                return std::string("fwb_id_1 <b>") + i + " Title</b><span class=\"cve\">CVE-2026-5</span><b>Published:</b><br>Dec 01, 2026<p><b> " +
                       lv + " </b></p>";
            };
            g_web[list_url("FortiOS", "7.4.7", 1)] = "<html>" + li("FG-IR-26-060", "Critical") + li("FG-IR-25-084", "High") +
                                                     li("FG-IR-26-122", "Medium") + li("FG-IR-26-902", "Low") + "</html>";
            CHECK(psirt_ver_request("77", kFortiOS, 0, "7.4.7"));
            CHECK(has(g_tg.back().text, "Вразливостей: 4 (🔴 1 · 🟠 1 · 🟡 1 · 🟢 1)\n🔥 Використовують у реальних атаках: 3\n🔴 "));
            // Critical/High і Medium/Low — окремо, «Потребує оновлення» — разом; у повному звіті так само
            set_hw(kFortiOS, "7.4.7");
            const std::string c4 = "Вразливостей: 4 (🔴 1 · 🟠 1 · 🟡 1 · 🟢 1)\n🔥 Використовують у реальних атаках: ";
            CHECK(has(run_report(kRepHigh), c4 + "2\n🔴 "));
            CHECK(has(run_report(kRepLow), c4 + "1\n🟡 "));
            CHECK(has(run_report(kRepUpdate), c4 + "3\n⬆️"));
            const std::string full = run_report(kRepFull);
            CHECK(has(full, c4 + "2\n🔴 ") && has(full, c4 + "1\n🟡 ") && has(full, c4 + "3\n⬆️"));
        }
        psirt_status_text(b.data(), b.size());
        CHECK(has(b.data(), "<i>🔴 Critical · 🟠 High · 🟡 Medium · 🟢 Low\n🔥 Використовують у реальних атаках</i>"));
    }
}

static std::string rep_js()
{
    std::vector<char> b(1536);
    CHECK(report_json(b.data(), b.size()));
    return b.data();
}

static void test_report_clear()
{
    set_report();
    s_rep_clear = cfg::kRepClearDefaultMin;
    storage_set_blob("rep_set", &s_rep, sizeof(s_rep));   // NVS від 1.4.0: ключа rep_clr немає
    report_load();
    CHECK(has(rep_js(), "\"clear\":30,"));
    const std::string old = g_nvs["rep_set"];
    ReportSettings in = s_rep;
    char err[160];
    // Помилка в одному полі — не змінюється нічого
    in.hour = 7;
    for (const char *bad : {"", "1", "4", "1441", "-5", "5.5", "abc", " 30", "4294967296", "00000000030"}) {
        err[0] = '\0';
        CHECK(!report_save_settings(in, err, sizeof(err), bad));
        CHECK_EQ_STR(err, "Автоочищення звіту — від 5 до 1440 хвилин");
        CHECK(g_nvs["rep_set"] == old && !g_nvs.count("rep_clr") && s_rep.hour == 0 && s_rep_clear == 30);
    }
    in.hour = 24;
    CHECK(!report_save_settings(in, err, sizeof(err), "60"));
    CHECK(!g_nvs.count("rep_clr") && s_rep_clear == 30);
    in.hour = 0;
    for (const char *good : {"5", "1440", "0"}) {
        CHECK(report_save_settings(in, err, sizeof(err), good));
        s_rep_clear = 77;
        report_load();   // перезапуск
        CHECK(has(rep_js(), std::string("\"clear\":") + good + ","));
        CHECK_EQ_INT(g_nvs["rep_set"].size(), old.size());   // 1.4.0 після відкату прочитає
        CHECK(report_save_settings(in, err, sizeof(err)));    // сторінка до оновлення поля не надсилає
        CHECK_EQ_INT(s_rep_clear, atoi(good));
    }
    storage_set_u32("rep_clr", 3);
    report_load();
    CHECK_EQ_INT(s_rep_clear, 30);
    // Усі види звіту, на запит і за розкладом, — із заданим часом; відповідь на версію — без строку
    for (uint32_t min : {90u, 0u}) {
        s_rep_clear = min;
        for (RepKind k : {kRepFull, kRepHigh, kRepLow, kRepUpdate}) {
            CHECK(!run_report(k).empty());
            for (const Msg &m : g_tg) {
                CHECK_EQ_INT(m.temp, min * 60);
            }
        }
        g_tg.clear();
        g_tg_done = 0;
        s_rep_last_key = 0;
        report_tick();
        CHECK(g_tg.size() > 1);
        for (const Msg &m : g_tg) {
            CHECK(m.temp == min * 60 && m.chat.empty());
        }
    }
    s_rep_clear = 60;
    g_tg.clear();
    g_tg_done = 0;
    CHECK(psirt_ver_request("77", kFortiOS, 0, "7.4.8"));
    CHECK(!g_tg.empty() && g_tg[0].temp == 0);
    s_rep_clear = cfg::kRepClearDefaultMin;
}

// Які частини звіту надіслано: H — Critical/High, L — Medium/Low, B — «Потребує оновлення»
static std::string rep_parts()
{
    std::string o;
    for (const Msg &m : g_tg) {
        const char *p = !m.text.rfind("📊", 0) ? "H" : !m.text.rfind("📋", 0) ? "L" : !m.text.rfind("<b>Потребує оновлення</b>", 0) ? "B" : "";
        o += p;   // продовження довгої частини — без заголовка
    }
    return o;
}

static void test_report_parts()
{
    const struct {
        uint8_t on;
        const char *sched, *full;
    } k[] = {{kRepPartAll, "HLB", "HLB"}, {kRepPartFull, "HL", "HL"}, {kRepPartBrief, "B", "HLB"}, {0, "", "HL"}};
    for (const auto &c : k) {
        set_report();
        s_rep_parts = c.on;
        report_tick();
        CHECK_EQ_STR(rep_parts(), c.sched);
        CHECK_EQ_INT(g_nvs.count("rep_key"), c.on ? 1 : 0);
        CHECK(!c.on == g_tg.empty() && !s_rep_retry_ms);
        CHECK_EQ_INT(has(rep_js(), "\"next\":\"⚠️ вимкнено обидві версії звіту\""), !c.on);
        run_report(kRepFull);
        CHECK_EQ_STR(rep_parts(), c.full);
        run_report(kRepUpdate);
        CHECK_EQ_STR(rep_parts(), "B");
        run_report(kRepHigh);
        CHECK_EQ_STR(rep_parts(), "H");
        run_report(kRepLow);
        CHECK_EQ_STR(rep_parts(), "L");
    }
}

static void test_report_parts_save()
{
    set_report();
    char err[160];
    storage_set_blob("rep_set", &s_rep, sizeof(s_rep));   // NVS від 1.5.0: ключа rep_parts немає
    s_rep_parts = 0;
    report_load();
    CHECK(has(rep_js(), "\"full\":true,\"brief\":true,"));
    for (uint32_t bad : {4u, 255u, 256u, 0xFFFFFFFFu}) {
        storage_set_u32("rep_parts", bad);
        s_rep_parts = 0;
        report_load();
        CHECK_EQ_INT(s_rep_parts, kRepPartAll);
    }
    for (int parts = 0; parts <= kRepPartAll; parts++) {
        CHECK(report_save_settings(s_rep, err, sizeof(err), nullptr, parts));
        s_rep_parts = 77;
        report_load();   // перезапуск
        CHECK_EQ_INT(s_rep_parts, parts);
        CHECK(has(rep_js(), std::string("\"full\":") + (parts & 1 ? "true" : "false") + ",\"brief\":" + (parts & 2 ? "true" : "false") + ","));
        CHECK(report_save_settings(s_rep, err, sizeof(err)));         // сторінка, відкрита до оновлення
        CHECK(report_save_settings(s_rep, err, sizeof(err), "45"));
        CHECK_EQ_INT(s_rep_parts, parts);
        CHECK(!report_save_settings(s_rep, err, sizeof(err), "4", kRepPartAll - parts));   // помилка — не змінюється нічого
        CHECK_EQ_INT(s_rep_parts, parts);
        uint32_t v = 77;
        CHECK(storage_get_u32("rep_parts", &v) == ESP_OK && v == static_cast<uint32_t>(parts));
    }
    CHECK_EQ_INT(g_nvs["rep_set"].size(), 1 + 11 * 40 + 4);   // як у 1.5.0: після відкату вона його прочитає
    // Обидві було вимкнено, час на сьогодні минув — перший звіт наступного разу
    for (int parts : {1, 2, 3}) {
        set_report();
        CHECK(report_save_settings(s_rep, err, sizeof(err), nullptr, 0));
        report_tick();
        CHECK(report_save_settings(s_rep, err, sizeof(err), nullptr, parts));
        report_tick();
        CHECK(g_tg.empty() && g_nvs.count("rep_key") == 1);
        s_rep_last_key = 0;   // наступний період
        report_tick();
        CHECK(!g_tg.empty());
    }
    // Була ввімкнена хоча б одна — розклад не зсувається
    for (int was : {1, 2, 3}) {
        for (int parts : {1, 2, 3}) {
            set_report();
            CHECK(report_save_settings(s_rep, err, sizeof(err), nullptr, was));
            s_rep_last_key = 0;
            CHECK(report_save_settings(s_rep, err, sizeof(err), nullptr, parts));
            CHECK_EQ_INT(s_rep_last_key, 0);
            report_tick();
            CHECK_EQ_STR(rep_parts(), parts == 1 ? "HL" : parts == 2 ? "B" : "HLB");
        }
    }
}

// Час автоочищення не губиться, поки його вимкнено
static void test_report_clear_min()
{
    set_report();
    char err[160];
    storage_set_blob("rep_set", &s_rep, sizeof(s_rep));
    CHECK(report_save_settings(s_rep, err, sizeof(err), "45"));
    CHECK(has(rep_js(), "\"clear\":45,\"clear_min\":45,"));
    CHECK(report_save_settings(s_rep, err, sizeof(err), "0"));
    CHECK(has(rep_js(), "\"clear\":0,\"clear_min\":45,"));
    s_rep_clear = s_rep_clear_min = 77;
    report_load();   // перезапуск
    CHECK(has(rep_js(), "\"clear\":0,\"clear_min\":45,"));
    CHECK(report_save_settings(s_rep, err, sizeof(err), "0"));   // ще раз без змін
    CHECK(has(rep_js(), "\"clear\":0,\"clear_min\":45,"));
    // NVS від 1.5.0: лише rep_clr
    g_nvs.erase("rep_clm");
    storage_set_u32("rep_clr", 45);
    report_load();
    CHECK(has(rep_js(), "\"clear\":45,\"clear_min\":45,"));
    CHECK(report_save_settings(s_rep, err, sizeof(err), "0"));
    report_load();
    CHECK(has(rep_js(), "\"clear\":0,\"clear_min\":45,"));
    // У 1.5.0 було вимкнено — типовий час; хибне значення — теж
    for (uint32_t bad : {0u, 3u, 1441u}) {
        storage_set_u32("rep_clm", bad);
        report_load();
        CHECK(has(rep_js(), "\"clear\":0,\"clear_min\":30,"));
    }
    g_nvs.erase("rep_clm");
    report_load();
    CHECK(has(rep_js(), "\"clear\":0,\"clear_min\":30,"));
    // Після відкату час змінили в 1.5.0 — діє він, а не давній rep_clm
    storage_set_u32("rep_clm", 90);
    storage_set_u32("rep_clr", 60);
    report_load();
    CHECK(has(rep_js(), "\"clear\":60,\"clear_min\":60,"));
    s_rep_clear = s_rep_clear_min = cfg::kRepClearDefaultMin;
}

// ---------------------------------------------------------------------------
// 7. Звірка каталогу CISA KEV з версіями обладнання
// ---------------------------------------------------------------------------
static const std::string kKevHead =
    "<b>🔥 За даними американського агентства з кібербезпеки <a href=\"https://www.cisa.gov/known-exploited-vulnerabilities-catalog\">"
    "CISA</a>, ці вразливості вже використовують у реальних атаках. (";
static std::string kev_link(const std::string &id)
{
    return "<a href=\"https://fortiguard.fortinet.com/psirt/" + id + "\">" + id + "</a>";
}
// Номери оголошень (без року) у порядку показу
static Strs kev_ids(const std::string &t)
{
    Strs r;
    for (size_t p = t.find("\">FG-IR-"); p != std::string::npos; p = t.find("\">FG-IR-", p + 1)) {
        r.push_back(t.substr(p + 11, t.find('<', p) - p - 11));
    }
    return r;
}
// Перезапуск: версії обладнання — теж з NVS
static void kev_reboot()
{
    storage_set_blob("rep_set", &s_rep, sizeof(s_rep));
    reboot();
}
static void pass_min(int m) { g_timer_us += m * 60LL * 1000000; }
static void kev_hour(int hours = 1)   // планові перевірки щогодини
{
    for (int i = 0; i < hours; i++) {
        pass_min(60);
        kev_update();
        psirt_kev_check();
    }
}
static size_t kev_lists()   // завантажень списків версій
{
    return std::count_if(g_urls.begin(), g_urls.end(), [](const std::string &u) { return has(u, "&version="); });
}
static uint32_t kev_ver_hash_test(int p, const char *v) { return util_fnv1a((std::string(kProducts[p].name) + " " + v).c_str()); }
static const std::vector<Row> kRow280 = {{"FG-IR-26-280", 4, "Path confusion vulnerability in GUI"}, {"FG-IR-26-296", 4, "Other"}};
static const std::vector<Row> kRow084 = {{"FG-IR-25-999", 3, "Other"}, {"FG-IR-25-084", 3, "Heap-based buffer overflow in cw_acd daemon"}};

// Приклад з опису: FortiWeb 8.0.5 і дві версії FortiOS
static void kev_set()
{
    reset();
    kev_load(data_file("kev.json"));
    g_urls.clear();
    set_hw(kFortiWeb, "8.0.5");
    set_hw(kFortiOS, "7.4.8, 7.2.11");
    set_list("FortiWeb", "8.0.5", kRow280);
    set_list("FortiOS", "7.4.8", kRow084);
    set_list("FortiOS", "7.2.11", kRow084);
}

static void test_kev_check_text()
{
    kev_set();
    g_done = 0;
    psirt_kev_check();
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK_EQ_STR(all_text(), kKevHead + "2)</b>\n\n"
        "• 🔴 " + kev_link("FG-IR-26-280") + " · CVE-2026-142383 — Path confusion vulnerability in GUI (у CISA KEV з 16.12.2026)\n"
        "  Впливає на: FortiWeb 8.0.5\n"
        "• 🟠 " + kev_link("FG-IR-25-084") + " · CVE-2025-25249 — Heap-based buffer overflow in cw_acd daemon (у CISA KEV з 09.09.2026)\n"
        "  Впливає на: FortiOS 7.4.8, 7.2.11\n");
    CHECK(!g_tg.empty() && g_tg[0].origin == kTgOrigKev && g_tg[0].chat.empty() && !g_tg[0].temp);
    CHECK(!s_rep_busy && !s_ver_busy && g_done == 1);
    CHECK_EQ_INT(g_nvs["kev_sent"].size(), 3 * 8);
    // Кілька продуктів і кілька CVE; дата — найдавніша; введене двічі — один раз
    reset();
    kev_load(data_file("kev.json"));
    set_hw(kFortiOS, "7.0.16, 7.0.16");
    set_hw(kFortiWeb, "8.0.5");
    set_list("FortiOS", "7.0.16", {{"FG-IR-24-535", 4, "A & B"}});
    set_list("FortiWeb", "8.0.5", {{"FG-IR-24-535", 4, "A & B"}});
    psirt_kev_check();
    CHECK(has(all_text(), " · CVE-2025-24472, CVE-2024-55591 — A &amp; B (у CISA KEV з 14.01.2025)\n  Впливає на: FortiOS 7.0.16; FortiWeb 8.0.5\n"));
    // Порядок: рівень, далі дата в каталозі
    reset();
    kev_load(data_file("kev.json"));
    set_hw(kFortiOS, "7.0.1");
    set_list("FortiOS", "7.0.1", {{"FG-IR-24-535", 3, "x"}, {"FG-IR-25-084", 3, "x"}, {"FG-IR-26-280", 1, "x"}, {"FG-IR-24-029", 4, "x"}});
    psirt_kev_check();
    CHECK_EQ_STR(join(kev_ids(all_text())), "029 084 535 280");
}

static void test_kev_check_days()
{
    kev_set();
    psirt_kev_check();
    g_tg.clear();
    g_tg_done = 0;
    g_urls.clear();
    kev_hour(240);
    CHECK_EQ_INT(g_tg.size(), 0);
    CHECK_EQ_INT(kev_calls(), 10);
    CHECK_EQ_INT(kev_lists(), 30);
    // Перезапуск — нічого
    kev_reboot();
    psirt_kev_check();
    CHECK_EQ_INT(g_tg.size(), 0);
    // «Забути вразливості» стан не чіпає
    psirt_reset_history();
    kev_hour(25);
    CHECK_EQ_INT(g_tg.size(), 0);
}

static void test_kev_check_once()
{
    // CISA додала запис — лише про нього
    std::string file = data_file("kev.json");
    kev_set();
    const size_t cut = file.find("CVE-2026-142383");
    CHECK(cut != std::string::npos);
    file.replace(file.find("Fortinet", cut), 8, "Another!");
    kev_load(file);
    psirt_kev_check();
    CHECK_EQ_STR(join(kev_ids(all_text())), "084");
    g_tg.clear();
    g_tg_done = 0;
    kev_load(data_file("kev.json"));
    psirt_kev_check();
    CHECK_EQ_STR(join(kev_ids(all_text())), "280");
    // Введено іншу версію — лише про неї, без очікування доби
    g_tg.clear();
    g_tg_done = 0;
    set_hw(kFortiOS, "7.4.8, 7.2.11, 7.0.1");
    set_list("FortiOS", "7.0.1", kRow084);
    psirt_kev_check();
    CHECK(g_tg.size() == 1 && has(all_text(), "(1)</b>") && has(all_text(), "Впливає на: FortiOS 7.0.1\n"));
    CHECK_EQ_INT(g_nvs["kev_sent"].size(), 4 * 8);
    // Версію прибрано — пари забуто; повернули — знову повідомлення
    set_hw(kFortiOS, "7.2.11, 7.0.1");
    psirt_kev_check();
    CHECK_EQ_INT(g_nvs["kev_sent"].size(), 3 * 8);
    g_tg.clear();
    g_tg_done = 0;
    set_hw(kFortiOS, "7.4.8, 7.2.11, 7.0.1");
    psirt_kev_check();
    CHECK(g_tg.size() == 1 && has(all_text(), "Впливає на: FortiOS 7.4.8\n"));
    set_hw(kFortiOS, "");
    set_hw(kFortiWeb, "");
    psirt_kev_check();
    CHECK(!g_nvs.count("kev_sent"));
    // Перезапуск, поки повідомлення в черзі, — те саме ще раз; без перезапуску — вдруге не надсилати
    kev_set();
    g_tg_later = true;
    psirt_kev_check();
    const std::string first = all_text();
    kev_hour(25);
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK(!g_nvs.count("kev_sent"));
    kev_reboot();
    psirt_kev_check();
    CHECK(!first.empty() && all_text() == first);
    // Остаточна відмова — більше не надсилати
    kev_set();
    g_tg_later = true;
    psirt_kev_check();
    CHECK_EQ_INT(g_tg.size(), 1);
    g_tg_cb[kTgOrigKev](kTgOrigKev, g_tg[0].refs.data(), g_tg[0].refs.size(), false);
    g_tg_done = 1;
    kev_reboot();
    kev_hour(25);
    CHECK_EQ_INT(g_tg.size(), 0);
    // Fortinet уже повідомила про атаки — повідомлення однаково надходить
    kev_set();
    RevRec v = {};
    v.hash = util_fnv1a("FG-IR-26-280");
    v.flags = kRevExploited;
    rev_put(v);
    psirt_kev_check();
    CHECK(has(all_text(), "FG-IR-26-280"));
    // Таблиця повна — решту не надсилати
    kev_set();
    for (size_t i = 0; i < cfg::kKevSentMax - 1; i++) {
        s_kev_sent[s_kev_sent_n++] = {static_cast<uint32_t>(i), kev_ver_hash_test(kFortiWeb, "8.0.5")};
    }
    psirt_kev_check();
    CHECK_EQ_INT(kev_ids(all_text()).size(), 1);
    CHECK_EQ_INT(s_kev_sent_n, cfg::kKevSentMax);
    kev_hour(25);
    CHECK_EQ_INT(g_tg.size(), 1);
    // Сповіщення про продукт вимкнено
    kev_set();
    PsirtSettings set;
    psirt_get_settings(&set);
    set.notify = static_cast<uint16_t>(set.notify & ~product_bit(kFortiOS));
    {
        Guard g;
        s_set = set;
    }
    psirt_kev_check();
    CHECK_EQ_STR(join(kev_ids(all_text())), "280");
    set.notify |= product_bit(kFortiOS);
    s_set = set;
}

static void test_kev_check_fail()
{
    // Друга сторінка недоступна: збіг з першої — одразу, з другої — коли відкрилася
    reset();
    kev_load(data_file("kev.json"));
    g_urls.clear();
    set_hw(kFortiOS, "7.4.8");
    std::vector<Row> rows = make_rows("11", 0, 20, 0, 0);
    rows[0] = {"FG-IR-25-084", 3, "One"};
    rows[17] = {"FG-IR-24-535", 3, "Two"};
    set_list("FortiOS", "7.4.8", rows);
    g_http_fail.insert(list_url("FortiOS", "7.4.8", 2));
    psirt_kev_check();
    CHECK_EQ_STR(join(kev_ids(all_text())), "084");
    g_tg.clear();
    g_tg_done = 0;
    g_http_fail.clear();
    pass_min(59);
    psirt_kev_check();
    CHECK_EQ_INT(g_tg.size(), 0);
    pass_min(1);
    psirt_kev_check();
    CHECK_EQ_STR(join(kev_ids(all_text())), "535");
    // FortiGuard не відповідає, 33 версії: не більше двох за спробу, спроба — раз на годину
    reset();
    kev_load(data_file("kev.json"));
    for (int p = 0; p < kProductCount; p++) {
        set_hw(p, "7.4.1, 7.2.2, 7.0.3");
    }
    for (int p = 0; p < kProductCount; p++) {
        for (const char *ver : {"7.4.1", "7.2.2", "7.0.3"}) {
            for (const char *n : {"FortiClientWindows", "FortiClientMac", "FortiClientLinux", "FortiClientEMS", kProducts[p].name}) {
                g_http_fail.insert(list_url(n, ver, 1));
            }
        }
    }
    g_urls.clear();
    for (int m = 0; m < 180; m += 10) {   // перевірка кожні 10 хвилин, 3 години
        psirt_kev_check();
        pass_min(10);
    }
    CHECK_EQ_INT(kev_lists(), 3 * 2);
    CHECK_EQ_INT(std::set<std::string>(g_urls.begin(), g_urls.end()).size(), 2);
    CHECK(!s_rep_busy && !s_ver_busy);
    CHECK_EQ_INT(g_tg.size(), 0);
}

static int g_kev_req = -1;   // відповідь на звіт, замовлений під час звірки
static void test_kev_check_busy()
{
    kev_set();
    s_rep_busy = true;
    psirt_kev_check();
    CHECK_EQ_INT(kev_lists() + g_tg.size(), 0);
    s_rep_busy = false;
    g_on_http = [](const std::string &u) {
        if (has(u, "&version=") && g_kev_req < 0) {
            g_kev_req = report_request("77", kRepHigh);
        }
    };
    psirt_kev_check();
    g_on_http = nullptr;
    CHECK_EQ_INT(g_kev_req, kRepReqVerBusy);
    CHECK_EQ_INT(g_tg.size(), 1);
    CHECK_EQ_INT(report_request("77", kRepHigh), kRepReqOk);
    // Каталог порожній — чекати
    kev_set();
    g_nvs.erase("kev");
    kev_init();
    psirt_kev_check();
    CHECK_EQ_INT(kev_lists() + g_tg.size(), 0);
    // Черга повна — збіг не губиться
    kev_set();
    g_tg_room = 0;
    psirt_kev_check();
    CHECK_EQ_INT(s_kev_fly_n, 0);
    CHECK(!g_nvs.count("kev_sent"));
    g_tg_room = SIZE_MAX;
    kev_hour();
    CHECK_EQ_STR(join(kev_ids(all_text())), "280 084");
}

static void test_kev_check_many()
{
    // 80 вразливостей, 3 версії; черга вміщує дві частини — решта за годину
    for (size_t room : {SIZE_MAX, static_cast<size_t>(2)}) {
        reset();
        std::string cat = "{\"vulnerabilities\":[";
        std::vector<Row> rows;
        for (int i = 0; i < 80; i++) {
            const std::string id = "FG-IR-26-" + std::to_string(100 + i);
            cat += std::string(i ? "," : "") + "{\"cveID\":\"CVE-2026-" + std::to_string(5000 + i) +
                   "\",\"vendorProject\":\"Fortinet\",\"dateAdded\":\"2026-12-01\",\"notes\":\"" + id + "\"}";
            rows.push_back({id, 1 + i % 4, std::string(110, '&')});
        }
        kev_load(cat + "]}");
        set_hw(kFortiOS, "7.4.8, 7.2.11, 7.0.1");
        for (const char *v : {"7.4.8", "7.2.11", "7.0.1"}) {
            set_list("FortiOS", v, rows);
        }
        g_tg_room = room;
        psirt_kev_check();
        g_tg_room = SIZE_MAX;
        kev_hour(26);
        const Strs ids = kev_ids(all_text());
        CHECK_EQ_INT(ids.size(), 80);
        CHECK_EQ_INT(std::set<std::string>(ids.begin(), ids.end()).size(), 80);
        CHECK_EQ_INT(count(all_text(), "\n  Впливає на: FortiOS 7.4.8, 7.2.11, 7.0.1\n"), 80);
        CHECK(has(g_tg[1].text, room == SIZE_MAX ? "(80) · частина 2</b>" : "· частина 2</b>"));
        for (const Msg &m : g_tg) {
            CHECK(util_tg_visible_len(m.text.c_str()) <= 4096 && m.text.size() < cfg::kTgMsgSize);
        }
        CHECK_EQ_INT(s_kev_sent_n, 240);
    }
}

int main()
{
    psirt_init();
    const struct {
        const char *name;
        void (*fn)();
    } tests[] = {
        {"CSAF 2.0 і 2.1 — однаковий розбір", test_csaf_same},
        {"CSAF 2.1 — сповіщення FG-IR-26-296", test_csaf21_message},
        {"рівень за балом без baseSeverity", test_sev_by_score},
        {"CSAF без оцінки — «змінився формат»", test_no_score},
        {"груднева пачка: порядок стрічки як зараз", test_order_now},
        {"груднева пачка: за назвою", test_order_title},
        {"груднева пачка: випадковий порядок", test_order_random},
        {"порядок за однакового балу", test_order_ties},
        {"рядок зведення", test_overflow_line},
        {"ознака експлуатації — увесь опис і CSAF", test_exploited},
        {"ознака експлуатації — формулювання", test_exploited_phrases},
        {"черга повна — решта наступного разу", test_queue_full},
        {"мало пам'яті — у зведення", test_low_memory},
        {"повтор номера у стрічці", test_feed_duplicate},
        {"тестова пачка /testburst", test_burst},
        {"переліки: FG-IR-25-122 — повністю", test_lists_122},
        {"переліки: 30 рядків — повністю", test_lists_30},
        {"переліки: 11 продуктів по 7 гілок", test_lists_77},
        {"переліки: більше за буфер", test_lists_over_buffer},
        {"CVE: до 10, далі «і ще N»", test_cves},
        {"спершу коротшає опис", test_short_desc_first},
        {"версії обладнання: форми known_affected", test_hw_table},
        {"версії обладнання: повне сповіщення", test_hw_message},
        {"версії обладнання: порядок і зведення", test_hw_overflow},
        {"версії обладнання: усі продукти, частинами", test_hw_all},
        {"переліки: уточнення перед діапазоном", test_fmt_affected},
        {"оновлені: перша перевірка — мовчки", test_rev_upgrade},
        {"оновлені: повідомлення, доставка, перезапуск", test_rev_message},
        {"оновлені: збої, фільтри, повернення у стрічку", test_rev_rules},
        {"оновлені: давнє оголошення, нове для плати", test_rev_old_new},
        {"оновлені: частинами", test_rev_parts},
        {"стрічка PSIRT: дати, обрив, не RSS", test_feed_parse},
        {"CSAF: заготовка, не JSON, обрив", test_csaf_bad},
        {"список FortiGuard: рядки на межі порцій", test_list_rows},
        {"список FortiGuard: довгий запис", test_list_long_row},
        {"каталог CISA KEV: записи Fortinet, порції", test_kev_catalog},
        {"каталог CISA KEV: дужки й лапки в рядках, межі", test_kev_strings},
        {"каталог CISA KEV: збої", test_kev_fail},
        {"🔥 за каталогом: сповіщення", test_kev_new},
        {"🔥 за каталогом: списки й звіт", test_kev_lists},
        {"звірка з каталогом: текст, порядок", test_kev_check_text},
        {"звірка з каталогом: 10 діб, перезапуск", test_kev_check_days},
        {"звірка з каталогом: кожен збіг — один раз", test_kev_check_once},
        {"звірка з каталогом: збої FortiGuard", test_kev_check_fail},
        {"звірка з каталогом: звіт, черга", test_kev_check_busy},
        {"звірка з каталогом: 80 вразливостей", test_kev_check_many},
        {"автоочищення звіту: межі, збереження, види", test_report_clear},
        {"автоочищення звіту: час, доки вимкнено", test_report_clear_min},
        {"повна й коротка версії: що надсилається", test_report_parts},
        {"повна й коротка версії: збереження, розклад", test_report_parts_save},
        {"версія: розбір повідомлення", test_version_parse},
        {"версія: відповідь, кеш, зайнято", test_version_answer},
        {"версія: довгий перелік — два повідомлення", test_version_long},
        {"версія: немає вразливостей, збій", test_version_none},
        {"версія: платформи FortiClient", test_version_forticlient},
        {"звіт: повний і половини", test_report_full},
        {"звіт: Medium/Low немає", test_report_no_minor},
        {"короткий звіт: текст", test_brief_exact},
        {"короткий звіт: які версії показувати", test_brief_rules},
        {"короткий звіт: 33 версії", test_brief_33},
        {"звіт: версія не завантажилась", test_report_failed_version},
        {"звіт: друга сторінка — не список", test_report_bad_page},
        {"звіт: вік кешу", test_report_cache_age},
        {"звіт: плановий, перезапуск до доставки", test_report_sched},
    };
    for (const auto &t : tests) {
        const int before = g_fail;
        t.fn();
        printf("%s %s\n", g_fail == before ? "[ок]     " : "[ПОМИЛКА]", t.name);
    }
    printf("psirt: перевірок: %d, помилок: %d\n", g_pass + g_fail, g_fail);
    return g_fail ? 1 : 0;
}
