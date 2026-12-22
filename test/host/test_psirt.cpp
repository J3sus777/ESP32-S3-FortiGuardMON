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

// «Мало пам'яті»: великі блоки (від g_big_alloc байтів) закінчуються після g_big_left виділень
static size_t g_big_alloc = 0;   // 0 — не обмежувати
static int g_big_left = 0;
static void *test_malloc(size_t n)
{
    if (g_big_alloc && n >= g_big_alloc && g_big_left-- <= 0) {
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

struct Health {
    HealthSrc src;
    bool ok;
    bool fmt;
    std::string err;
};
static std::vector<Health> g_health;

struct Msg {
    std::string text;
    uint8_t origin;
    std::vector<uint32_t> refs;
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
    for (size_t o = 0; o < body.size(); o += 1000) {   // порціями, як з мережі
        if (!cb(body.data() + o, std::min<size_t>(1000, body.size() - o), ctx)) {
            break;
        }
    }
    return 200;
}

std::atomic<bool> g_have_ip{true};
bool telegram_send_chat(const char *, const char *) { return true; }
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
    g_tg.push_back({o.html, o.origin, std::vector<uint32_t>(o.refs, o.refs + o.nrefs)});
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
void health_task_beat(HealthTask) {}
void health_task_done(HealthTask) {}
bool auth_has_reppw() { return false; }
int64_t time_now() { return 1797900000; }
bool time_is_synced() { return true; }
uint8_t fortios_fct_platforms() { return kFctPlatAll; }
void fortios_get_settings(FosSettings *out) { *out = {}; }
bool fortios_branch_newest(int, int, int, char *, size_t, char *, size_t) { return false; }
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
};

static void set_feed(const std::vector<FeedItem> &items)
{
    std::string f = "<rss><channel>";
    for (const FeedItem &i : items) {
        const std::string url = std::string(cfg::kPsirtCsafPrefix) + i.id + ".json";
        g_web[url] = i.csaf;
        char date[48];
        snprintf(date, sizeof(date), "Wed, %02d Dec 2026 00:00:00 -0700", i.day);
        f += "<item><title>" + i.title + "</title><link>" + cfg::kPsirtArticleUrl + i.id + "</link><description><![CDATA[<p>" +
             (i.cvss.empty() ? "" : "<strong>\nCVSSv3 Score:\n</strong>\n" + i.cvss + "\n</p><p>") + i.desc +
             "</p>]]></description><pubDate>" + date + "</pubDate><csaf:link>" + url + "</csaf:link></item>";
    }
    g_web[cfg::kPsirtFeedUrl] = f + "</channel></rss>";
}

// Стан «плата вже працює»: стрічку колись бачили, нічого не відомо, пробне завантаження CSAF сьогодні вже було
static void reset()
{
    g_web.clear();
    g_health.clear();
    g_tg.clear();
    g_tg_done = 0;
    g_tg_room = SIZE_MAX;
    g_tg_later = false;
    g_big_alloc = 0;
    s_known_n = 0;
    s_inflight_n = 0;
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
    };
    for (const auto &t : tests) {
        const int before = g_fail;
        t.fn();
        printf("%s %s\n", g_fail == before ? "[ок]     " : "[ПОМИЛКА]", t.name);
    }
    printf("psirt: перевірок: %d, помилок: %d\n", g_pass + g_fail, g_fail);
    return g_fail ? 1 : 0;
}
