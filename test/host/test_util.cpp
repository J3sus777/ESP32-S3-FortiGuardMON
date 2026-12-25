// Host-тести чистих функцій util.cpp (без ESP-IDF): довжина й розбиття повідомлень Telegram, простий текст,
// екранування, розбір помилок Bot API. Запуск — test/host/run.sh або run.ps1
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "util.h"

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
            printf("  ПОМИЛКА %s:%d: %s\n    отримано:   \"%s\"\n    очікувалось: \"%s\"\n", __FILE__, __LINE__, #a, \
                   sa_.c_str(), sb_.c_str());                                                                          \
        }                                                                                                              \
    } while (0)

// Коректний UTF-8 (без обірваних послідовностей)
static bool valid_utf8(const std::string &s)
{
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t n = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
        if (!n || i + n > s.size()) {
            return false;
        }
        for (size_t k = 1; k < n; k++) {
            if ((static_cast<unsigned char>(s[i + k]) & 0xC0) != 0x80) {
                return false;
            }
        }
        i += n;
    }
    return true;
}

static int count(const std::string &s, const char *sub)
{
    int n = 0;
    for (size_t p = s.find(sub); p != std::string::npos; p = s.find(sub, p + 1)) {
        n++;
    }
    return n;
}

// Теги збалансовані і жоден не обірваний
static bool tags_balanced(const std::string &s)
{
    static const char *const kTags[] = {"b", "i", "a", "code", "pre", "u", "s"};
    for (const char *t : kTags) {
        std::string open1 = std::string("<") + t + ">";
        std::string open2 = std::string("<") + t + " ";
        std::string close = std::string("</") + t + ">";
        if (count(s, open1.c_str()) + count(s, open2.c_str()) != count(s, close.c_str())) {
            return false;
        }
    }
    return count(s, "<") == count(s, ">");
}

struct Part {
    std::string text;
    bool plain;
};

static bool collect(const char *text, size_t len, bool plain, void *ctx)
{
    static_cast<std::vector<Part> *>(ctx)->push_back({std::string(text, len), plain});
    return true;
}

static std::vector<Part> split(const std::string &html, size_t max_vis, size_t max_bytes)
{
    std::vector<Part> parts;
    std::vector<char> work(html.size() + 1);
    size_t n = util_tg_split(html.c_str(), max_vis, max_bytes, work.data(), work.size(), collect, &parts);
    CHECK_EQ_INT(n, parts.size());
    return parts;
}

// ---------------------------------------------------------------------------
static void test_visible_len()
{
    printf("util_tg_visible_len\n");
    CHECK_EQ_INT(util_tg_visible_len(""), 0);
    CHECK_EQ_INT(util_tg_visible_len("Hello, world"), 12);
    CHECK_EQ_INT(util_tg_visible_len("Привіт"), 6);               // кирилиця — 2 байти, 1 символ
    CHECK_EQ_INT(util_tg_visible_len("\xF0\x9F\x9B\xA1"), 2);      // 🛡 (U+1F6E1) — 2 одиниці UTF-16
    CHECK_EQ_INT(util_tg_visible_len("\xE2\x9A\xA1"), 1);          // ⚡ (U+26A1, BMP) — 1
    CHECK_EQ_INT(util_tg_visible_len("🟡 x"), 4);
    CHECK_EQ_INT(util_tg_visible_len("&lt;b&gt; &amp; &quot;q&quot; &#39;"), 11);
    CHECK_EQ_INT(util_tg_visible_len("<b>жирний</b>"), 6);
    CHECK_EQ_INT(util_tg_visible_len("<a href=\"https://fortiguard.fortinet.com/psirt/FG-IR-25-123\">FG-IR-25-123</a>"), 12);
    CHECK_EQ_INT(util_tg_visible_len("a & b"), 5);                 // одиночний & — звичайний символ
    // Обірваний UTF-8 у кінці: не виходити за '\0'
    CHECK_EQ_INT(util_tg_visible_len("ab\xF0\x9F"), 3);
    CHECK_EQ_INT(util_tg_visible_len("\xD0"), 1);
}

// Звіт із 72 рядків: 🟡 <a href=…>FG-IR-25-NNN</a> <назва 90–119 символів> · CVE-2025-NNNNN
static std::string make_report(int lines)
{
    std::string s = "📋 <b>Вразливості Medium та Low</b> · 21.12.2026\n\n<b>FortiOS 7.4.8</b>\n"
                    "вразливостей: 72 (🔴 0 · 🟠 0 · 🟡 40 · 🟢 32)\n";
    static const char *const kWords[] = {"Improper", "neutralization", "of", "input", "during", "web", "page",
                                         "generation", "in", "FortiOS", "SSL-VPN", "allows", "remote", "attacker",
                                         "to", "execute", "unauthorized", "code", "via", "crafted", "requests"};
    for (int i = 0; i < lines; i++) {
        char id[32];
        snprintf(id, sizeof(id), "FG-IR-25-%03d", 100 + i);
        std::string title;
        const size_t want = 90 + static_cast<size_t>(i % 30);   // 90–119 символів
        for (int w = i; title.size() < want; w++) {
            if (!title.empty()) {
                title += ' ';
            }
            title += kWords[w % (sizeof(kWords) / sizeof(kWords[0]))];
        }
        title.resize(want);
        char line[512];
        snprintf(line, sizeof(line), "%s <a href=\"https://fortiguard.fortinet.com/psirt/%s\">%s</a> %s · CVE-2025-%05d\n",
                 i < 40 ? "🟡" : "🟢", id, id, title.c_str(), 12345 + i);
        s += line;
    }
    return s;
}

static void test_split()
{
    printf("util_tg_split\n");
    // Повідомлення в межах ліміту — одна частина без змін
    {
        auto parts = split("<b>Коротко</b>\nрядок", 3900, 7167);
        CHECK_EQ_INT(parts.size(), 1);
        CHECK_EQ_STR(parts[0].text, "<b>Коротко</b>\nрядок");
        CHECK(!parts[0].plain);
    }
    // Звіт із 72 довгими назвами
    const std::string rep = make_report(72);
    printf("  звіт: %zu байтів, %zu видимих символів\n", rep.size(), util_tg_visible_len(rep.c_str()));
    CHECK(util_tg_visible_len(rep.c_str()) > 3900);   // без розбиття Telegram відповів би «message is too long»
    for (size_t max_bytes : {static_cast<size_t>(7167), static_cast<size_t>(100000)}) {
        auto parts = split(rep, 3900, max_bytes);
        printf("  max_bytes %zu: частин %zu\n", max_bytes, parts.size());
        CHECK(parts.size() >= 2);
        std::string joined;
        for (const Part &p : parts) {
            CHECK(!p.plain);
            CHECK(util_tg_visible_len(p.text.c_str()) <= 3900);
            CHECK(p.text.size() <= max_bytes);
            CHECK(tags_balanced(p.text));
            CHECK(valid_utf8(p.text));
            joined += p.text;
        }
        CHECK(joined == rep);   // без втрат
    }
    // Малий ліміт: ріже на межі рядків, теги не розриваються
    {
        auto parts = split(rep, 500, 1000);
        std::string joined;
        for (const Part &p : parts) {
            CHECK(util_tg_visible_len(p.text.c_str()) <= 500);
            CHECK(p.text.size() <= 1000);
            CHECK(tags_balanced(p.text));
            CHECK(valid_utf8(p.text));
            joined += p.text;
        }
        CHECK(joined == rep);
    }
    // Спершу абзац ("\n\n")
    {
        std::string s = std::string(50, 'a') + "\n\n" + std::string(10, 'b') + "\n" + std::string(30, 'c');
        auto parts = split(s, 80, 1000);
        CHECK_EQ_INT(parts.size(), 2);
        CHECK_EQ_STR(parts[0].text, std::string(50, 'a') + "\n\n");
        // Абзац на самому початку частини — тоді краще рядок
        s = std::string(10, 'a') + "\n\n" + std::string(50, 'b') + "\n" + std::string(30, 'c');
        parts = split(s, 80, 1000);
        CHECK_EQ_INT(parts.size(), 2);
        CHECK_EQ_STR(parts[0].text, std::string(10, 'a') + "\n\n" + std::string(50, 'b') + "\n");
    }
    // Перенос усередині <pre> — не місце для розрізу
    {
        std::string s = "<pre>" + std::string(20, 'x') + "\n" + std::string(20, 'y') + "</pre>\n" + std::string(30, 'z');
        auto parts = split(s, 50, 1000);
        CHECK_EQ_INT(parts.size(), 2);
        CHECK(tags_balanced(parts[0].text));
    }
    // Рядок без переносів, довший за ліміт, — простим текстом на пробілах
    {
        std::string s = "Вступ\n<b>Довгий</b>";
        for (int i = 0; i < 60; i++) {
            s += " слово&amp;" + std::to_string(i);
        }
        s += " <a href=\"https://x.y/z\">посилання</a>\nКінець";
        auto parts = split(s, 100, 1000);
        CHECK(parts.size() >= 4);
        CHECK_EQ_STR(parts[0].text, "Вступ\n");
        CHECK(!parts[0].plain);
        CHECK(!parts.back().plain);
        CHECK_EQ_STR(parts.back().text, "Кінець");
        std::string plain;
        for (size_t i = 1; i + 1 < parts.size(); i++) {
            CHECK(parts[i].plain);
            CHECK(valid_utf8(parts[i].text));
            CHECK(parts[i].text.size() <= 1000);
            CHECK(parts[i].text[0] != ' ');
            plain += (plain.empty() ? "" : " ") + parts[i].text;
        }
        CHECK(plain.find("<") == std::string::npos);
        CHECK(plain.find("слово&59") != std::string::npos);
        CHECK(plain.find("посилання (https://x.y/z)") != std::string::npos);
    }
    // Емодзі на межі ліміту: не розривати
    {
        std::string s;
        for (int i = 0; i < 50; i++) {
            s += "🛡\n";
        }
        auto parts = split(s, 9, 1000);
        for (const Part &p : parts) {
            CHECK(valid_utf8(p.text));
            CHECK(util_tg_visible_len(p.text.c_str()) <= 9);
        }
    }
}

static void test_plain()
{
    printf("util_html_to_plain\n");
    char out[512];
    util_html_to_plain("<b>Hi</b> <a href=\"https://a.b/c?x=1&amp;y=2\">Doc</a> &lt;x&gt; &quot;q&quot; &#39;s", out,
                       sizeof(out));
    CHECK_EQ_STR(out, "Hi Doc (https://a.b/c?x=1&y=2) <x> \"q\" 's");
    util_html_to_plain("📄 <a href=\"https://fortiguard.fortinet.com/psirt/\">https://fortiguard.fortinet.com/psirt/</a>",
                       out, sizeof(out));
    CHECK_EQ_STR(out, "📄 https://fortiguard.fortinet.com/psirt/");
    util_html_to_plain("<i>курсив</i> & <code>код</code>", out, sizeof(out));
    CHECK_EQ_STR(out, "курсив & код");
    // Обрізання на межі символу
    char small[6];
    util_html_to_plain("Привіт", small, sizeof(small));
    CHECK_EQ_STR(small, "Пр");
    char tiny[5];
    util_html_to_plain("ab🛡", tiny, sizeof(tiny));
    CHECK_EQ_STR(tiny, "ab");
}

static void test_escape()
{
    printf("util_html_escape\n");
    char out[64];
    util_html_escape(out, sizeof(out), "a<b>&\"c\"");
    CHECK_EQ_STR(out, "a&lt;b&gt;&amp;&quot;c&quot;");
    char small[8];
    util_html_escape(small, sizeof(small), "a<Привіт");
    CHECK_EQ_STR(small, "a&lt;П");
    CHECK(valid_utf8(small));
    char s2[6];
    util_html_escape(s2, sizeof(s2), "xy🛡z");
    CHECK_EQ_STR(s2, "xy");
    for (size_t sz = 1; sz < 20; sz++) {
        char b[20];
        util_html_escape(b, sz, "Ще 🟡 нові <вразливості>");
        CHECK(valid_utf8(b));
        CHECK(strlen(b) < sz);
    }
}

static void test_parse_error()
{
    printf("tg_parse_error\n");
    TgErr e = tg_parse_error(429, "{\"ok\":false,\"error_code\":429,\"description\":\"Too Many Requests: retry after 35\","
                                  "\"parameters\":{\"retry_after\":35}}");
    CHECK_EQ_INT(e.code, 429);
    CHECK_EQ_INT(e.retry_after, 35);
    CHECK_EQ_INT(e.migrate_to, 0);
    CHECK_EQ_STR(e.desc, "Too Many Requests: retry after 35");
    CHECK(!e.bad_html && !e.too_long && !e.chat_not_found);

    e = tg_parse_error(400, "{\"ok\":false,\"error_code\":400,\"description\":\"Bad Request: group chat was upgraded to a "
                            "supergroup chat\",\"parameters\":{\"migrate_to_chat_id\":-1001234567890}}");
    CHECK_EQ_INT(e.code, 400);
    CHECK(e.migrate_to == -1001234567890LL);
    char id[32];
    snprintf(id, sizeof(id), "%lld", (long long)e.migrate_to);
    CHECK_EQ_STR(id, "-1001234567890");

    e = tg_parse_error(400, "{\"ok\":false,\"error_code\":400,\"description\":\"Bad Request: can't parse entities: "
                            "Unsupported start tag \\\"x\\\" at byte offset 10\"}");
    CHECK(e.bad_html);
    CHECK(!e.too_long);
    CHECK_EQ_STR(e.desc, "Bad Request: can't parse entities: Unsupported start tag \"x\" at byte offset 10");

    e = tg_parse_error(400, "{\"ok\":false,\"error_code\":400,\"description\":\"Bad Request: message is too long\"}");
    CHECK(e.too_long);
    CHECK(!e.bad_html && !e.chat_not_found);

    e = tg_parse_error(400, "{\"ok\":false,\"error_code\":400,\"description\":\"Bad Request: chat not found\"}");
    CHECK(e.chat_not_found);
    CHECK_EQ_INT(e.code, 400);

    e = tg_parse_error(403, "{\"ok\":false,\"error_code\":403,\"description\":\"Forbidden: bot was kicked from the "
                            "supergroup chat\"}");
    CHECK_EQ_INT(e.code, 403);
    CHECK(!e.chat_not_found && !e.bad_html && !e.too_long);
    CHECK_EQ_STR(e.desc, "Forbidden: bot was kicked from the supergroup chat");

    e = tg_parse_error(401, "{\"ok\":false,\"error_code\":401,\"description\":\"Unauthorized\"}");
    CHECK_EQ_INT(e.code, 401);
    CHECK_EQ_STR(e.desc, "Unauthorized");

    // Мережа: тіла немає
    e = tg_parse_error(-1, "");
    CHECK_EQ_INT(e.code, -1);
    CHECK_EQ_STR(e.desc, "");
    e = tg_parse_error(502, nullptr);
    CHECK_EQ_INT(e.code, 502);
}

static void test_backoff()
{
    printf("util_backoff\n");
    const int want[] = {30, 60, 120, 240, 480, 960, 1440, 1440};
    for (int i = 0; i < 8; i++) {
        CHECK_EQ_INT(util_backoff(30, i + 1, 1440), want[i]);
    }
    CHECK_EQ_INT(util_backoff(30, 1000000, 1440), 1440);
    CHECK_EQ_INT(util_backoff(30, 1, 15), 15);   // інтервал перевірки коротший за паузу
    CHECK_EQ_INT(util_backoff(30, 5, 0xffffffffu), 480);
    CHECK_EQ_INT(util_backoff(30, 100, 0xffffffffu), 0xffffffffu);
}

int main()
{
    test_visible_len();
    test_split();
    test_plain();
    test_escape();
    test_parse_error();
    test_backoff();
    printf("\nПеревірок: %d, помилок: %d\n", g_pass + g_fail, g_fail);
    return g_fail ? 1 : 0;
}
