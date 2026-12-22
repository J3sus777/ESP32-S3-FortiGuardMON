#include "util.h"

#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <strings.h>

#include "esp_system.h"

void util_copy(char *dst, size_t size, const char *src)
{
    if (!size) {
        return;
    }
    size_t n = strnlen(src, size - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void util_json_escape(char *dst, size_t size, const char *src)
{
    size_t o = 0;
    for (const char *p = src; *p && o + 7 < size; p++) {
        unsigned char c = static_cast<unsigned char>(*p);
        if (c == '"' || c == '\\') {
            dst[o++] = '\\';
            dst[o++] = static_cast<char>(c);
        } else if (c < 0x20) {
            o += snprintf(dst + o, size - o, "\\u%04x", c);
        } else {
            dst[o++] = static_cast<char>(c);
        }
    }
    dst[o] = '\0';
}

// ---------------------------------------------------------------------------
// UTF-8 і HTML-сутності (спільне для екранування, довжини й розбиття повідомлень Telegram)
// ---------------------------------------------------------------------------
// Байтів у символі UTF-8, що починається з p: не виходить за '\0' і за end; обірвана або недійсна послідовність —
// стільки байтів, скільки є (мінімум 1)
static size_t utf8_char(const char *p, const char *end = nullptr)
{
    const unsigned char c = static_cast<unsigned char>(*p);
    size_t n = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 1;
    for (size_t i = 1; i < n; i++) {
        if ((end && p + i >= end) || (static_cast<unsigned char>(p[i]) & 0xC0) != 0x80) {
            return i;
        }
    }
    return n;
}

// Довжина сутності "&lt;", "&#39;", "&#x1F600;" на початку p (0 — не сутність)
static size_t entity_len(const char *p, const char *end = nullptr)
{
    if (*p != '&') {
        return 0;
    }
    size_t i = 1;
    if (p[i] == '#' && (!end || p + i < end)) {
        i++;
    }
    const size_t start = i;
    while (i < 12 && (!end || p + i < end) && isalnum(static_cast<unsigned char>(p[i]))) {
        i++;
    }
    return (i > start && (!end || p + i < end) && p[i] == ';') ? i + 1 : 0;
}

void util_html_escape(char *dst, size_t size, const char *src)
{
    if (!size) {
        return;
    }
    size_t o = 0;
    for (const char *p = src; *p;) {
        const char *rep = nullptr;
        switch (*p) {
        case '<': rep = "&lt;"; break;
        case '>': rep = "&gt;"; break;
        case '&': rep = "&amp;"; break;
        case '"': rep = "&quot;"; break;
        default: break;
        }
        // Не вміщується цілий символ (чи сутність) — зупинитися, не розриваючи UTF-8
        const size_t need = rep ? strlen(rep) : utf8_char(p);
        if (o + need >= size) {
            break;
        }
        memcpy(dst + o, rep ? rep : p, need);
        o += need;
        p += rep ? 1 : need;
    }
    dst[o] = '\0';
}

// ---------------------------------------------------------------------------
// Telegram: видима довжина, простий текст, розбиття на частини
// ---------------------------------------------------------------------------
size_t util_tg_visible_len(const char *html)
{
    size_t n = 0;
    const char *p = html;
    while (*p) {
        if (*p == '<') {
            const char *e = strchr(p, '>');
            if (!e) {
                break;   // незакритий тег — далі не рахуємо (Telegram такий текст однаково відхилить)
            }
            p = e + 1;
            continue;
        }
        const size_t el = entity_len(p);
        if (el) {
            n++;
            p += el;
            continue;
        }
        const size_t cl = utf8_char(p);
        n += cl == 4 ? 2 : 1;   // символ поза BMP (емодзі) — дві одиниці UTF-16
        p += cl;
    }
    return n;
}

// Розкодувати сутність [p, p + el) у UTF-8 (out — щонайменше 5 байтів); невідома — як є (до 4 байтів)
static size_t entity_decode(const char *p, size_t el, char *out)
{
    static const struct {
        const char *name;
        char ch;
    } kEnt[] = {{"&lt;", '<'}, {"&gt;", '>'}, {"&amp;", '&'}, {"&quot;", '"'}, {"&#39;", '\''}, {"&apos;", '\''}};
    for (const auto &e : kEnt) {
        if (el == strlen(e.name) && !strncmp(p, e.name, el)) {
            out[0] = e.ch;
            return 1;
        }
    }
    if (p[1] == '#') {
        const bool hex = p[2] == 'x' || p[2] == 'X';
        const unsigned long cp = strtoul(p + (hex ? 3 : 2), nullptr, hex ? 16 : 10);
        if (cp > 0 && cp < 0x80) {
            out[0] = static_cast<char>(cp);
            return 1;
        }
        if (cp >= 0x80 && cp < 0x800) {
            out[0] = static_cast<char>(0xC0 | (cp >> 6));
            out[1] = static_cast<char>(0x80 | (cp & 0x3F));
            return 2;
        }
        if (cp >= 0x800 && cp < 0x10000) {
            out[0] = static_cast<char>(0xE0 | (cp >> 12));
            out[1] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out[2] = static_cast<char>(0x80 | (cp & 0x3F));
            return 3;
        }
        if (cp >= 0x10000 && cp < 0x110000) {
            out[0] = static_cast<char>(0xF0 | (cp >> 18));
            out[1] = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out[2] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out[3] = static_cast<char>(0x80 | (cp & 0x3F));
            return 4;
        }
    }
    const size_t n = el < 4 ? el : 4;
    memcpy(out, p, n);
    return n;
}

namespace {
// Запис у буфер цілими шматками: не вміщується — більше нічого не писати (без обірваних символів)
struct OutBuf {
    char *buf;
    size_t size;
    size_t o;
    bool full;
    void put(const char *s, size_t n)
    {
        if (full || o + n >= size) {
            full = true;
            return;
        }
        memcpy(buf + o, s, n);
        o += n;
        buf[o] = '\0';
    }
};
} // namespace

// HTML [html, html + n) -> простий текст (див. util_html_to_plain)
static void html_to_plain_n(const char *html, size_t n, char *out, size_t size)
{
    if (!size) {
        return;
    }
    out[0] = '\0';
    OutBuf w = {out, size, 0, false};
    const char *end = html + n;
    char href[400] = "";
    bool in_a = false;
    size_t a_from = 0;
    for (const char *p = html; p < end && *p && !w.full;) {
        if (*p == '<') {
            const char *e = static_cast<const char *>(memchr(p, '>', static_cast<size_t>(end - p)));
            if (!e) {
                break;
            }
            if ((p[1] == 'a' || p[1] == 'A') && (p[2] == ' ' || p[2] == '>')) {
                // <a href="URL"> — адресу запам'ятати (з розкодованими сутностями), текст посилання — далі як є
                href[0] = '\0';
                for (const char *h = p + 2; h + 6 < e; h++) {
                    if (!strncasecmp(h, "href=", 5) && (h[5] == '"' || h[5] == '\'')) {
                        const char q = h[5];
                        OutBuf hb = {href, sizeof(href), 0, false};
                        for (const char *u = h + 6; u < e && *u != q && !hb.full;) {
                            const size_t el = entity_len(u, e);
                            if (el) {
                                char d[5];
                                hb.put(d, entity_decode(u, el, d));
                                u += el;
                            } else {
                                hb.put(u, 1);
                                u++;
                            }
                        }
                        break;
                    }
                }
                in_a = true;
                a_from = w.o;
            } else if (in_a && !strncasecmp(p, "</a>", 4)) {
                // "Текст (URL)"; якщо текст і є адреса — лише адреса
                in_a = false;
                const size_t tl = w.o - a_from;
                const size_t hl = strlen(href);
                if (hl && !(tl == hl && !memcmp(out + a_from, href, hl))) {
                    char tail[sizeof(href) + 4];
                    const int k = snprintf(tail, sizeof(tail), " (%s)", href);
                    if (k > 0) {
                        w.put(tail, static_cast<size_t>(k) < sizeof(tail) ? static_cast<size_t>(k) : sizeof(tail) - 1);
                    }
                }
            }
            p = e + 1;
            continue;
        }
        const size_t el = entity_len(p, end);
        if (el) {
            char d[5];
            w.put(d, entity_decode(p, el, d));
            p += el;
            continue;
        }
        const size_t cl = utf8_char(p, end);
        w.put(p, cl);
        p += cl;
    }
}

void util_html_to_plain(const char *html, char *out, size_t size) { html_to_plain_n(html, strlen(html), out, size); }

// Простий текст [s, end) — частинами не довше ліміту, розрізаючи на пробілах (слово довше за ліміт — посередині, але
// на межі символу)
static size_t plain_split(const char *s, const char *end, size_t max_visible, size_t max_bytes, UtilTgPartCb cb,
                          void *ctx, bool *stop)
{
    size_t parts = 0;
    while (s < end && !*stop) {
        while (s < end && (*s == ' ' || *s == '\n')) {
            s++;   // частина не починається з пробілу
        }
        if (s >= end) {
            break;
        }
        const char *p = s;
        const char *sp = nullptr;
        size_t vis = 0;
        while (p < end) {
            const size_t cl = utf8_char(p, end);
            const size_t v = cl == 4 ? 2 : 1;
            if (vis + v > max_visible || static_cast<size_t>(p + cl - s) > max_bytes) {
                break;
            }
            if (*p == ' ' || *p == '\n') {
                sp = p;
            }
            vis += v;
            p += cl;
        }
        const char *cut = p >= end ? end : (sp && sp > s ? sp : p);
        if (cut == s) {
            break;   // ліміт менший за один символ
        }
        parts++;
        if (!cb(s, static_cast<size_t>(cut - s), true, ctx)) {
            *stop = true;
        }
        s = cut;
    }
    return parts;
}

size_t util_tg_split(const char *html, size_t max_visible, size_t max_bytes, char *work, size_t work_size,
                     UtilTgPartCb cb, void *ctx)
{
    size_t parts = 0;
    bool stop = false;
    const char *s = html;
    const char *const end = html + strlen(html);
    while (s < end && !stop) {
        const char *p = s;
        const char *c1 = nullptr;   // кінець частини після '\n' поза тегами
        const char *c2 = nullptr;   // те саме після "\n\n"
        size_t vis = 0;
        int depth = 0;
        bool over = false;
        while (p < end) {
            const char *q;
            size_t v = 0;
            int dd = 0;
            if (*p == '<') {
                const char *e = strchr(p, '>');
                q = e ? e + 1 : end;
                dd = p[1] == '/' ? -1 : 1;
            } else if (const size_t el = entity_len(p)) {
                q = p + el;
                v = 1;
            } else {
                const size_t cl = utf8_char(p);
                q = p + cl;
                v = cl == 4 ? 2 : 1;
            }
            if (vis + v > max_visible || static_cast<size_t>(q - s) > max_bytes) {
                over = true;
                break;
            }
            vis += v;
            depth += dd;
            if (*p == '\n' && depth <= 0) {
                c1 = q;
                if (p > s && p[-1] == '\n') {
                    c2 = q;
                }
            }
            p = q;
        }
        if (!over) {
            parts++;
            cb(s, static_cast<size_t>(end - s), false, ctx);
            break;
        }
        // Спершу абзац ("\n\n"), якщо він не на самому початку частини, потім рядок
        const char *cut = (c2 && (c2 - s) * 2 >= (p - s)) ? c2 : (c1 ? c1 : c2);
        if (cut) {
            parts++;
            if (!cb(s, static_cast<size_t>(cut - s), false, ctx)) {
                break;
            }
            s = cut;
            continue;
        }
        // Рядок без переносів довший за ліміт — простим текстом, розрізаним на пробілах
        const char *le = s;
        depth = 0;
        while (le < end && !(*le == '\n' && depth <= 0)) {
            if (*le == '<') {
                depth += le[1] == '/' ? -1 : 1;
                const char *e = strchr(le, '>');
                le = e ? e + 1 : end;
            } else {
                le++;
            }
        }
        if (work && work_size) {
            html_to_plain_n(s, static_cast<size_t>(le - s), work, work_size);
            parts += plain_split(work, work + strlen(work), max_visible, max_bytes, cb, ctx, &stop);
        }
        s = le < end ? le + 1 : end;
    }
    return parts;
}

// ---------------------------------------------------------------------------
// Розбір помилки Telegram Bot API
// ---------------------------------------------------------------------------
// Значення поля "key": у JSON (вказівник на перший символ значення) або nullptr
static const char *json_value(const char *body, const char *key)
{
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(body, pat);
    if (!p) {
        return nullptr;
    }
    p += strlen(pat);
    while (*p == ' ') {
        p++;
    }
    return p;
}

// Пошук без урахування регістру (ASCII)
static bool contains_ci(const char *hay, const char *needle)
{
    const size_t n = strlen(needle);
    for (; *hay; hay++) {
        if (!strncasecmp(hay, needle, n)) {
            return true;
        }
    }
    return false;
}

TgErr tg_parse_error(int http_status, const char *body)
{
    TgErr e = {};
    e.code = http_status;
    if (!body) {
        return e;
    }
    const char *v = json_value(body, "error_code");
    if (v) {
        e.code = atoi(v);
    }
    if ((v = json_value(body, "retry_after")) != nullptr) {
        e.retry_after = atoi(v);
    }
    if ((v = json_value(body, "migrate_to_chat_id")) != nullptr) {
        e.migrate_to = strtoll(v, nullptr, 10);   // 13+ цифр — лише цілим 64-бітним, не через double
    }
    if ((v = json_value(body, "description")) != nullptr && *v == '"') {
        OutBuf w = {e.desc, sizeof(e.desc), 0, false};
        for (const char *p = v + 1; *p && *p != '"' && !w.full;) {
            if (*p == '\\' && p[1]) {
                char c = p[1];
                if (c == 'u' && isxdigit(static_cast<unsigned char>(p[2])) && isxdigit(static_cast<unsigned char>(p[3])) &&
                    isxdigit(static_cast<unsigned char>(p[4])) && isxdigit(static_cast<unsigned char>(p[5]))) {
                    char hex[5] = {p[2], p[3], p[4], p[5], 0};
                    char ent[16];
                    snprintf(ent, sizeof(ent), "&#x%s;", hex);
                    char d[5];
                    w.put(d, entity_decode(ent, strlen(ent), d));
                    p += 6;
                    continue;
                }
                c = c == 'n' ? ' ' : c == 't' ? ' ' : c;   // "\"" "\\" "\/" — сам символ
                w.put(&c, 1);
                p += 2;
                continue;
            }
            const size_t cl = utf8_char(p);
            w.put(p, cl);
            p += cl;
        }
    }
    e.bad_html = contains_ci(body, "can't parse entities");
    e.too_long = contains_ci(body, "message is too long");
    e.chat_not_found = contains_ci(body, "chat not found");
    return e;
}

void util_append(char *buf, size_t size, const char *fmt, ...)
{
    size_t len = strnlen(buf, size);
    if (len + 1 >= size) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + len, size - len, fmt, ap);
    va_end(ap);
    if (n < 0 || static_cast<size_t>(n) >= size - len) {
        buf[len] = '\0';   // не вміщується — не дописуємо зовсім (обрізаний HTML-тег Telegram відхиляє)
    }
}

void util_fmt_date(int64_t ts, char *buf, size_t size)
{
    if (ts <= 0) {
        util_copy(buf, size, "—");
        return;
    }
    time_t t = static_cast<time_t>(ts);
    struct tm tm;
    localtime_r(&t, &tm);
    snprintf(buf, size, "%02d.%02d.%04d", tm.tm_mday, tm.tm_mon + 1, tm.tm_year + 1900);
}

void util_fmt_datetime(int64_t ts, char *buf, size_t size)
{
    if (ts <= 0) {
        util_copy(buf, size, "—");
        return;
    }
    time_t t = static_cast<time_t>(ts);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, size, "%d.%m.%Y %H:%M", &tm);
}

void util_fmt_interval_min(uint32_t min, char *buf, size_t size)
{
    if (min <= 60) {
        snprintf(buf, size, "%u хв", (unsigned)min);
    } else if (min % 60 == 0) {
        snprintf(buf, size, "%u год", (unsigned)(min / 60));
    } else {
        snprintf(buf, size, "%u год %u хв", (unsigned)(min / 60), (unsigned)(min % 60));
    }
}

void util_fmt_duration(int64_t sec, char *buf, size_t size)
{
    if (sec < 0) {
        sec = 0;
    }
    int64_t d = sec / 86400;
    int64_t h = (sec % 86400) / 3600;
    int64_t m = (sec % 3600) / 60;
    if (d > 0) {
        snprintf(buf, size, "%lld д %lld год %lld хв", (long long)d, (long long)h, (long long)m);
    } else if (h > 0) {
        snprintf(buf, size, "%lld год %lld хв", (long long)h, (long long)m);
    } else if (m > 0) {
        snprintf(buf, size, "%lld хв", (long long)m);
    } else {
        snprintf(buf, size, "%lld с", (long long)sec);
    }
}

// Кількість днів від 1970-01-01 (алгоритм days_from_civil)
static int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

int64_t util_parse_rfc822(const char *s)
{
    static const char *const kMon[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                       "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const char *p = strchr(s, ',');
    p = p ? p + 1 : s;
    int day = 0, year = 0, hh = 0, mm = 0, ss = 0;
    char mon[4] = {};
    char zone[8] = {};
    int n = sscanf(p, " %d %3s %d %d:%d:%d %7s", &day, mon, &year, &hh, &mm, &ss, zone);
    if (n < 6) {
        return 0;
    }
    int m = -1;
    for (int i = 0; i < 12; i++) {
        if (strcasecmp(mon, kMon[i]) == 0) {
            m = i + 1;
            break;
        }
    }
    if (m < 0 || day < 1 || day > 31 || year < 2000) {
        return 0;
    }
    int64_t t = days_from_civil(year, static_cast<unsigned>(m), static_cast<unsigned>(day)) * 86400 + hh * 3600 +
                mm * 60 + ss;
    // Зсув виду +0200 / -0700 (GMT/UTC/відсутній — 0)
    if (n == 7 && (zone[0] == '+' || zone[0] == '-') && strlen(zone) == 5) {
        int z = (zone[1] - '0') * 600 + (zone[2] - '0') * 60 + (zone[3] - '0') * 10 + (zone[4] - '0');
        t -= (zone[0] == '+' ? 1 : -1) * z * 60;
    }
    return t;
}

uint32_t util_backoff(uint32_t base, int fails, uint32_t max)
{
    uint32_t v = base;
    for (int i = 1; i < fails && v < max; i++) {
        v = v > max / 2 ? max : v * 2;
    }
    return v < max ? v : max;
}

uint32_t util_fnv1a(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        h ^= static_cast<uint8_t>(*s);
        h *= 16777619u;
    }
    return h;
}

const char *util_reset_reason_text()
{
    switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "увімкнення живлення";
    case ESP_RST_EXT: return "зовнішнє скидання";
    case ESP_RST_SW: return "програмний перезапуск";
    case ESP_RST_PANIC: return "аварія (panic)";
    case ESP_RST_INT_WDT: return "сторожовий таймер переривань";
    case ESP_RST_TASK_WDT: return "сторожовий таймер задач";
    case ESP_RST_WDT: return "сторожовий таймер";
    case ESP_RST_DEEPSLEEP: return "вихід зі сну";
    case ESP_RST_BROWNOUT: return "просідання живлення";
    case ESP_RST_USB: return "USB";
    default: return "невідомо";
    }
}

// ---------------------------------------------------------------------------
// XML (RSS)
// ---------------------------------------------------------------------------
void util_xml_decode(char *s)
{
    char *o = s;
    for (char *p = s; *p;) {
        if (*p == '&') {
            struct Ent {
                const char *name;
                char ch;
            };
            static const Ent kEnt[] = {{"&amp;", '&'}, {"&lt;", '<'}, {"&gt;", '>'}, {"&quot;", '"'},
                                       {"&apos;", '\''}, {"&#39;", '\''}};
            bool done = false;
            for (const Ent &e : kEnt) {
                size_t l = strlen(e.name);
                if (strncmp(p, e.name, l) == 0) {
                    *o++ = e.ch;
                    p += l;
                    done = true;
                    break;
                }
            }
            if (done) {
                continue;
            }
        }
        *o++ = *p++;
    }
    *o = '\0';
}

// Вміст <tag>…</tag> у межах [from, to) без CDATA і зайвих пробілів
bool util_xml_tag(const char *from, const char *to, const char *tag, char *out, size_t size)
{
    char open[24];
    char close[24];
    snprintf(open, sizeof(open), "<%s>", tag);
    snprintf(close, sizeof(close), "</%s>", tag);
    const char *a = strstr(from, open);
    if (!a || a >= to) {
        out[0] = '\0';
        return false;
    }
    a += strlen(open);
    const char *b = strstr(a, close);
    if (!b || b > to) {
        out[0] = '\0';
        return false;
    }
    if (strncmp(a, "<![CDATA[", 9) == 0) {
        a += 9;
        const char *c = strstr(a, "]]>");
        if (c && c < b) {
            b = c;
        }
    }
    while (a < b && isspace(static_cast<unsigned char>(*a))) {
        a++;
    }
    while (b > a && isspace(static_cast<unsigned char>(b[-1]))) {
        b--;
    }
    size_t n = static_cast<size_t>(b - a);
    if (n >= size) {
        n = size - 1;
    }
    memcpy(out, a, n);
    out[n] = '\0';
    util_xml_decode(out);
    return true;
}

