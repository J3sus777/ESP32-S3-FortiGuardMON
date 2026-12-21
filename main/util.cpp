#include "util.h"

#include <cctype>
#include <cstdarg>
#include <cstdio>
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

void util_html_escape(char *dst, size_t size, const char *src)
{
    size_t o = 0;
    for (const char *p = src; *p && o + 7 < size; p++) {
        const char *rep = nullptr;
        switch (*p) {
        case '<': rep = "&lt;"; break;
        case '>': rep = "&gt;"; break;
        case '&': rep = "&amp;"; break;
        case '"': rep = "&quot;"; break;
        default: break;
        }
        if (rep) {
            size_t l = strlen(rep);
            memcpy(dst + o, rep, l);
            o += l;
        } else {
            dst[o++] = *p;
        }
    }
    dst[o] = '\0';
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

