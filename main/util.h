// Дрібні допоміжні функції: форматування, екранування, час
#pragma once

#include <cstddef>
#include <cstdint>

void util_copy(char *dst, size_t size, const char *src);   // завжди з '\0', обрізає за розміром
void util_json_escape(char *dst, size_t size, const char *src);
void util_html_escape(char *dst, size_t size, const char *src);
// Додати форматований текст у кінець рядка (не виходить за size)
void util_append(char *buf, size_t size, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

// "ДД.ММ.РРРР ГГ:ХХ" за місцевим часом; ts == 0 -> "—"
void util_fmt_datetime(int64_t ts, char *buf, size_t size);
// "2 д 3 год 15 хв" / "5 хв" / "40 с"
void util_fmt_duration(int64_t sec, char *buf, size_t size);
// Періодичність: до 60 хв — "45 хв", "60 хв"; більше — у годинах: "24 год", "1 год 30 хв"
void util_fmt_interval_min(uint32_t min, char *buf, size_t size);
// RFC 822 ("Mon, 30 Nov 2026 19:37:54 GMT") -> Unix-час; 0 — не розібрано
int64_t util_parse_rfc822(const char *s);

uint32_t util_fnv1a(const char *s);
const char *util_reset_reason_text();

// "ДД.ММ.РРРР" (місцевий час); ts <= 0 -> "—"
void util_fmt_date(int64_t ts, char *buf, size_t size);

// XML: &amp; &lt; &gt; &quot; &apos; &#39; -> символи (на місці)
void util_xml_decode(char *s);
// Вміст <tag>…</tag> у межах [from, to) без CDATA і крайніх пробілів; false — тегу немає
bool util_xml_tag(const char *from, const char *to, const char *tag, char *out, size_t size);
