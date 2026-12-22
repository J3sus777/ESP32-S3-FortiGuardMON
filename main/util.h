// Дрібні допоміжні функції: форматування, екранування, час
#pragma once

#include <cstddef>
#include <cstdint>

void util_copy(char *dst, size_t size, const char *src);   // завжди з '\0', обрізає за розміром
void util_json_escape(char *dst, size_t size, const char *src);
// HTML-екранування (< > & "); не вміщується — обрізає по межі символу UTF-8
void util_html_escape(char *dst, size_t size, const char *src);

// ---- Telegram ----
// Довжина тексту, як її рахує Telegram після розбору HTML: теги не рахуються, сутність — 1, символ UTF-8 з 1–3 байтів —
// 1, з 4 байтів (емодзі поза BMP) — 2 одиниці UTF-16
size_t util_tg_visible_len(const char *html);
// HTML -> простий текст (для повторного надсилання без parse_mode): теги прибрано, <a href="URL">Текст</a> ->
// "Текст (URL)" (або лише URL, якщо текст і є адреса), сутності розкодовано; не обрізає посередині символу
void util_html_to_plain(const char *html, char *out, size_t size);
// Частина повідомлення: plain = false — шматок вихідного HTML (len байтів від text, без '\0'), true — простий текст
// (з work). false — зупинити розбиття
typedef bool (*UtilTgPartCb)(const char *text, size_t len, bool plain, void *ctx);
// Розбити HTML на частини не більше max_visible видимих символів і max_bytes байтів. Ріже лише поза тегами: спершу
// на "\n\n", потім на "\n"; ніколи всередині тегу, сутності чи символу UTF-8 (склеєні HTML-частини = вихідний текст).
// Рядок без переносів, довший за ліміт, — простим текстом, розрізаним на пробілах (work — буфер для нього,
// щонайменше strlen(html) + 1). Повертає кількість частин
size_t util_tg_split(const char *html, size_t max_visible, size_t max_bytes, char *work, size_t work_size,
                     UtilTgPartCb cb, void *ctx);

// Помилка Telegram Bot API, розібрана з відповіді
struct TgErr {
    int code;              // error_code (або HTTP-статус)
    int retry_after;       // parameters.retry_after, с (0 — немає)
    int64_t migrate_to;    // parameters.migrate_to_chat_id (0 — немає)
    bool bad_html;         // "can't parse entities"
    bool too_long;         // "message is too long"
    bool chat_not_found;   // "chat not found"
    char desc[120];        // description
};
TgErr tg_parse_error(int http_status, const char *body);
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

// Пауза перед повтором після fails збоїв поспіль: base, 2·base, 4·base… — не більше max
uint32_t util_backoff(uint32_t base, int fails, uint32_t max);

uint32_t util_fnv1a(const char *s);
const char *util_reset_reason_text();

// "ДД.ММ.РРРР" (місцевий час); ts <= 0 -> "—"
void util_fmt_date(int64_t ts, char *buf, size_t size);

// XML: &amp; &lt; &gt; &quot; &apos; &#39; -> символи (на місці)
void util_xml_decode(char *s);
// Вміст <tag>…</tag> у межах [from, to) без CDATA і крайніх пробілів; false — тегу немає
bool util_xml_tag(const char *from, const char *to, const char *tag, char *out, size_t size);
