// Сповіщення та команди Telegram (esp_http_client + cJSON)
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "config.h"

struct TelegramSettings {
    char token[cfg::kTokenMaxLen + 1];
    char chat_id[cfg::kChatIdMaxLen + 1];    // власник
    char group_id[cfg::kChatIdMaxLen + 1];   // груповий чат (необов'язково)
};

constexpr uint8_t kTgOwner = 1;
constexpr uint8_t kTgGroup = 2;
constexpr uint8_t kTgAll = kTgOwner | kTgGroup;

enum class TgResult : int { None = 0, Pending = 1, Ok = 2, Fail = 3 };

void telegram_init();    // налаштування з NVS, черга
void telegram_start();   // задача

void telegram_get_settings(TelegramSettings *out);
esp_err_t telegram_save_settings(const TelegramSettings &in);
esp_err_t telegram_clear_settings();
bool telegram_configured();

constexpr uint8_t kTgKbReportLow = 1;   // кнопка «Report (Medium/Low)» під повідомленням

// Джерело повідомлення — для колбека завершення доставки
enum TgOrigin : uint8_t {
    kTgOrigNone = 0,   // без колбека (службові, відповіді)
    kTgOrigPsirt,      // сповіщення про вразливості (refs — хеші FG-IR)
    kTgOrigFw,         // сповіщення про релізи (refs — хеші записів стрічки)
    kTgOrigRn,         // «Опубліковано Release Notes» (refs — хеш продукту й версії)
    kTgOrigReport,     // частина звіту вразливостей (refs — номер звіту)
    kTgOrigTest,       // тестова пачка (CONFIG_FG_TEST_HOOKS)
    kTgOrigPsirtUpd,   // «Оновлені вразливості» (refs — хеші FG-IR)
    kTgOrigReissue,    // «Повторний випуск» (refs — хеші назви й збірки)
    kTgOrigEol,        // «Кінець підтримки гілок» (refs — хеші гілки, дати й порога)
    kTgOrigKev,        // звірка з каталогом CISA KEV (refs — номери рядків, див. psirt_kev_check)
    kTgOrigVer,        // відповідь на «FortiOS 7.4.8» і підказка після неї (див. handle_version у telegram.cpp)
    kTgOrigCount,
};

struct TgSendOpts {
    const char *chat = nullptr;      // конкретний чат; nullptr — за targets
    uint8_t targets = kTgAll;        // kTgOwner / kTgGroup; без групи — лише власнику
    const char *html = nullptr;      // текст у форматі HTML Telegram
    uint8_t kb = 0;                  // kTgKb…
    uint32_t temp = 0;               // через скільки секунд бот видалить повідомлення (до cfg::kTempMsgMaxSec); 0 — не видаляти
    uint32_t wait_ms = 0;            // > 0 — чекати місця в черзі до стількох мс; 0 — черга повна → false
    uint8_t origin = kTgOrigNone;    // TgOrigin
    const uint32_t *refs = nullptr;  // посилання на записи (копіюються), передаються в колбек
    size_t nrefs = 0;
};

// Поставити повідомлення в чергу. false — Telegram не налаштовано або черга повна (з wait_ms = 0 — ще й лічильник
// «відкинуто»)
bool telegram_send_ex(const TgSendOpts &o);
// Колбек завершення: повідомлення оброблено для всіх адресатів — кожному доставлено (200) або остаточна помилка після
// повторів. delivered — доставлено хоча б одному адресату. Викликається із задачі telegram: лише короткі дії (м'ютекс
// модуля, стан, один blob у NVS). Тимчасові помилки колбек не викликають — повідомлення чекає в черзі
typedef void (*TgDoneCb)(uint8_t origin, const uint32_t *refs, size_t n, bool delivered);
void telegram_set_done_cb(uint8_t origin, TgDoneCb cb);

// Обгортки (без колбека, не чекають місця в черзі)
bool telegram_send(const char *html, uint8_t targets);
// Відповідь у конкретний чат (наприклад, на команду)
bool telegram_send_chat(const char *chat_id, const char *html);
// Те саме з кнопкою під повідомленням (chat_id = nullptr — за targets)
bool telegram_send_kb(const char *chat_id, uint8_t targets, const char *html, uint8_t kb, uint32_t temp = 0);

// Веб-інтерфейс увімкнено / вимкнено — оновити останню панель /system (кнопка «Вимкнути / Увімкнути»)
void telegram_web_state_changed();

// Стан доставки (власник, група, черга, обмеження 429): JSON для веб-інтерфейсу (без токена) і HTML-рядки для /System
void telegram_status_json(char *buf, size_t size);
void telegram_status_text(char *buf, size_t size);

void telegram_request_test();          // тестове повідомлення власнику і в групу
TgResult telegram_test_result();
void telegram_request_check();         // getMe + getChat без повідомлень у чат
TgResult telegram_check_result(char *text, size_t size);
