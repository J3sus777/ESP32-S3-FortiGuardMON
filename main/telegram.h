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

// Текст у форматі HTML Telegram. targets — kTgOwner/kTgGroup; чат без групи — лише власнику
bool telegram_send(const char *html, uint8_t targets);
// Відповідь у конкретний чат (наприклад, на команду)
bool telegram_send_chat(const char *chat_id, const char *html);
// Те саме з кнопкою під повідомленням (chat_id = nullptr — за targets)
constexpr uint8_t kTgKbReportLow = 1;   // «Report (Medium/Low)»
// temp — повідомлення зі звітом: бот видалить його через cfg::kTempMsgTtlSec
bool telegram_send_kb(const char *chat_id, uint8_t targets, const char *html, uint8_t kb, bool temp = false);

// Веб-інтерфейс увімкнено / вимкнено — оновити останню панель /system (кнопка «Вимкнути / Увімкнути»)
void telegram_web_state_changed();

void telegram_request_test();          // тестове повідомлення власнику і в групу
TgResult telegram_test_result();
void telegram_request_check();         // getMe + getChat без повідомлень у чат
TgResult telegram_check_result(char *text, size_t size);
