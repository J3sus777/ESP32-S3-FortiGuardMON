// Пароль веб-інтерфейсу (PBKDF2-HMAC-SHA256 + сіль) і сесії
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

enum class AuthResult { Ok, Wrong, Locked };

constexpr size_t kSessionHexLen = 32;   // 128 біт

void auth_init();
bool auth_has_password();
esp_err_t auth_set_password(const char *password);
// just_locked — саме ця спроба увімкнула блокування (для сповіщення)
AuthResult auth_check_password(const char *password, uint32_t *lock_left_s, bool *just_locked = nullptr);
esp_err_t auth_clear_password();   // також видаляє всі сесії

// PIN-код для команди /system у Telegram (4–8 цифр; у NVS — PBKDF2-хеш із сіллю, як пароль)
bool auth_has_pin();
esp_err_t auth_set_pin(const char *pin);   // ESP_ERR_INVALID_ARG — не 4–8 цифр
esp_err_t auth_clear_pin();
// fails_left — скільки спроб лишилося до блокування (для Wrong)
AuthResult auth_check_pin(const char *pin, uint32_t *lock_left_s, bool *just_locked, int *fails_left);
bool auth_pin_locked(uint32_t *lock_left_s);   // після kPinMaxFails невірних PIN-кодів

// Пароль звіту для спільного чату (4–32 символи; у NVS "rep_pw" — PBKDF2-хеш із сіллю)
bool auth_has_reppw();
esp_err_t auth_set_reppw(const char *pw);   // ESP_ERR_INVALID_ARG — не 4–32 символи або керівні символи
esp_err_t auth_clear_reppw();
AuthResult auth_check_reppw(const char *pw, uint32_t *lock_left_s, bool *just_locked, int *fails_left);
bool auth_reppw_locked(uint32_t *lock_left_s);
// Чи збігається текст із паролем звіту: без лічильника спроб і блокування (для стеження за паролем у чатах).
// hashed — чи довелося рахувати PBKDF2 (ні — текст не може бути паролем: довжина, керівні символи)
bool auth_is_reppw(const char *text, bool *hashed);

bool auth_session_create(char out_hex[kSessionHexLen + 1]);
bool auth_session_valid(const char *hex);
void auth_session_remove(const char *hex);
void auth_sessions_clear();
