#include "auth.h"

#include <cstdio>
#include <cstring>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "psa/crypto.h"

#include "config.h"
#include "storage.h"

static const char *TAG = "auth";

constexpr size_t kHashLen = 32;
constexpr size_t kSaltLen = 16;

// Запис у NVS (blob "pw"): версія формату, ітерації, сіль, хеш
struct PwRecord {
    uint8_t ver;
    uint8_t reserved[3];
    uint32_t iter;
    uint8_t salt[kSaltLen];
    uint8_t hash[kHashLen];
};

struct Session {
    uint8_t token[16];
    int64_t expires_us;   // 0 — вільний слот
};

static SemaphoreHandle_t s_mtx;
static bool s_has_pw = false;
static PwRecord s_pw;
static int s_fails = 0;
static int64_t s_lock_until_us = 0;
static Session s_sessions[cfg::kMaxSessions];
static bool s_has_pin = false;
static PwRecord s_pin;                  // NVS blob "pin" — той самий формат, що й пароль
static int s_pin_fails = 0;
static int64_t s_pin_lock_until_us = 0;
static bool s_has_rpw = false;
static PwRecord s_rpw;                  // NVS blob "rep_pw" — той самий формат
static int s_rpw_fails = 0;
static int64_t s_rpw_lock_until_us = 0;

namespace {
class Guard {
public:
    Guard() { xSemaphoreTake(s_mtx, portMAX_DELAY); }
    ~Guard() { xSemaphoreGive(s_mtx); }
    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
};
} // namespace

// HMAC-SHA256 через PSA hash: стани ipad/opad рахуються один раз і клонуються на кожну ітерацію
namespace {
struct Hmac {
    psa_hash_operation_t inner = PSA_HASH_OPERATION_INIT;
    psa_hash_operation_t outer = PSA_HASH_OPERATION_INIT;
    ~Hmac()
    {
        psa_hash_abort(&inner);
        psa_hash_abort(&outer);
    }
};
} // namespace

static bool hmac_prepare(Hmac &h, const uint8_t *key, size_t key_len)
{
    uint8_t k[64] = {};
    if (key_len > 64) {
        size_t out = 0;
        if (psa_hash_compute(PSA_ALG_SHA_256, key, key_len, k, sizeof(k), &out) != PSA_SUCCESS) {
            return false;
        }
    } else {
        memcpy(k, key, key_len);
    }
    uint8_t ipad[64];
    uint8_t opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    memset(k, 0, sizeof(k));
    bool ok = psa_hash_setup(&h.inner, PSA_ALG_SHA_256) == PSA_SUCCESS &&
              psa_hash_update(&h.inner, ipad, 64) == PSA_SUCCESS &&
              psa_hash_setup(&h.outer, PSA_ALG_SHA_256) == PSA_SUCCESS &&
              psa_hash_update(&h.outer, opad, 64) == PSA_SUCCESS;
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
    return ok;
}

static bool hmac_run(const Hmac &h, const uint8_t *msg, size_t len, uint8_t out[kHashLen])
{
    psa_hash_operation_t in = PSA_HASH_OPERATION_INIT;
    psa_hash_operation_t ou = PSA_HASH_OPERATION_INIT;
    uint8_t tmp[kHashLen];
    size_t n = 0;
    bool ok = psa_hash_clone(&h.inner, &in) == PSA_SUCCESS && psa_hash_update(&in, msg, len) == PSA_SUCCESS &&
              psa_hash_finish(&in, tmp, sizeof(tmp), &n) == PSA_SUCCESS &&
              psa_hash_clone(&h.outer, &ou) == PSA_SUCCESS && psa_hash_update(&ou, tmp, sizeof(tmp)) == PSA_SUCCESS &&
              psa_hash_finish(&ou, out, kHashLen, &n) == PSA_SUCCESS;
    psa_hash_abort(&in);
    psa_hash_abort(&ou);
    return ok;
}

// PBKDF2-HMAC-SHA256, один блок (32 байти результату)
static bool pbkdf2(const char *pw, const uint8_t salt[kSaltLen], uint32_t iter, uint8_t out[kHashLen])
{
    if (psa_crypto_init() != PSA_SUCCESS) {   // повторний виклик безпечний
        return false;
    }
    Hmac h;
    if (!hmac_prepare(h, reinterpret_cast<const uint8_t *>(pw), strnlen(pw, cfg::kPwMaxLen))) {
        return false;
    }
    uint8_t s1[kSaltLen + 4];
    memcpy(s1, salt, kSaltLen);
    s1[kSaltLen] = 0;
    s1[kSaltLen + 1] = 0;
    s1[kSaltLen + 2] = 0;
    s1[kSaltLen + 3] = 1;   // номер блоку
    uint8_t u[kHashLen];
    if (!hmac_run(h, s1, sizeof(s1), u)) {
        return false;
    }
    memcpy(out, u, kHashLen);
    for (uint32_t i = 1; i < iter; i++) {
        if (!hmac_run(h, u, kHashLen, u)) {
            return false;
        }
        for (size_t j = 0; j < kHashLen; j++) {
            out[j] ^= u[j];
        }
    }
    memset(u, 0, sizeof(u));
    return true;
}

static bool const_time_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) {
        d |= a[i] ^ b[i];
    }
    return d == 0;
}

static bool hex_to_token(const char *hex, uint8_t out[16])
{
    if (!hex || strlen(hex) != kSessionHexLen) {
        return false;
    }
    for (size_t i = 0; i < 16; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) {
            return false;
        }
        out[i] = static_cast<uint8_t>(v);
    }
    return true;
}

void auth_init()
{
    s_mtx = xSemaphoreCreateMutex();
    configASSERT(s_mtx);
    Guard g;
    size_t len = sizeof(s_pw);
    s_has_pw = storage_get_blob("pw", &s_pw, &len) == ESP_OK && len == sizeof(s_pw) && s_pw.ver == 1 && s_pw.iter > 0;
    memset(s_sessions, 0, sizeof(s_sessions));
    ESP_LOGI(TAG, "Пароль веб-інтерфейсу %s", s_has_pw ? "задано" : "ще не задано — задайте його у вкладці «Безпека»");
    len = sizeof(s_pin);
    s_has_pin = storage_get_blob("pin", &s_pin, &len) == ESP_OK && len == sizeof(s_pin) && s_pin.ver == 1 && s_pin.iter > 0;
    ESP_LOGI(TAG, "PIN-код для Telegram %s", s_has_pin ? "задано" : "не задано");
    len = sizeof(s_rpw);
    s_has_rpw = storage_get_blob("rep_pw", &s_rpw, &len) == ESP_OK && len == sizeof(s_rpw) && s_rpw.ver == 1 && s_rpw.iter > 0;
    ESP_LOGI(TAG, "Пароль звіту для спільного чату %s", s_has_rpw ? "задано" : "не задано");
}

// ---------------------------------------------------------------------------
// PIN-код для /system у Telegram
// ---------------------------------------------------------------------------
static bool pin_valid(const char *pin)
{
    size_t n = strlen(pin);
    if (n < cfg::kPinMinLen || n > cfg::kPinMaxLen) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (pin[i] < '0' || pin[i] > '9') {
            return false;
        }
    }
    return true;
}

bool auth_has_pin()
{
    Guard g;
    return s_has_pin;
}

esp_err_t auth_set_pin(const char *pin)
{
    if (!pin_valid(pin)) {
        return ESP_ERR_INVALID_ARG;
    }
    PwRecord rec = {};
    rec.ver = 1;
    rec.iter = cfg::kPbkdf2Iterations;
    esp_fill_random(rec.salt, sizeof(rec.salt));
    if (!pbkdf2(pin, rec.salt, rec.iter, rec.hash)) {
        return ESP_FAIL;
    }
    esp_err_t err = storage_set_blob("pin", &rec, sizeof(rec));
    if (err != ESP_OK) {
        return err;
    }
    Guard g;
    s_pin = rec;
    s_has_pin = true;
    s_pin_fails = 0;
    s_pin_lock_until_us = 0;
    ESP_LOGI(TAG, "PIN-код для Telegram збережено");
    return ESP_OK;
}

esp_err_t auth_clear_pin()
{
    esp_err_t err = storage_erase("pin");
    Guard g;
    s_has_pin = false;
    memset(&s_pin, 0, sizeof(s_pin));
    s_pin_fails = 0;
    s_pin_lock_until_us = 0;
    ESP_LOGW(TAG, "PIN-код для Telegram скинуто");
    return err;
}

bool auth_pin_locked(uint32_t *lock_left_s)
{
    int64_t now = esp_timer_get_time();
    Guard g;
    if (now >= s_pin_lock_until_us) {
        return false;
    }
    if (lock_left_s) {
        *lock_left_s = static_cast<uint32_t>((s_pin_lock_until_us - now) / 1000000 + 1);
    }
    return true;
}

AuthResult auth_check_pin(const char *pin, uint32_t *lock_left_s, bool *just_locked, int *fails_left)
{
    *just_locked = false;
    *fails_left = 0;
    int64_t now = esp_timer_get_time();
    PwRecord rec;
    {
        Guard g;
        if (now < s_pin_lock_until_us) {
            *lock_left_s = static_cast<uint32_t>((s_pin_lock_until_us - now) / 1000000 + 1);
            return AuthResult::Locked;
        }
        if (!s_has_pin) {
            return AuthResult::Wrong;
        }
        rec = s_pin;
    }
    uint8_t hash[kHashLen];
    bool ok = pin_valid(pin) && pbkdf2(pin, rec.salt, rec.iter, hash) && const_time_eq(hash, rec.hash, kHashLen);
    memset(hash, 0, sizeof(hash));
    Guard g;
    if (ok) {
        s_pin_fails = 0;
        return AuthResult::Ok;
    }
    if (++s_pin_fails >= cfg::kPinMaxFails) {
        s_pin_fails = 0;
        s_pin_lock_until_us = now + static_cast<int64_t>(cfg::kPinLockSec) * 1000000;
        *lock_left_s = cfg::kPinLockSec;
        *just_locked = true;
        ESP_LOGW(TAG, "%d невірних PIN-кодів — блокування на %u с", cfg::kPinMaxFails, (unsigned)cfg::kPinLockSec);
        return AuthResult::Locked;
    }
    *fails_left = cfg::kPinMaxFails - s_pin_fails;
    ESP_LOGW(TAG, "Невірний PIN-код (%d/%d)", s_pin_fails, cfg::kPinMaxFails);
    return AuthResult::Wrong;
}

// ---------------------------------------------------------------------------
// Пароль звіту для спільного чату
// ---------------------------------------------------------------------------
static bool reppw_valid(const char *pw)
{
    size_t bytes = strlen(pw);
    if (bytes > cfg::kRepPwMaxBytes) {
        return false;
    }
    size_t chars = 0;
    for (size_t i = 0; i < bytes; i++) {
        const unsigned char c = static_cast<unsigned char>(pw[i]);
        if (c < 0x20 || c == 0x7f) {
            return false;
        }
        if ((c & 0xC0) != 0x80) {   // початок символу UTF-8
            chars++;
        }
    }
    return chars >= cfg::kRepPwMinLen && chars <= cfg::kRepPwMaxChars;
}

bool auth_has_reppw()
{
    Guard g;
    return s_has_rpw;
}

esp_err_t auth_set_reppw(const char *pw)
{
    if (!reppw_valid(pw)) {
        return ESP_ERR_INVALID_ARG;
    }
    PwRecord rec = {};
    rec.ver = 1;
    rec.iter = cfg::kPbkdf2Iterations;
    esp_fill_random(rec.salt, sizeof(rec.salt));
    if (!pbkdf2(pw, rec.salt, rec.iter, rec.hash)) {
        return ESP_FAIL;
    }
    esp_err_t err = storage_set_blob("rep_pw", &rec, sizeof(rec));
    if (err != ESP_OK) {
        return err;
    }
    Guard g;
    s_rpw = rec;
    s_has_rpw = true;
    s_rpw_fails = 0;
    s_rpw_lock_until_us = 0;
    ESP_LOGI(TAG, "Пароль звіту збережено");
    return ESP_OK;
}

esp_err_t auth_clear_reppw()
{
    esp_err_t err = storage_erase("rep_pw");
    Guard g;
    s_has_rpw = false;
    memset(&s_rpw, 0, sizeof(s_rpw));
    s_rpw_fails = 0;
    s_rpw_lock_until_us = 0;
    ESP_LOGW(TAG, "Пароль звіту скинуто");
    return err;
}

bool auth_reppw_locked(uint32_t *lock_left_s)
{
    int64_t now = esp_timer_get_time();
    Guard g;
    if (now >= s_rpw_lock_until_us) {
        return false;
    }
    if (lock_left_s) {
        *lock_left_s = static_cast<uint32_t>((s_rpw_lock_until_us - now) / 1000000 + 1);
    }
    return true;
}

bool auth_is_reppw(const char *text, bool *hashed)
{
    *hashed = false;
    PwRecord rec;
    {
        Guard g;
        if (!s_has_rpw) {
            return false;
        }
        rec = s_rpw;
    }
    if (!reppw_valid(text)) {
        return false;
    }
    *hashed = true;
    uint8_t hash[kHashLen];
    const int64_t t0 = esp_timer_get_time();
    const bool ok = pbkdf2(text, rec.salt, rec.iter, hash) && const_time_eq(hash, rec.hash, kHashLen);
    memset(hash, 0, sizeof(hash));
    static bool logged = false;
    if (!logged) {   // один раз після запуску — скільки триває одна перевірка на цій платі
        logged = true;
        ESP_LOGI(TAG, "Одна перевірка пароля звіту: %lld мс", (long long)((esp_timer_get_time() - t0) / 1000));
    }
    return ok;
}

AuthResult auth_check_reppw(const char *pw, uint32_t *lock_left_s, bool *just_locked, int *fails_left)
{
    *just_locked = false;
    *fails_left = 0;
    int64_t now = esp_timer_get_time();
    PwRecord rec;
    {
        Guard g;
        if (now < s_rpw_lock_until_us) {
            *lock_left_s = static_cast<uint32_t>((s_rpw_lock_until_us - now) / 1000000 + 1);
            return AuthResult::Locked;
        }
        if (!s_has_rpw) {
            return AuthResult::Wrong;
        }
        rec = s_rpw;
    }
    uint8_t hash[kHashLen];
    bool ok = reppw_valid(pw) && pbkdf2(pw, rec.salt, rec.iter, hash) && const_time_eq(hash, rec.hash, kHashLen);
    memset(hash, 0, sizeof(hash));
    Guard g;
    if (ok) {
        s_rpw_fails = 0;
        return AuthResult::Ok;
    }
    if (++s_rpw_fails >= cfg::kRepPwMaxFails) {
        s_rpw_fails = 0;
        s_rpw_lock_until_us = now + static_cast<int64_t>(cfg::kRepPwLockSec) * 1000000;
        *lock_left_s = cfg::kRepPwLockSec;
        *just_locked = true;
        ESP_LOGW(TAG, "%d невірних паролів звіту — блокування на %u с", cfg::kRepPwMaxFails, (unsigned)cfg::kRepPwLockSec);
        return AuthResult::Locked;
    }
    *fails_left = cfg::kRepPwMaxFails - s_rpw_fails;
    ESP_LOGW(TAG, "Невірний пароль звіту (%d/%d)", s_rpw_fails, cfg::kRepPwMaxFails);
    return AuthResult::Wrong;
}

bool auth_has_password()
{
    Guard g;
    return s_has_pw;
}

esp_err_t auth_set_password(const char *password)
{
    size_t len = strlen(password);
    if (len < cfg::kPwMinLen || len > cfg::kPwMaxLen) {
        return ESP_ERR_INVALID_ARG;
    }
    PwRecord rec = {};
    rec.ver = 1;
    rec.iter = cfg::kPbkdf2Iterations;
    esp_fill_random(rec.salt, sizeof(rec.salt));
    int64_t t0 = esp_timer_get_time();
    if (!pbkdf2(password, rec.salt, rec.iter, rec.hash)) {
        ESP_LOGE(TAG, "PBKDF2 не вдався");
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "PBKDF2 (%u ітерацій): %lld мс", (unsigned)rec.iter, (long long)((esp_timer_get_time() - t0) / 1000));
    esp_err_t err = storage_set_blob("pw", &rec, sizeof(rec));
    if (err != ESP_OK) {
        return err;
    }
    Guard g;
    s_pw = rec;
    s_has_pw = true;
    s_fails = 0;
    ESP_LOGI(TAG, "Пароль веб-інтерфейсу збережено");
    return ESP_OK;
}

AuthResult auth_check_password(const char *password, uint32_t *lock_left_s, bool *just_locked)
{
    if (just_locked) {
        *just_locked = false;
    }
    int64_t now = esp_timer_get_time();
    PwRecord rec;
    bool has;
    {
        Guard g;
        if (now < s_lock_until_us) {
            if (lock_left_s) {
                *lock_left_s = static_cast<uint32_t>((s_lock_until_us - now) / 1000000 + 1);
            }
            return AuthResult::Locked;   // під час блокування PBKDF2 не рахуємо
        }
        has = s_has_pw;
        rec = s_pw;
    }
    uint8_t hash[kHashLen];
    bool ok = has && strlen(password) <= cfg::kPwMaxLen && pbkdf2(password, rec.salt, rec.iter, hash) &&
              const_time_eq(hash, rec.hash, kHashLen);
    memset(hash, 0, sizeof(hash));
    Guard g;
    if (ok) {
        s_fails = 0;
        return AuthResult::Ok;
    }
    if (++s_fails >= cfg::kMaxLoginFails) {
        s_fails = 0;
        s_lock_until_us = now + static_cast<int64_t>(cfg::kLoginLockSec) * 1000000;
        ESP_LOGW(TAG, "%d невдалих спроб входу — блокування на %u с", cfg::kMaxLoginFails, (unsigned)cfg::kLoginLockSec);
        if (lock_left_s) {
            *lock_left_s = cfg::kLoginLockSec;
        }
        if (just_locked) {
            *just_locked = true;
        }
        return AuthResult::Locked;
    }
    ESP_LOGW(TAG, "Невірний пароль (%d/%d)", s_fails, cfg::kMaxLoginFails);
    return AuthResult::Wrong;
}

esp_err_t auth_clear_password()
{
    esp_err_t err = storage_erase("pw");
    Guard g;
    s_has_pw = false;
    memset(&s_pw, 0, sizeof(s_pw));
    memset(s_sessions, 0, sizeof(s_sessions));
    s_fails = 0;
    s_lock_until_us = 0;
    ESP_LOGW(TAG, "Пароль веб-інтерфейсу скинуто");
    return err;
}

bool auth_session_create(char out_hex[kSessionHexLen + 1])
{
    int64_t now = esp_timer_get_time();
    Guard g;
    size_t idx = 0;
    for (size_t i = 0; i < cfg::kMaxSessions; i++) {
        if (s_sessions[i].expires_us <= now) {
            idx = i;
            break;
        }
        if (s_sessions[i].expires_us < s_sessions[idx].expires_us) {
            idx = i;
        }
    }
    Session &s = s_sessions[idx];
    esp_fill_random(s.token, sizeof(s.token));
    s.expires_us = now + static_cast<int64_t>(cfg::kSessionTtlSec) * 1000000;
    for (size_t i = 0; i < 16; i++) {
        snprintf(out_hex + 2 * i, 3, "%02x", s.token[i]);
    }
    return true;
}

bool auth_session_valid(const char *hex)
{
    uint8_t tok[16];
    if (!hex_to_token(hex, tok)) {
        return false;
    }
    int64_t now = esp_timer_get_time();
    Guard g;
    if (!s_has_pw) {
        return false;
    }
    for (auto &s : s_sessions) {
        if (s.expires_us > now && const_time_eq(s.token, tok, sizeof(tok))) {
            return true;
        }
    }
    return false;
}

void auth_session_remove(const char *hex)
{
    uint8_t tok[16];
    if (!hex_to_token(hex, tok)) {
        return;
    }
    Guard g;
    for (auto &s : s_sessions) {
        if (const_time_eq(s.token, tok, sizeof(tok))) {
            memset(&s, 0, sizeof(s));
        }
    }
}

void auth_sessions_clear()
{
    Guard g;
    memset(s_sessions, 0, sizeof(s_sessions));
}
