// Оновлення прошивки з GitHub Releases: перевірка, встановлення, сповіщення власнику про нову версію,
// відкат невдалої прошивки
#pragma once

#include <cstddef>

// Стан для веб-інтерфейсу
enum OtaState : int {
    kOtaIdle = 0,
    kOtaChecking,     // запит останнього релізу
    kOtaLatest,       // встановлено найновішу версію
    kOtaAvailable,    // є новіша версія (лише перевірка)
    kOtaDownloading,  // завантаження й запис прошивки
    kOtaDone,         // записано, перезапуск
    kOtaError,
};

// Перевірити (install = false) або перевірити й встановити (true) у фоні.
// reply_chat — куди в Telegram надіслати результат (nullptr — лише веб-інтерфейс). false — уже триває
bool ota_start(bool install, const char *reply_chat = nullptr);
// JSON для веб-інтерфейсу: {"state":N,"msg":"…","progress":0–100,"cur":"1.1.0","latest":"v1.2.0"}
void ota_json(char *buf, size_t size);
// «Прошивка: 1.0.0 (доступна v1.1.0)» — для /system
void ota_version_text(char *buf, size_t size);
// Рядок для вкладки «Стан»: «Актуальна прошивка» / «⚠️ Рекомендовано оновити прошивку (доступна vX)» /
// «❔ …не перевірено» (GitHub ще не відповідав)
void ota_status_line(char *buf, size_t size);
// Те саме для /system, останній рядок групи Other: «✅ Прошивка плати 1.6.0 · Актуальна прошивка»
void ota_health_line(char *buf, size_t size);
// Кінець рядка «Дані з Fortinet надходять…» у /system: «прошивка актуальна» / «доступна нова прошивка» /
// «прошивку ще не перевірено» — ті самі слова, що на вкладці «Стан»
const char *ota_state_text();
// Викликати раз на кілька секунд (app_main): підтвердження нової прошивки після запуску
// і автоматична перевірка нової версії (сповіщення власнику)
void ota_tick();
