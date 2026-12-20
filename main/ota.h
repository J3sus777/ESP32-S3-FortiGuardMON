// Оновлення прошивки з GitHub Releases (кнопка «Оновитись» у веб-інтерфейсі) і відкат невдалої прошивки
#pragma once

#include <cstddef>

// Стан оновлення для веб-інтерфейсу
enum OtaState : int {
    kOtaIdle = 0,
    kOtaChecking,     // запит останнього релізу
    kOtaLatest,       // встановлено найновішу версію — оновлювати нічого
    kOtaDownloading,  // завантаження й запис прошивки
    kOtaDone,         // записано, перезапуск
    kOtaError,
};

// Запустити перевірку й оновлення у фоні. false — уже триває
bool ota_start();
// JSON для веб-інтерфейсу: {"state":N,"msg":"…","progress":0–100,"cur":"1.1.0","latest":"1.2.0"}
void ota_json(char *buf, size_t size);
// Викликати періодично (з app_main): нову прошивку, що чекає підтвердження, позначає робочою, коли є IP
// і минула kOtaValidAfterSec; до того аварійний перезапуск поверне попередню прошивку
void ota_tick();
