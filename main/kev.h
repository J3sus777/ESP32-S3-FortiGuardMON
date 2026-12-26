// Каталог CISA KEV (Known Exploited Vulnerabilities): вразливості Fortinet, які вже використовують в атаках.
// Модуль самостійний: власний м'ютекс, з psirt.cpp нічого не викликає — тож шукати можна й під м'ютексом вразливостей
#pragma once

#include <cstddef>
#include <cstdint>

struct KevHit {
    char cves[160];   // CVE з каталогу через ", "
    int64_t added;    // коли додано найдавніший запис (Unix-час; 0 — невідомо)
};

void kev_init();     // таблиця з NVS "kev"
void kev_update();   // завантажити, якщо час (раз на добу, після збою — не раніше ніж за годину); задача fortios
// Чи є в каталозі оголошення id ("FG-IR-25-084") або будь-який CVE з рядка cves ("CVE-…, CVE-…"); nullptr — не шукати
bool kev_find(const char *id, const char *cves, KevHit *hit = nullptr);
size_t kev_count();      // записів Fortinet
uint32_t kev_version();  // змінюється разом із вмістом таблиці
