// Wi-Fi: підключення до домашньої мережі, точка доступу для налаштування (з паролем,
// вимикається сама), captive DNS, mDNS fortiguard.local
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

extern std::atomic<bool> g_have_ip;

void net_start();   // після esp_netif_init і esp_event_loop_create_default

void net_get_ip(char *buf, size_t size);    // "" — адреси немає
void net_get_mac(char *buf, size_t size);
int net_get_rssi();                         // 0 — немає з'єднання
void net_get_ssid(char *buf, size_t size);  // збережена мережа ("" — не задано)
bool net_save_credentials(const char *ssid, const char *pass);   // перезапуск робить той, хто викликав
bool net_clear_credentials();

void net_request_ap(bool on);   // безпечно з будь-якої задачі
bool net_ap_active();
uint32_t net_ap_left_s();
int net_ap_clients();
void net_ap_ssid(char *buf, size_t size);
void net_ap_password(char *buf, size_t size);
bool net_ap_set_password(const char *pw);   // 8–63 друковані символи ASCII
void net_ap_reset_password();

// JSON-масив [{"s":"ssid","r":-60,"l":1},...] (блокує ~2–4 с); false — помилка
bool net_scan_json(char *buf, size_t size);
