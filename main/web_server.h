// Веб-інтерфейс у домашній мережі (esp_http_server, порт 80)
#pragma once

#include "esp_err.h"

esp_err_t web_server_start();   // з урахуванням збереженого «вимкнено» (NVS "web_off")
// Увімкнути / вимкнути веб-інтерфейс (зупиняє HTTP-сервер) і запам'ятати вибір. Не викликати з обробника HTTP.
bool web_server_set_enabled(bool on);
bool web_server_enabled();
// Кожні ~10 с з app_main: вимкнути веб-інтерфейс після kWebIdleOffSec бездіяльності
void web_server_idle_tick();
