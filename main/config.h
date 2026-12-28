// FortiGuard Monitor — усі константи проєкту
#pragma once

#include <cstddef>
#include <cstdint>

#include "driver/gpio.h"


namespace cfg {

// ---------------- Пристрій ----------------
constexpr const char *kDeviceName = "FortiGuard Monitor";
constexpr const char *kMdnsHost = "fortiguard";        // http://fortiguard.local
constexpr const char *kNvsNamespace = "fg";

// ---------------- Кнопка BOOT і світлодіод ----------------
constexpr gpio_num_t kBootButtonPin = GPIO_NUM_0;      // ESP32-S3 DevKitC: BOOT = GPIO0
constexpr uint32_t kFactoryHoldMs = 10000;             // утримання >= 10 с — повне скидання налаштувань
// Вбудований RGB-світлодіод WS2812: DevKitC-1 v1.0 — GPIO48, v1.1 — GPIO38
constexpr int kRgbLedPin = 48;
constexpr uint8_t kLedBrightness = 40;                 // 0–255 (зелений — скидання, синій — точка доступу)
constexpr uint32_t kLedBlinkMs = 500;                  // період мерехтіння (увімк./вимк.)
constexpr uint32_t kLedResetBlinkMs = 100;             // швидке мерехтіння під час повного скидання
constexpr uint32_t kResetBlinkShowMs = 2000;           // скільки показувати його перед перезапуском
constexpr uint32_t kButtonPollMs = 50;                 // опитування кнопки BOOT
constexpr uint32_t kButtonTaskStack = 3072;
constexpr int kButtonTaskPrio = 5;
constexpr uint32_t kLedTaskStack = 3072;
constexpr int kLedTaskPrio = 2;

// ---------------- FortiOS ----------------
// Стрічка Fortinet «Firmware Updates» (усі продукти, ~100 останніх записів, ~50 КБ)
constexpr const char *kFwFeedUrl = "https://support.fortinet.com/rss/firmware.xml";
// Release Notes: kRnUrlPrefix + версія + kRnUrlSuffix
constexpr const char *kRnUrlPrefix = "https://docs.fortinet.com/document/fortigate/";
constexpr const char *kRnUrlSuffix = "/fortios-release-notes";
constexpr const char *kRnFswUrlPrefix = "https://docs.fortinet.com/document/fortiswitch/";
constexpr const char *kRnFswUrlSuffix = "/fortiswitchos-release-notes";
constexpr const char *kRnFswUrlSuffixOld = "/release-notes";   // FortiSwitchOS 7.2 і старші
// Версії FortiSwitchOS гілки X.Y: kFswDocsUrl + "X.Y" (для гілок, яких для FortiSwitch немає у стрічці)
constexpr const char *kFswDocsUrl = "https://docs.fortinet.com/product/fortiswitch/";
// Change log у Release Notes FortiSwitchOS: rn_url + цей шлях; перший рядок таблиці — дата першої публікації
constexpr const char *kFswChangeLogPath = "/831496/change-log";
constexpr int kRnDatePerCheck = 8;   // скільки дат Release Notes (Change log / PDF) шукати за одну перевірку
// Product Lifecycle Fortinet (кінець розробки й підтримки кожної гілки прошивки) — раз на добу
constexpr const char *kLifecycleUrl = "https://support.fortinet.com/rss/Software.xml";
// Нагадування про кінець підтримки гілок введених версій: за скільки днів (спадний порядок, останній — у день закінчення)
constexpr uint8_t kEolRemindDays[] = {90, 30, 7, 0};
constexpr uint32_t kEolEveryMs = 24UL * 3600 * 1000;
// Джерело даних (прошивки, PSIRT, Product Lifecycle) недоступне стільки — сповіщення власнику і в групу
constexpr int64_t kHealthAlertSec = 7LL * 24 * 3600;
// «Змінився формат» (HTTP 200, але вміст не розпізнано): сповіщення після стількох таких збоїв; стан скидається, якщо
// стільки часу збоїв формату не було
constexpr int kHealthFmtAlertCount = 2;
constexpr int64_t kHealthFmtResetSec = 6LL * 3600;
// Нагляд за задачами: задача не відзначалася довше за поріг — вважаємо завислою і перезапускаємо плату.
// Перевірка (релізи + вразливості) — найдовша: десятки завантажень по kHttpTimeoutMs
constexpr uint32_t kWdFortiosSec = 45 * 60;
constexpr uint32_t kWdTelegramSec = 10 * 60;
constexpr uint32_t kWdJobSec = 15 * 60;          // звіт, «Останні 5 …», оновлення — відзначаються на кожному кроці
// Апаратний сторожовий таймер (Task WDT) головного циклу, який і перевіряє решту задач. Спрацювання — перезапуск
constexpr uint32_t kMainWdtSec = 120;
// Пам'ять: проблема, якщо вільно менше порогу; сповіщення — якщо проблема тримається kMemAlertSec
constexpr size_t kMemMinFreeInternal = 40 * 1024;    // внутрішня (DMA, TLS, задачі)
constexpr size_t kMemMinBlockInternal = 16 * 1024;   // найбільший вільний блок (менше — TLS-з'єднання не відкрити)
constexpr size_t kMemMinFreePsram = 1024 * 1024;
constexpr uint32_t kMemCheckMs = 10 * 1000;
constexpr int64_t kMemAlertSec = 5 * 60;
constexpr uint32_t kSyncTestStack = 8192;            // задача «Перевірка синхронізації» (TLS)
// Загальний звіт вразливостей за версіями обладнання (fortiguard.fortinet.com/psirt?product=…&version=…)
constexpr int kRepHour = 9;                          // о котрій (місцевий час) надсилати плановий звіт
constexpr size_t kRepVerLen = 40;                    // версії одного продукту через кому
constexpr int kRepMaxVersions = 3;                   // версій одного продукту
constexpr int kRepMaxItems = 200;                    // оголошень на одну версію
constexpr int kRepMaxPages = 14;                     // сторінок списку (по 15 оголошень)
constexpr uint32_t kRepRetryMs = 30UL * 60 * 1000;   // повтор планового звіту після збою
// Пауза перед кожною сторінкою списку FortiGuard (було 3 с; 26 запитів поспіль по ~1,2 с — без 429). На 429 — повтор
// через kRepRetry429Ms
constexpr uint32_t kRepPageDelayMs = 1000;
constexpr uint32_t kRepRetry429Ms = 20000;
// Зібрані для звіту оголошення кожної версії тримаються в PSRAM стільки: «Report (Medium/Low)» після Critical/High
// (і повторний звіт) — без повторного завантаження
constexpr uint32_t kRepCacheMs = 30UL * 60 * 1000;
constexpr uint32_t kRepStack = 8192;
// Застаріла гілка (решта продуктів): немає нових релізів понад стільки місяців; 0 — не перевіряти
constexpr uint32_t kStaleMonthsDefault = 12;
constexpr uint32_t kStaleMonthsMax = 60;
constexpr const char *kUpgradeToolUrl = "https://docs.fortinet.com/upgrade-tool/";   // Upgrade Path Tool
// Compatibility Tool: сумісність FortiOS з FortiManager / FortiAnalyzer
constexpr const char *kCompatToolUrl = "https://docs.fortinet.com/compatibility-tool/fortimanager/fortigate?";
// FortiLink Compatibility: адреса за замовчуванням; актуальна береться зі сторінки продукту (kFswDocsUrl)
constexpr const char *kFortiLinkCompatUrl = "https://docs.fortinet.com/document/fortiswitch/8.0.1/fortilink-compatibility";
constexpr const char *kDocsBaseUrl = "https://docs.fortinet.com";   // + шлях (/document/…) зі сторінки docs
// FortiLink Compatibility версії X.Y.Z, знайденої на сторінці продукту FortiSwitch
constexpr const char *kFortiLinkCompatFmt = "https://docs.fortinet.com/document/fortiswitch/%d.%d.%d/fortilink-compatibility";
constexpr const char *kFwDownloadUrl = "https://support.fortinet.com/EndUser/FirmwareImages.aspx";
constexpr uint32_t kFosIntervalDefaultMin = 1440;      // перевірка релізів за замовчуванням — раз на добу
constexpr uint32_t kPsirtIntervalDefaultMin = 60;      // перевірка вразливостей — окремо, щогодини
constexpr uint32_t kFosIntervalMinMin = 15;
constexpr uint32_t kFosIntervalMaxMin = 1440;
constexpr uint32_t kFosRetryMin = 5;                   // повтор після помилки
// Збій docs.fortinet.com (стрічка прошивок при цьому отримана): повторна перевірка релізів через стільки хвилин, далі
// вдвічі рідше — до звичайного інтервалу. Сторінки, які вже завантажилися, здебільшого вдруге не запитуються
constexpr uint32_t kDocsRetryMin = 30;
constexpr uint32_t kFosFirstDelayMs = 5000;            // перша перевірка після NTP
constexpr size_t kFosFeedMaxBytes = 512 * 1024;        // захист від нескінченної відповіді
constexpr size_t kFosMaxItems = 160;                   // записів FortiOS у стрічці (зазвичай 10–20)
constexpr size_t kFosKnownMax = 256;                   // історія вже відомих релізів (хеші)
constexpr size_t kFosMaxBranches = 16;
// Підсумок перевірки («Перевірити релізи», «Пошук нових релізів»), байтів: 11 продуктів по рядку (до ~250 байтів з помилкою
// docs.fortinet.com) і підсумок вразливостей. Буфери — у PSRAM
constexpr size_t kFosSumLen = 3072;
// FortiClient: Release Notes — kRnFctUrlPrefix + версія + "/windows-release-notes" тощо; гілки — docs.fortinet.com
constexpr const char *kRnFctUrlPrefix = "https://docs.fortinet.com/document/forticlient/";
constexpr const char *kRnFacUrlPrefix = "https://docs.fortinet.com/document/fortiauthenticator/";   // + версія + /release-notes
constexpr const char *kRnFmgUrlPrefix = "https://docs.fortinet.com/document/fortimanager/";   // + версія + /release-notes
// FortiNAC-F: Release Notes — kRnNacUrlPrefix + версія + "/release-notes"; гілки й версії — kNacDocsUrl (+ "X.Y")
constexpr const char *kRnNacUrlPrefix = "https://docs.fortinet.com/document/fortinac-f/";
constexpr const char *kNacDocsUrl = "https://docs.fortinet.com/product/fortinac-f/";
constexpr const char *kRnFwbUrlPrefix = "https://docs.fortinet.com/document/fortiweb/";   // + версія + /release-notes
constexpr const char *kRnFazUrlPrefix = "https://docs.fortinet.com/document/fortianalyzer/";   // + версія + /release-notes
constexpr const char *kFazCompatUrl = "https://docs.fortinet.com/compatibility-tool/fortianalyzer/fortigate?";
// FortiSIEM: у стрічці лише найновіша гілка — kSiemDocsBranches найновіших гілок з kSiemDocsUrl (+ "X.Y")
constexpr const char *kRnSiemUrlPrefix = "https://docs.fortinet.com/document/fortisiem/";   // + версія + /release-notes
constexpr const char *kSiemDocsUrl = "https://docs.fortinet.com/product/fortisiem/";
constexpr int kSiemDocsBranches = 3;
constexpr const char *kRnPamUrlPrefix = "https://docs.fortinet.com/document/fortipam/";   // + версія + /release-notes
constexpr const char *kRnSoarUrlPrefix = "https://docs.fortinet.com/document/fortisoar/";   // + версія + /release-notes
constexpr const char *kFctDocsUrl = "https://docs.fortinet.com/product/forticlient/";
constexpr int kFctDocsBranches = 3;                    // фільтр порожній — стільки найновіших гілок
constexpr uint32_t kFctDocsEveryMs = 12UL * 3600 * 1000;   // docs.fortinet.com для FortiClient — раз на 12 год
constexpr int kFosMaxNotifyPerCheck = 5;               // більше нових за раз — одним зведеним повідомленням
constexpr size_t kRnTitleScanBytes = 32 * 1024;        // скільки читати зі сторінки Release Notes до <title>
constexpr int64_t kReissueMaxAgeSec = 14LL * 24 * 3600;   // повторний випуск, старіший за це, — запам'ятати мовчки
constexpr size_t kReissueMax = 16;                       // повторних випусків за одну перевірку (і в дорозі)
constexpr size_t kRnPendingMax = 8;                    // релізи, чиї Release Notes ще не опубліковано
constexpr int64_t kRnPendingMaxSec = 14LL * 24 * 3600; // скільки чекати на Release Notes
constexpr int kHttpTimeoutMs = 15000;
constexpr const char *kUserAgent = "FortiGuard-Monitor/1.0 (ESP32-S3; +esp-idf)";
constexpr uint32_t kFosTaskStack = 12288;
constexpr int kFosTaskPrio = 3;

// ---------------- PSIRT (вразливості) ----------------
constexpr const char *kPsirtFeedUrl = "https://filestore.fortinet.com/fortiguard/rss/ir.xml";
constexpr size_t kPsirtMaxItems = 80;                  // записів у стрічці (зазвичай 50)
constexpr size_t kPsirtKnownMax = 400;                 // відомі оголошення (хеші FG-IR)
constexpr size_t kPsirtCsafMaxBytes = 256 * 1024;      // CSAF одного оголошення (зазвичай 2–50 КБ)
constexpr size_t kPsirtRecentMax = 5;                  // останні оголошення FortiOS для /psirt і веб-інтерфейсу
constexpr size_t kPsirtSeedScan = 40;                  // перший запуск: скільки CSAF переглянути для «останніх»
constexpr int kPsirtMaxNotifyPerCheck = 5;             // найважливіші — повним текстом, решта — зведенням
constexpr size_t kPsirtCvesSize = 1024;                // Advisory: CVE оголошення (~60 номерів)
constexpr size_t kPsirtAffectedSize = 4096;            // Advisory: уражені версії (~90 рядків)
constexpr size_t kPsirtFixedSize = 6144;               // Advisory: виправлення (~100 рядків)
constexpr size_t kPsirtLostMax = 64;                   // Advisory: рядки понад буфер, які відрізняємо від повторів
constexpr size_t kPsirtLineLen = 200;                  // один рядок переліку версій
constexpr int kPsirtCvesShown = 10;                    // CVE у сповіщенні, далі «і ще N»
constexpr size_t kPsirtProdsLen = 200;                 // назви всіх продуктів через кому (138 Б) + платформи FortiClient
constexpr size_t kPsirtHwLen = 1024;                   // рядки «Впливає на» / ✅ / ❔: до 3 версій кожного продукту
constexpr size_t kPsirtRowLen = 768 + kPsirtHwLen + 256;   // запис зведення: посилання, продукти, назва, зміни, «Впливає на»
constexpr const char *kPsirtListUrl = "https://fortiguard.fortinet.com/psirt?product=";   // список оголошень продукту
// Буфер розбору списку (PSRAM): має вмістити цілий запис. Записи про спільні бібліотеки перелічують багато продуктів:
// FG-IR-25-122 (OpenSSH) — 13 077 байтів; довший за буфер запис губиться
constexpr size_t kPsirtListBufSize = 32768;
constexpr const char *kPsirtArticleUrl = "https://fortiguard.fortinet.com/psirt/";   // + FG-IR-yy-nnn
constexpr const char *kPsirtCsafPrefix = "https://filestore.fortinet.com/fortiguard/psirt/csaf_";   // посилання на CSAF у статті
// Каталог CISA KEV (вразливості, які вже використовують в атаках): офіційна копія на GitHub CISA, ~2 МБ, розбір — потоком
constexpr const char *kKevUrl = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
constexpr const char *kKevSiteUrl = "https://github.com/cisagov/kev-data";   // сторінка цього репозиторію: посилання на вкладці «Стан»
constexpr const char *kKevPageUrl = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";   // посилання у сповіщенні
constexpr uint32_t kKevEveryMs = 24UL * 3600 * 1000;   // завантаження каталогу і звірка з версіями обладнання
constexpr uint32_t kKevRetryMs = 3600UL * 1000;        // після збою — не раніше ніж за стільки
constexpr size_t kKevRecBuf = 16 * 1024;               // один запис каталогу (найдовший — 2,6 КБ)
constexpr size_t kKevMax = 256;                        // записів Fortinet (наприкінці 2026 року — 34)
constexpr size_t kKevSentMax = 512;                    // надіслані збіги «оголошення + версія» (NVS "kev_sent")
constexpr uint32_t kPsirtListEveryMs = 12UL * 3600 * 1000;   // доповнення «останніх» зі списку — не частіше
constexpr int kPsirtCsafRetries = 3;
// Оголошення «в дорозі»: поставлено в чергу Telegram, доставку ще не підтверджено (відомим стане після підтвердження)
constexpr size_t kPsirtInflightMax = 64;
constexpr int64_t kPsirtOldSec = 30LL * 24 * 3600;     // нове для плати, але опубліковане за стільки до перегляду — «Оновлена»
constexpr int kPsirtSeedFailMax = 3;                   // перше заповнення ps_rev: стільки CSAF поспіль недоступні — далі без них
// Кнопки «Останні 5 Critical / High / Medium / Low» під вразливостями продукту: перша сторінка списку FortiGuard
// з фільтром рівня (&severity=5 Critical … 2 Low), окрема задача на час запиту
constexpr int kSevListMax = 5;
constexpr uint32_t kSevListStack = 8192;
constexpr uint32_t kSevListPauseMs = 1000;   // між запитами платформ FortiClient (FortiGuard відповідає 429 на часті)
constexpr uint32_t kSevWebCacheMs = 30 * 60 * 1000;   // веб: «Останні 5 Critical/…» продукту — з кешу стільки
constexpr uint32_t kSevWebErrCacheMs = 60 * 1000;     // веб: невдала спроба — повтор не раніше ніж за стільки

// ---------------- Telegram ----------------
constexpr const char *kTgHost = "https://api.telegram.org";
constexpr uint32_t kTgPollMs = 5000;                   // пауза перед повтором getUpdates після помилки
// Long polling: Telegram тримає запит getUpdates відкритим до стількох секунд і відповідає одразу, щойно є оновлення.
// Окрема задача з власним з'єднанням — надсилання повідомлень на неї не чекає
constexpr int kTgLongPollSec = 25;
constexpr uint32_t kTgPollTaskStack = 8192;              // TLS-рукостискання
constexpr uint32_t kTgRetryMs = 30000;                 // getUpdates: пауза після 409 (конфлікт)
// Надсилання з черги після мережевої помилки або 5xx: затримка kTgRetryMinMs, далі вдвічі більша — до kTgRetryMaxMs;
// після успіху скидається
constexpr uint32_t kTgRetryMinMs = 5000;
constexpr uint32_t kTgRetryMaxMs = 5 * 60 * 1000;
// 429: наступна спроба не раніше retry_after + 250 мс, але не довше за це (захист від дивного retry_after)
constexpr int kTgRetryAfterMaxSec = 15 * 60;
// 401 / 404 на sendMessage (токен): доставка з черги призупиняється, повтор стільки
constexpr uint32_t kTgTokenRetryMs = 5 * 60 * 1000;
// Темп черги (Telegram: ~1 повідомлення на секунду в чат і 20 на хвилину в групу): пауза між повідомленнями
constexpr uint32_t kTgGapChatMs = 1100;                // у той самий чат
constexpr uint32_t kTgGapGroupMs = 3100;               // у групу
// deleteMessage / deleteMessages (видалення звітів, очищення чату): після тимчасового збою — пауза
constexpr uint32_t kTgDelPauseMs = 60 * 1000;
// Видимих символів в одному повідомленні (після розбору HTML; емодзі поза BMP — 2): ліміт Telegram 4096, запас — на
// розбіжності підрахунку. Довше — частинами
constexpr size_t kTgVisibleMax = 3900;
constexpr size_t kTgSplitMinVis = 500;                 // «message is too long» і на такій частині — остаточна помилка
// Стан доставки: група не отримує повідомлень через тимчасові збої (мережа, 5xx, 429) довше за це — сповіщення
// власнику (остаточні помилки 403 / chat not found — одразу)
constexpr int64_t kTgGroupFailAlertSec = 6LL * 3600;
// Чат зі збоєм доставки перевіряється (sendChatAction) стільки часу — щоб помітити відновлення без нових сповіщень
constexpr uint32_t kTgProbeMs = 5 * 60 * 1000;
constexpr int kTgHttpTimeoutMs = 10000;
// Відповідь Telegram (PSRAM). Натискання кнопки приходить разом із повним повідомленням, під яким вона стоїть
// (звіт — до 7 КБ тексту + entities посилань), тож 8 КБ не вистачало і пачку оновлень доводилося пропускати
constexpr size_t kTgRxBufSize = 64 * 1024;
constexpr size_t kTgTxBufSize = 12288;
// Буфер одного повідомлення, байтів HTML (з тегами й адресами посилань). Це не ліміт Telegram: той рахує видимі
// символи після розбору HTML (4096, див. kTgVisibleMax), а англійський текст з посиланнями вміщує в 7 КБ більше
// за 4096 символів — тому тексти перевіряються ще й за util_tg_visible_len
constexpr size_t kTgMsgSize = 7168;
constexpr size_t kTgQueueLen = 32;                     // черга повідомлень (RAM); повна — нічого не викидається
// Сповіщення про релізи й вразливості і частини звіту чекають місця в черзі до стількох мс (задачі fortios і report
// можуть блокуватися: нагляд за ними — kWdFortiosSec і kWdJobSec); не дочекалися — наступна перевірка спробує знову
constexpr uint32_t kTgEnqueueWaitMs = 60 * 1000;
constexpr int kTgUpdatesLimit = 5;
constexpr uint32_t kTgTaskStack = 8192;
constexpr int kTgTaskPrio = 4;
constexpr size_t kTokenMaxLen = 64;
constexpr size_t kChatIdMaxLen = 24;

// ---------------- Веб-інтерфейс ----------------
constexpr uint16_t kHttpPort = 80;
constexpr uint16_t kHttpMaxSockets = 4;
constexpr uint32_t kHttpStack = 8192;
constexpr size_t kHttpMaxBody = 768;
constexpr size_t kHttpChunk = 1460;
constexpr size_t kPwMinLen = 8;
constexpr size_t kPwMaxLen = 64;
constexpr uint32_t kPbkdf2Iterations = 10000;          // PBKDF2-HMAC-SHA256
constexpr int kMaxLoginFails = 5;
constexpr uint32_t kLoginLockSec = 5 * 60;
// PIN-код для /system у Telegram (зберігається лише як PBKDF2-хеш)
constexpr size_t kPinMinLen = 4;
constexpr size_t kPinMaxLen = 8;                       // лише цифри
constexpr int kPinMaxFails = 3;                        // невірних спроб поспіль — блокування
constexpr uint32_t kPinLockSec = 30 * 60;              // команди з PIN-кодом мовчки ігноруються
constexpr uint32_t kPinTtlSec = 120;                   // скільки бот чекає на PIN-код у відповідь
constexpr uint32_t kAdminSessionSec = 10 * 60;         // /system: скільки діють адмін-кнопки після PIN-коду
// Пароль звіту для спільного чату: /report і кнопки звіту в групі (будь-хто з учасників, хто знає пароль)
constexpr size_t kRepPwMinLen = 4;                     // символів
constexpr size_t kRepPwMaxChars = 32;
constexpr size_t kRepPwMaxBytes = 64;                  // UTF-8 (кирилиця — 2 байти на символ)
constexpr int kRepPwMaxFails = 5;                      // невірних поспіль — блокування
constexpr uint32_t kRepPwLockSec = 30 * 60;
constexpr uint32_t kRepPwTtlSec = 120;                 // скільки бот чекає на пароль у відповідь
constexpr uint32_t kRepSessionSec = 10 * 60;           // кнопки звіту діють стільки після пароля (для того, хто ввів)
// Прохання пароля звіту, кнопки після /report і «⏳ Формую…» бот видаляє через стільки — і в групі, і у власника
constexpr uint32_t kTempMsgTtlSec = 30 * 60;
// Сам звіт — через стільки хвилин, скільки задано на вкладці «Звіт» (NVS "rep_clr"; 0 — не видаляти)
constexpr uint32_t kRepClearDefaultMin = 30;
constexpr uint32_t kRepClearMinMin = 5;
constexpr uint32_t kRepClearMaxMin = 1440;                 // повідомлення, старші за 48 год, Telegram видаляти не дає
constexpr int64_t kTempMsgMaxSec = kRepClearMaxMin * 60;   // найдовший строк: менший del_at — записано без NTP
constexpr size_t kTempMsgSpare = 16;                       // понад kTempMsgMax, лише в RAM: чекають видалення після збою
constexpr size_t kTempMsgMax = 160;                        // скільки повідомлень чекають на видалення (NVS "tg_tmp"):
                                                           // повний звіт при 33 версіях — до 75 частин у два чати
constexpr int kTempDelPerPass = 5;                         // видалень за прохід: між проходами бот відповідає
// «Очистити груповий / адмін чат» під /System: скільки останніх message_id чату перебрати (deleteMessages по 100)
constexpr int64_t kClearSpanIds = 500;
constexpr uint32_t kLoginAlertRepeatSec = 15 * 60;
constexpr uint32_t kSessionTtlSec = 24 * 3600;
constexpr size_t kMaxSessions = 4;
constexpr const char *kSessionCookie = "fg_sid";
constexpr const char *kCsrfHeader = "X-FG";
// Сторінка позначає цим заголовком запит, перед яким користувач щось робив (клік, клавіша, прокрутка);
// автоматичне опитування стану без нього активністю не вважається
constexpr const char *kActivityHeader = "X-FG-Act";
// Веб-інтерфейс вимикається сам після стількох секунд бездіяльності (сповіщення власнику; увімкнути — /system)
constexpr int64_t kWebIdleOffSec = 60 * 60;

// ---------------- Wi-Fi ----------------
constexpr size_t kSsidMaxLen = 32;
constexpr size_t kWifiPassMaxLen = 64;
constexpr size_t kWifiPassMinLen = 8;
constexpr uint32_t kWifiRetryMs = 15000;
constexpr uint32_t kWifiRetryApMs = 30000;
constexpr uint32_t kWifiFallbackMs = 3 * 60 * 1000;    // не підключилися після запуску — точка доступу
constexpr int kScanMaxNetworks = 15;
constexpr uint32_t kNetTaskStack = 4096;              // нагляд за Wi-Fi і точкою доступу
constexpr int kNetTaskPrio = 5;
constexpr uint32_t kDnsTaskStack = 3072;              // captive DNS
constexpr int kDnsTaskPrio = 2;
constexpr size_t kScanJsonSize = 2048;

// ---------------- Точка доступу для налаштування ----------------
constexpr const char *kApSsidPrefix = "FortiGuard";    // FortiGuard-XXXX (останні цифри MAC)
// Пароль за замовчуванням (не секрет, як і заводські паролі; WPA2 — щонайменше 8 символів);
// змінений у веб-інтерфейсі (вкладка Wi-Fi) зберігається в NVS і має пріоритет
#define FG_AP_PASSWORD "admin123"
static_assert(sizeof(FG_AP_PASSWORD) - 1 >= 8 && sizeof(FG_AP_PASSWORD) - 1 <= 63, "WPA2: пароль точки доступу — 8–63 символи");
constexpr const char *kApPassword = FG_AP_PASSWORD;
constexpr uint32_t kApTimeoutMs = 5 * 60 * 1000;       // вимкнути через 5 хв, якщо ніхто не під'єднаний
constexpr uint32_t kApMaxMs = 30 * 60 * 1000;          // і в будь-якому разі через 30 хв
constexpr int kApMaxClients = 2;

// ---------------- Час ----------------
constexpr const char *kTimezone = "EET-2EEST,M3.5.0/3,M10.5.0/4";   // Київ
constexpr int kMinValidYear = 2025;

// ---------------- Оновлення прошивки (GitHub Releases) ----------------
constexpr const char *kOtaRepo = "J3sus777/ESP32-S3-FortiGuardMON";   // публічний репозиторій з випусками
constexpr const char *kOtaApiFmt = "https://api.github.com/repos/%s/releases/latest";   // %s — kOtaRepo
constexpr const char *kOtaSiteFmt = "https://github.com/%s/releases/latest";   // %s — kOtaRepo: посилання на вкладці «Стан»
constexpr const char *kOtaAsset = "fortiguard.bin";    // файл прошивки у випуску
constexpr size_t kOtaJsonMax = 64 * 1024;              // відповідь api.github.com (releases/latest)
constexpr size_t kOtaUrlMax = 512;
constexpr size_t kOtaNotesMax = 2048;                  // опис випуску (у сповіщенні — початок)
constexpr int64_t kOtaFirstCheckSec = 5 * 60;          // автоматична перевірка нової версії: перша після запуску
constexpr int64_t kOtaCheckEverySec = 24LL * 3600;     // далі — раз на добу (сповіщення власнику, один раз на версію)
constexpr int64_t kOtaRetrySec = 3600;                 // автоматична перевірка не вдалася — повтор
constexpr uint32_t kOtaStack = 8192;
constexpr uint32_t kOtaRestartDelayMs = 4000;          // після запису — перезапуск
constexpr int64_t kOtaValidAfterSec = 60;              // нова прошивка робоча, якщо є IP і пропрацювала стільки

// ---------------- Пам'ять ----------------
constexpr uint32_t kHeapLogPeriodMs = 10 * 60 * 1000;

} // namespace cfg
