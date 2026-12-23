#include "products.h"

#include <cctype>
#include <cstdio>
#include <cstring>

#include "esp_log.h"

#include "config.h"
#include "storage.h"

// ---------------------------------------------------------------------------
// Продукти. Порядок — enum Product (номери в NVS і кнопках Telegram)
// ---------------------------------------------------------------------------
static const char *const kSkipCloud[] = {" Cloud", nullptr};
// FortiAnalyzer: не "FortiAnalyzer Cloud" і не "FortiAnalyzer-BigData"
static const char *const kSkipFaz[] = {" Cloud", "-BigData", nullptr};
// FortiSIEM: не FortiSIEMWindowsAgent / "FortiSIEM Windows Agent" і не "FortiSIEM Cloud"
static const char *const kSkipSiem[] = {" Windows", " Cloud", nullptr};
// FortiSOAR: не хмарні "FortiSOAR Cloud" / "FortiSOAR PaaS" і не окремий "FortiSOAR Agent Communication Bridge"
static const char *const kSkipSoar[] = {" Cloud", " PaaS", " Agent", nullptr};

const ProductInfo kProducts[kProductCount] = {
    // kFortiOS
    {"FortiOS", "fos", "enabled", "recent", "FortiOS", nullptr, {"FortiOS"}, "",
     "fos_on", "ps_on", "ps_recent", "ps_seed", kProdFortiOS, 1, kBrFeed, nullptr, nullptr, nullptr, 0,
     kLinkUpgradePath | kLinkFortiLink},
    // kFortiSwitch: гілки — як у FortiOS; гілок, яких для FortiSwitch у стрічці немає, — з docs.fortinet.com
    {"FortiSwitchOS", "fsw", "fsw", "recent_sw", "FortiSwitch", nullptr, {"FortiSwitch"}, "",
     "fsw_on", "ps_sw", "ps_recent_sw", "ps_sw_rseed", kProdFortiSwitch, 1, kBrFollowFos, cfg::kFswDocsUrl,
     "/document/fortiswitch/", nullptr, 0, kLinkFortiLink},
    // kFortiClient: чотири платформи; у CSAF і на FortiGuard — окремо (FortiClientWindows тощо)
    {"FortiClient", "fct", "fct", "recent_fc", "FortiClient", nullptr,
     {"FortiClientWindows", "FortiClientMac", "FortiClientLinux", "FortiClientEMS"}, "",
     "fct_on", "ps_fc", "ps_recent_fc", "ps_fc_rseed", kProdFctWindows, kFctPlatCount, kBrFctDocs, cfg::kFctDocsUrl,
     "/document/forticlient/", "/product/forticlient/", cfg::kFctDocsBranches, 0},
    // kFortiAuth
    {"FortiAuthenticator", "fac", "fac", "recent_fa", "FortiAuthenticator", nullptr,
     {"FortiAuthenticator"}, "", "fac_on", "ps_fa", "ps_recent_fa", "ps_fa_rseed", kProdFortiAuth, 1, kBrFeed,
     nullptr, nullptr, nullptr, 0, 0},
    // kFortiMgr: "FortiManager Cloud" — окремий хмарний сервіс
    {"FortiManager", "fmg", "fmg", "recent_fm", "FortiManager", kSkipCloud, {"FortiManager"},
     " (без FortiManager Cloud)", "fmg_on", "ps_fm", "ps_recent_fm", "ps_fm_rseed", kProdFortiMgr, 1, kBrFeed,
     nullptr, nullptr, nullptr, 0, kLinkFmgCompat},
    // kFortiNac: "FortiNAC-F" (7.x); старий "FortiNAC" (9.x) не відстежуємо. У стрічці — лише найновіша гілка
    {"FortiNAC-F", "nac", "nac", "recent_nc", "FortiNAC-F", nullptr, {"FortiNAC-F"}, "",
     "nac_on", "ps_nc", "ps_recent_nc", "ps_nc_rseed", kProdFortiNac, 1, kBrDocs, cfg::kNacDocsUrl,
     "/document/fortinac-f/", "/product/fortinac-f/", 0, 0},
    // kFortiWeb: не FortiWebManager; "FortiWeb Cloud" — хмарний сервіс
    {"FortiWeb", "fwb", "fwb", "recent_wb", "FortiWeb", kSkipCloud, {"FortiWeb"}, "",
     "fwb_on", "ps_wb", "ps_recent_wb", "ps_wb_rseed", kProdFortiWeb, 1, kBrFeed, nullptr, nullptr, nullptr, 0, 0},
    // kFortiAnalyzer
    {"FortiAnalyzer", "faz", "faz", "recent_az", "FortiAnalyzer", kSkipFaz, {"FortiAnalyzer"},
     " (без FortiAnalyzer Cloud і BigData)", "faz_on", "ps_az", "ps_recent_az", "ps_az_rseed", kProdFortiAnalyzer, 1,
     kBrFeed, nullptr, nullptr, nullptr, 0, kLinkFazCompat},
    // kFortiSiem: у стрічці — лише найновіша гілка
    {"FortiSIEM", "siem", "siem", "recent_sm", "FortiSIEM", kSkipSiem, {"FortiSIEM"}, "",
     "siem_on", "ps_sm", "ps_recent_sm", "ps_sm_rseed", kProdFortiSiem, 1, kBrDocs, cfg::kSiemDocsUrl,
     "/document/fortisiem/", "/product/fortisiem/", cfg::kSiemDocsBranches, 0},
    // kFortiPam
    {"FortiPAM", "pam", "pam", "recent_pm", "FortiPAM", kSkipCloud, {"FortiPAM"}, "",
     "pam_on", "ps_pm", "ps_recent_pm", "ps_pm_rseed", kProdFortiPam, 1, kBrFeed, nullptr, nullptr, nullptr, 0, 0},
    // kFortiSoar: на FortiGuard — «FortiSOAR on-premise» (просте «FortiSOAR» дає порожній список; PaaS — окремо)
    {"FortiSOAR", "soar", "soar", "recent_so", "FortiSOAR", kSkipSoar, {"FortiSOAR%20on-premise"},
     " (on-premise, без PaaS)", "soar_on", "ps_so", "ps_recent_so", "ps_so_rseed", kProdFortiSoar, 1, kBrFeed,
     nullptr, nullptr, nullptr, 0, 0},
};

// Записи стрічки. Порядок — enum FwProduct
const PlatformInfo kPlatforms[kProdCount] = {
    {"FortiOS ", "FortiOS", "", cfg::kRnUrlPrefix, cfg::kRnUrlSuffix, nullptr, 0, "FortiOS", "FortiOS", "fos_seed",
     nullptr, kFortiOS},
    // FortiSwitchOS 7.2 і старші — "/release-notes" замість "/fortiswitchos-release-notes"
    {"FortiSwitch ", "FortiSwitchOS", "", cfg::kRnFswUrlPrefix, cfg::kRnFswUrlSuffix, cfg::kRnFswUrlSuffixOld, 704,
     "FortiSwitch", "FortiSwitchOS", "fsw_seed", "fsw_dseed", kFortiSwitch},
    {"FortiClient ", "FortiClient Windows", "Windows", cfg::kRnFctUrlPrefix, "/windows-release-notes", nullptr, 0,
     "FortiClient", "FortiClient (Windows)", "fcw_seed", "fcw_dseed", kFortiClient},
    {"FortiClientMac ", "FortiClient macOS", "macOS", cfg::kRnFctUrlPrefix, "/macos-release-notes", nullptr, 0,
     "FortiClient", "FortiClient (Mac)", "fcm_seed", "fcm_dseed", kFortiClient},
    {"FortiClientLinux ", "FortiClient Linux", "Linux", cfg::kRnFctUrlPrefix, "/linux-release-notes", nullptr, 0,
     "FortiClient", "FortiClient (Linux)", "fcl_seed", "fcl_dseed", kFortiClient},
    {"FortiClientEMS ", "FortiClient EMS", "EMS", cfg::kRnFctUrlPrefix, "/ems-release-notes", nullptr, 0,
     "FortiClient", "FortiClient Enterprise Management Server (EMS)", "fce_seed", "fce_dseed", kFortiClient},
    {"FortiAuthenticator ", "FortiAuthenticator", "", cfg::kRnFacUrlPrefix, "/release-notes", nullptr, 0,
     "FortiAuthenticator", "FortiAuthenticator", "fac_seed", nullptr, kFortiAuth},
    {"FortiManager ", "FortiManager", "", cfg::kRnFmgUrlPrefix, "/release-notes", nullptr, 0, "FortiManager",
     "FortiManager", "fmg_seed", nullptr, kFortiMgr},
    {"FortiNAC-F ", "FortiNAC-F", "", cfg::kRnNacUrlPrefix, "/release-notes", nullptr, 0, "FortiNAC-F", "FortiNAC-F",
     "nac_seed", "nac_dseed", kFortiNac},
    // "FortiWeb " — не FortiWebManager
    {"FortiWeb ", "FortiWeb", "", cfg::kRnFwbUrlPrefix, "/release-notes", nullptr, 0, "FortiWeb", "FortiWeb",
     "fwb_seed", nullptr, kFortiWeb},
    // "FortiAnalyzer " — не FortiAnalyzer-BigData
    {"FortiAnalyzer ", "FortiAnalyzer", "", cfg::kRnFazUrlPrefix, "/release-notes", nullptr, 0, "FortiAnalyzer",
     "FortiAnalyzer", "faz_seed", nullptr, kFortiAnalyzer},
    // "FortiSIEM " — не FortiSIEMWindowsAgent
    {"FortiSIEM ", "FortiSIEM", "", cfg::kRnSiemUrlPrefix, "/release-notes", nullptr, 0, "FortiSIEM", "FortiSIEM",
     "siem_seed", "siem_dseed", kFortiSiem},
    {"FortiPAM ", "FortiPAM", "", cfg::kRnPamUrlPrefix, "/release-notes", nullptr, 0, "FortiPAM", "FortiPAM",
     "pam_seed", nullptr, kFortiPam},
    {"FortiSOAR ", "FortiSOAR", "", cfg::kRnSoarUrlPrefix, "/release-notes", nullptr, 0, "FortiSOAR", "FortiSOAR",
     "soar_seed", nullptr, kFortiSoar},
};

const uint8_t kProductOrder[kProductCount] = {kFortiOS,       kFortiSwitch, kFortiClient, kFortiAuth,
                                              kFortiNac,      kFortiWeb,    kFortiMgr,    kFortiAnalyzer,
                                              kFortiSiem,     kFortiPam,    kFortiSoar};

// Таблиці узгоджені: платформи кожного продукту вказують на нього (перевіряється під час запуску)
bool products_valid()
{
    for (int g = 0; g < kProductCount; g++) {
        for (int i = 0; i < kProducts[g].nplat; i++) {
            if (kPlatforms[kProducts[g].first + i].group != g) {
                return false;
            }
        }
    }
    return true;
}

uint16_t product_platforms_mask(int p)
{
    if (p < 0 || p >= kProductCount) {
        return 0;
    }
    return static_cast<uint16_t>(((1u << kProducts[p].nplat) - 1) << kProducts[p].first);
}

bool product_name_is(const char *s, const char *name)
{
    const size_t l = strlen(name);
    if (strncmp(s, name, l) != 0) {
        return false;
    }
    const char c = s[l];
    return c == '\0' || c == ' ' || c == '/' || c == '-';
}

int product_of_csaf_name(const char *s, uint8_t *plat)
{
    if (plat) {
        *plat = 0;
    }
    for (int p = 0; p < kProductCount; p++) {
        const ProductInfo &pi = kProducts[p];
        if (pi.nplat > 1) {
            // Платформи окремо ("FortiClientMac"), просто "FortiClient" — усі платформи
            for (int i = 0; i < pi.nplat; i++) {
                if (pi.fgd[i] && product_name_is(s, pi.fgd[i])) {
                    if (plat) {
                        *plat = static_cast<uint8_t>(1u << i);
                    }
                    return p;
                }
            }
        }
        if (!product_name_is(s, pi.csaf)) {
            continue;
        }
        bool skip = false;
        const size_t l = strlen(pi.csaf);
        for (const char *const *k = pi.csaf_skip; k && *k && !skip; k++) {
            skip = strncmp(s + l, *k, strlen(*k)) == 0;
        }
        if (skip) {
            continue;
        }
        if (plat && pi.nplat > 1) {
            *plat = kFctPlatAll;
        }
        return p;
    }
    return -1;
}

// Назва без пробілів і дефісів, малими літерами
static bool squeeze(const char *s, size_t len, char *out, size_t size)
{
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '-' || isspace(c)) {
            continue;
        }
        if (n + 1 >= size) {
            return false;
        }
        out[n++] = static_cast<char>(tolower(c));
    }
    out[n] = '\0';
    return n > 0;
}

static bool same_name(const char *squeezed, const char *name)
{
    char t[48];
    return squeeze(name, strlen(name), t, sizeof(t)) && !strcmp(squeezed, t);
}

bool product_version_parse(const char *text, int *prod, uint8_t *plat, char *ver, size_t size)
{
    size_t len = strlen(text);
    while (len && isspace(static_cast<unsigned char>(text[len - 1]))) {
        len--;
    }
    // Версія — останнє слово: [v]X.Y.Z
    size_t vs = len;
    while (vs && !isspace(static_cast<unsigned char>(text[vs - 1]))) {
        vs--;
    }
    char tok[16];
    if (!vs || len - vs >= sizeof(tok)) {
        return false;
    }
    memcpy(tok, text + vs, len - vs);
    tok[len - vs] = '\0';
    const char *t = tok + (tok[0] == 'v' || tok[0] == 'V');
    int num[3] = {};
    for (int i = 0; i < 3; i++) {
        int digits = 0;
        for (; *t >= '0' && *t <= '9'; t++) {
            num[i] = num[i] * 10 + (*t - '0');
            if (++digits > 4) {
                return false;
            }
        }
        if (!digits || *t != (i < 2 ? '.' : '\0')) {
            return false;
        }
        t++;
    }
    char name[48];
    if (!squeeze(text, vs, name, sizeof(name))) {
        return false;
    }
    int p = -1;
    *plat = 0;
    for (int i = 0; i < kProductCount && p < 0; i++) {
        if (same_name(name, kProducts[i].name)) {
            p = i;
        }
        for (int k = 0; kProducts[i].nplat > 1 && k < kProducts[i].nplat && p < 0; k++) {
            if (same_name(name, kProducts[i].fgd[k]) || same_name(name, kPlatforms[kProducts[i].first + k].name)) {
                p = i;
                *plat = static_cast<uint8_t>(1u << k);
            }
        }
    }
    if (p < 0) {
        // Як продукти називають у розмові. FortiNAC 9.x — інший продукт: «вразливостей немає» було б неправдою
        if (same_name(name, "FortiGate")) {
            p = kFortiOS;
        } else if (same_name(name, "FortiSwitch")) {
            p = kFortiSwitch;
        } else if (same_name(name, "FortiNAC") && num[0] == 7) {
            p = kFortiNac;
        } else {
            return false;
        }
    }
    *prod = p;
    snprintf(ver, size, "%d.%d.%d", num[0], num[1], num[2]);
    return true;
}

uint16_t products_load_notify(const char *key, bool psirt)
{
    uint32_t v = 0;
    if (storage_get_u32(key, &v) == ESP_OK) {
        return static_cast<uint16_t>(v & kAllProducts);
    }
    // Перший запуск цієї версії: колишні окремі прапорці продуктів (немає — увімкнено) → одна маска
    uint16_t m = 0;
    for (int p = 0; p < kProductCount; p++) {
        const char *old = psirt ? kProducts[p].nvs_ps_on : kProducts[p].nvs_fw_on;
        if (storage_get_u32(old, &v) != ESP_OK || v) {
            m |= product_bit(p);
        }
    }
    if (storage_set_u32(key, m) == ESP_OK) {
        for (int p = 0; p < kProductCount; p++) {
            storage_erase(psirt ? kProducts[p].nvs_ps_on : kProducts[p].nvs_fw_on);
            if (!psirt) {
                char br[16];   // колишні фільтри гілок ("fos_br", "fsw_br", …)
                snprintf(br, sizeof(br), "%s_br", kProducts[p].web);
                storage_erase(br);
            }
        }
        ESP_LOGI("products", "Налаштування %s перенесено в маску 0x%03x", psirt ? "вразливостей" : "релізів", m);
    }
    return m;
}
