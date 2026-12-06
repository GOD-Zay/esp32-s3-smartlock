#include "web_auth.h"

#include <stdint.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "sdkconfig.h"

static const char *TAG = "web_auth";

#define WEB_AUTH_NAMESPACE       "web_auth"
#define WEB_AUTH_PASSWORD_KEY    "pwd"
#define WEB_AUTH_PASSWORD_MAX    63
#define WEB_AUTH_PASSWORD_MIN    6
#define WEB_AUTH_MAX_FAILURES    5
#define WEB_AUTH_LOCKOUT_SEC     30
#define WEB_AUTH_SESSION_TTL_SEC (30 * 60)
#define WEB_AUTH_MAX_SESSIONS    2

typedef struct {
    bool active;
    char token[WEB_AUTH_TOKEN_SIZE];
    int64_t last_active_sec;
} web_auth_session_t;

static SemaphoreHandle_t s_mutex;
static bool s_initialized;
static char s_password[WEB_AUTH_PASSWORD_MAX + 1];
static web_auth_session_t s_sessions[WEB_AUTH_MAX_SESSIONS];
static unsigned s_failure_count;
static int64_t s_lockout_until_sec;

static int64_t monotonic_seconds(void)
{
    return esp_timer_get_time() / 1000000LL;
}

static bool take_mutex(void)
{
    return s_mutex != NULL && xSemaphoreTake(s_mutex, portMAX_DELAY) == pdTRUE;
}

static bool constant_time_string_equal(const char *left, const char *right)
{
    size_t left_len = left != NULL ? strlen(left) : 0;
    size_t right_len = right != NULL ? strlen(right) : 0;
    uint32_t difference = (uint32_t)left_len ^ (uint32_t)right_len;

    for (size_t i = 0; i < WEB_AUTH_PASSWORD_MAX; i++) {
        unsigned char left_ch = i < left_len ? (unsigned char)left[i] : 0;
        unsigned char right_ch = i < right_len ? (unsigned char)right[i] : 0;
        difference |= (uint32_t)(left_ch ^ right_ch);
    }

    return difference == 0;
}

static esp_err_t default_password(char out[WEB_AUTH_PASSWORD_MAX + 1])
{
    static const char fallback[] = CONFIG_SMARTLOCK_WEB_ADMIN_PASSWORD;
    size_t len = strlen(fallback);
    if (len > WEB_AUTH_PASSWORD_MAX) {
        return ESP_ERR_INVALID_SIZE;
    }

    memcpy(out, fallback, len + 1);
    return ESP_OK;
}

static esp_err_t load_nvs_password(void)
{
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(WEB_AUTH_NAMESPACE, NVS_READONLY, &nvs);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_ERR_NVS_NOT_FOUND;
    }
    if (err != ESP_OK) {
        return err;
    }

    char loaded[WEB_AUTH_PASSWORD_MAX + 1] = {0};
    size_t length = sizeof(loaded);
    err = nvs_get_str(nvs, WEB_AUTH_PASSWORD_KEY, loaded, &length);
    nvs_close(nvs);

    if (err == ESP_OK) {
        if (length == 0 || length > WEB_AUTH_PASSWORD_MAX + 1) {
            return ESP_ERR_INVALID_SIZE;
        }
        memcpy(s_password, loaded, length);
    }
    return err;
}

static esp_err_t persist_nvs_password(const char *password)
{
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(WEB_AUTH_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return err;
    }

    err = nvs_set_str(nvs, WEB_AUTH_PASSWORD_KEY, password);
    if (err == ESP_OK) {
        err = nvs_commit(nvs);
    }
    nvs_close(nvs);
    return err;
}

static esp_err_t erase_nvs_password(void)
{
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(WEB_AUTH_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return err;
    }

    err = nvs_erase_key(nvs, WEB_AUTH_PASSWORD_KEY);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_OK;
    }
    if (err == ESP_OK) {
        err = nvs_commit(nvs);
    }
    nvs_close(nvs);
    return err;
}

static void invalidate_sessions_locked(void)
{
    memset(s_sessions, 0, sizeof(s_sessions));
}

static bool session_is_valid(const web_auth_session_t *session, int64_t now_sec)
{
    return session->active &&
           now_sec >= session->last_active_sec &&
           now_sec - session->last_active_sec < WEB_AUTH_SESSION_TTL_SEC;
}

static void generate_token(char token[WEB_AUTH_TOKEN_SIZE])
{
    static const char hex[] = "0123456789abcdef";
    uint8_t random_bytes[WEB_AUTH_TOKEN_HEX_LEN / 2];

    esp_fill_random(random_bytes, sizeof(random_bytes));
    for (size_t i = 0; i < sizeof(random_bytes); i++) {
        token[i * 2] = hex[random_bytes[i] >> 4];
        token[i * 2 + 1] = hex[random_bytes[i] & 0x0f];
    }
    token[WEB_AUTH_TOKEN_HEX_LEN] = '\0';
}

static bool extract_cookie_token(const char *cookie_header,
                                 char token[WEB_AUTH_TOKEN_SIZE])
{
    static const char cookie_name[] = "sl_sid";
    const char *cursor = cookie_header;

    if (cookie_header == NULL) {
        return false;
    }

    while (*cursor != '\0') {
        while (*cursor == ' ' || *cursor == '\t' || *cursor == ';') {
            cursor++;
        }

        const char *name_start = cursor;
        while (*cursor != '\0' && *cursor != '=' && *cursor != ';') {
            cursor++;
        }
        size_t name_len = (size_t)(cursor - name_start);
        if (*cursor != '=') {
            while (*cursor != '\0' && *cursor != ';') {
                cursor++;
            }
            continue;
        }

        cursor++;
        const char *value_start = cursor;
        while (*cursor != '\0' && *cursor != ';') {
            cursor++;
        }
        const char *value_end = cursor;
        while (value_end > value_start &&
               (value_end[-1] == ' ' || value_end[-1] == '\t')) {
            value_end--;
        }

        if (name_len == sizeof(cookie_name) - 1 &&
            memcmp(name_start, cookie_name, name_len) == 0) {
            size_t value_len = (size_t)(value_end - value_start);
            if (value_len != WEB_AUTH_TOKEN_HEX_LEN) {
                return false;
            }
            for (size_t i = 0; i < value_len; i++) {
                char ch = value_start[i];
                if (!((ch >= '0' && ch <= '9') ||
                      (ch >= 'a' && ch <= 'f') ||
                      (ch >= 'A' && ch <= 'F'))) {
                    return false;
                }
                token[i] = ch;
            }
            token[WEB_AUTH_TOKEN_HEX_LEN] = '\0';
            return true;
        }
    }

    return false;
}

esp_err_t web_auth_init(void)
{
    if (s_initialized) {
        return ESP_OK;
    }
    if (s_mutex == NULL) {
        s_mutex = xSemaphoreCreateMutex();
        if (s_mutex == NULL) {
            return ESP_ERR_NO_MEM;
        }
    }
    if (!take_mutex()) {
        return ESP_ERR_TIMEOUT;
    }

    esp_err_t err = default_password(s_password);
    if (err == ESP_OK) {
        esp_err_t load_err = load_nvs_password();
        if (load_err == ESP_OK) {
            ESP_LOGI(TAG, "Loaded web admin password from NVS");
        } else if (load_err == ESP_ERR_NVS_NOT_FOUND) {
            ESP_LOGI(TAG, "No saved web password; using build default");
        } else {
            ESP_LOGW(TAG, "Failed to load saved web password (%s); using build default",
                     esp_err_to_name(load_err));
        }
    }

    invalidate_sessions_locked();
    s_failure_count = 0;
    s_lockout_until_sec = 0;
    s_initialized = err == ESP_OK;
    xSemaphoreGive(s_mutex);
    return err;
}

bool web_auth_verify_login(const char *user, const char *pass,
                           char *out_token, size_t token_cap,
                           int *out_lockout_sec)
{
    if (out_lockout_sec != NULL) {
        *out_lockout_sec = 0;
    }
    if (!s_initialized || user == NULL || pass == NULL ||
        out_token == NULL || token_cap < WEB_AUTH_TOKEN_SIZE) {
        return false;
    }
    if (!take_mutex()) {
        return false;
    }

    int64_t now_sec = monotonic_seconds();
    if (s_lockout_until_sec > now_sec) {
        int remaining = (int)(s_lockout_until_sec - now_sec);
        if (out_lockout_sec != NULL) {
            *out_lockout_sec = remaining > 0 ? remaining : 1;
        }
        xSemaphoreGive(s_mutex);
        return false;
    }
    if (s_lockout_until_sec != 0) {
        s_lockout_until_sec = 0;
        s_failure_count = 0;
    }

    bool user_ok = constant_time_string_equal(user, CONFIG_SMARTLOCK_WEB_ADMIN_USER);
    bool password_ok = constant_time_string_equal(pass, s_password);
    if (!user_ok || !password_ok) {
        s_failure_count++;
        if (s_failure_count >= WEB_AUTH_MAX_FAILURES) {
            s_failure_count = 0;
            s_lockout_until_sec = now_sec + WEB_AUTH_LOCKOUT_SEC;
            if (out_lockout_sec != NULL) {
                *out_lockout_sec = WEB_AUTH_LOCKOUT_SEC;
            }
        }
        xSemaphoreGive(s_mutex);
        return false;
    }

    s_failure_count = 0;
    s_lockout_until_sec = 0;

    char token[WEB_AUTH_TOKEN_SIZE];
    bool collision;
    do {
        collision = false;
        generate_token(token);
        for (size_t i = 0; i < WEB_AUTH_MAX_SESSIONS; i++) {
            if (session_is_valid(&s_sessions[i], now_sec) &&
                constant_time_string_equal(token, s_sessions[i].token)) {
                collision = true;
                break;
            }
        }
    } while (collision);

    int selected = -1;
    for (size_t i = 0; i < WEB_AUTH_MAX_SESSIONS; i++) {
        if (!session_is_valid(&s_sessions[i], now_sec)) {
            selected = (int)i;
            break;
        }
    }
    if (selected < 0) {
        selected = 0;
        for (size_t i = 1; i < WEB_AUTH_MAX_SESSIONS; i++) {
            if (s_sessions[i].last_active_sec < s_sessions[selected].last_active_sec) {
                selected = (int)i;
            }
        }
    }

    s_sessions[selected].active = true;
    memcpy(s_sessions[selected].token, token, sizeof(token));
    s_sessions[selected].last_active_sec = now_sec;
    memcpy(out_token, token, sizeof(token));

    xSemaphoreGive(s_mutex);
    return true;
}

bool web_auth_check_cookie(const char *cookie_header)
{
    char token[WEB_AUTH_TOKEN_SIZE];
    if (!extract_cookie_token(cookie_header, token) || !take_mutex()) {
        return false;
    }

    int64_t now_sec = monotonic_seconds();
    for (size_t i = 0; i < WEB_AUTH_MAX_SESSIONS; i++) {
        if (session_is_valid(&s_sessions[i], now_sec) &&
            constant_time_string_equal(token, s_sessions[i].token)) {
            s_sessions[i].last_active_sec = now_sec;
            xSemaphoreGive(s_mutex);
            return true;
        }
    }

    xSemaphoreGive(s_mutex);
    return false;
}

void web_auth_logout(const char *cookie_header)
{
    char token[WEB_AUTH_TOKEN_SIZE];
    if (!extract_cookie_token(cookie_header, token) || !take_mutex()) {
        return;
    }

    for (size_t i = 0; i < WEB_AUTH_MAX_SESSIONS; i++) {
        if (s_sessions[i].active &&
            constant_time_string_equal(token, s_sessions[i].token)) {
            memset(&s_sessions[i], 0, sizeof(s_sessions[i]));
            break;
        }
    }
    xSemaphoreGive(s_mutex);
}

esp_err_t web_auth_change_password(const char *old_pass, const char *new_pass)
{
    if (old_pass == NULL || new_pass == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    size_t new_len = strlen(new_pass);
    if (new_len < WEB_AUTH_PASSWORD_MIN || new_len > WEB_AUTH_PASSWORD_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!take_mutex()) {
        return ESP_ERR_TIMEOUT;
    }

    esp_err_t err = ESP_ERR_INVALID_ARG;
    if (constant_time_string_equal(old_pass, s_password)) {
        err = persist_nvs_password(new_pass);
        if (err == ESP_OK) {
            memset(s_password, 0, sizeof(s_password));
            memcpy(s_password, new_pass, new_len + 1);
            invalidate_sessions_locked();
            s_failure_count = 0;
            s_lockout_until_sec = 0;
        }
    }

    xSemaphoreGive(s_mutex);
    return err;
}

esp_err_t web_auth_reset_password_default(void)
{
    char default_pwd[WEB_AUTH_PASSWORD_MAX + 1];
    esp_err_t err = default_password(default_pwd);
    if (err != ESP_OK || !take_mutex()) {
        return err != ESP_OK ? err : ESP_ERR_TIMEOUT;
    }

    err = erase_nvs_password();
    if (err == ESP_OK) {
        memset(s_password, 0, sizeof(s_password));
        memcpy(s_password, default_pwd, strlen(default_pwd) + 1);
        invalidate_sessions_locked();
        s_failure_count = 0;
        s_lockout_until_sec = 0;
    }

    xSemaphoreGive(s_mutex);
    return err;
}

esp_err_t web_auth_force_set_password(const char *new_pass)
{
    if (new_pass == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    size_t new_len = strlen(new_pass);
    if (new_len < WEB_AUTH_PASSWORD_MIN || new_len > WEB_AUTH_PASSWORD_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!take_mutex()) {
        return ESP_ERR_TIMEOUT;
    }

    esp_err_t err = persist_nvs_password(new_pass);
    if (err == ESP_OK) {
        memset(s_password, 0, sizeof(s_password));
        memcpy(s_password, new_pass, new_len + 1);
        invalidate_sessions_locked();
        s_failure_count = 0;
        s_lockout_until_sec = 0;
    }

    xSemaphoreGive(s_mutex);
    return err;
}
