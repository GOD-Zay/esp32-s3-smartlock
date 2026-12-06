#pragma once

#include <stdbool.h>
#include <stddef.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WEB_AUTH_TOKEN_HEX_LEN 32
#define WEB_AUTH_TOKEN_SIZE    (WEB_AUTH_TOKEN_HEX_LEN + 1)

/**
 * @brief Load the active web password and initialize authentication state.
 */
esp_err_t web_auth_init(void);

/**
 * @brief Verify credentials, apply login rate limiting, and create a session.
 *
 * @param out_lockout_sec Receives the remaining lockout time when throttled.
 */
bool web_auth_verify_login(const char *user, const char *pass,
                           char *out_token, size_t token_cap,
                           int *out_lockout_sec);

/**
 * @brief Check and refresh a session from a Cookie request header.
 */
bool web_auth_check_cookie(const char *cookie_header);

/**
 * @brief Invalidate the session identified by a Cookie request header.
 */
void web_auth_logout(const char *cookie_header);

/**
 * @brief Change the persisted password after verifying the current password.
 */
esp_err_t web_auth_change_password(const char *old_pass, const char *new_pass);

/**
 * @brief Erase the persisted password and restore the build default.
 *
 * This recovery operation is intended for the local USB command channel only.
 */
esp_err_t web_auth_reset_password_default(void);

/**
 * @brief Overwrite the persisted password without the current password.
 *
 * This recovery operation is intended for the local USB command channel only.
 */
esp_err_t web_auth_force_set_password(const char *new_pass);

#ifdef __cplusplus
}
#endif
