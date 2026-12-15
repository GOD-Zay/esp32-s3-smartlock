#pragma once

#include <stdbool.h>
#include <stddef.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Start the SmartLock SoftAP and camera preview HTTP server.
 */
esp_err_t web_preview_start(void);

/**
 * @brief Check whether at least one station is connected to the SmartLock SoftAP.
 */
bool web_preview_has_client(void);

/**
 * @brief Return whether the Wi-Fi station interface currently has an IPv4 lease.
 */
bool web_preview_is_sta_connected(void);

/**
 * @brief Copy the currently configured station SSID.
 */
void web_preview_get_sta_ssid(char *out, size_t cap);

/**
 * @brief Persist and activate new Wi-Fi station credentials.
 */
esp_err_t web_preview_set_sta_credentials(const char *ssid, const char *password);

#ifdef __cplusplus
}
#endif
