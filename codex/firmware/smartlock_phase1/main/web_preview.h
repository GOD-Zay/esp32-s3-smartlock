#pragma once

#include <stdbool.h>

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

#ifdef __cplusplus
}
#endif
