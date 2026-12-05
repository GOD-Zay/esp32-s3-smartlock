#pragma once

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Start the SmartLock SoftAP and camera preview HTTP server.
 */
esp_err_t web_preview_start(void);

#ifdef __cplusplus
}
#endif
