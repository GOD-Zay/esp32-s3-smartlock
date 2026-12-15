#pragma once

#include <stdbool.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Start the SmartLock cloud WebSocket client when configured.
 */
esp_err_t cloud_client_start(void);

/**
 * @brief Return true while the cloud client is actively streaming JPEG frames.
 */
bool cloud_client_is_streaming(void);

#ifdef __cplusplus
}
#endif
