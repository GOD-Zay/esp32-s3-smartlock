#pragma once

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Initialize face verification hook (BOOT button simulation in Phase 1 desktop mode,
 *        or ESP-WHO recognition callback once ESP32-S3-N16R8-CAM arrives).
 */
esp_err_t face_hook_init(void);

/**
 * @brief Poll / query whether a face verification event is currently latched.
 */
bool face_hook_is_verified(void);

/**
 * @brief Manually set face verification status (for ESP-WHO callback integration).
 */
void face_hook_set_verified(bool verified);

/**
 * @brief Clear latched face verification flag after unlock or timeout.
 */
void face_hook_clear(void);

#ifdef __cplusplus
}
#endif
