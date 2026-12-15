#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Initialize OV2640 camera using locked GOOUUU + 套 2A pinout.
 */
esp_err_t camera_ctrl_init(void);

/**
 * @brief Deinitialize, pulse the camera reset pin, and reinitialize the sensor.
 */
esp_err_t camera_ctrl_hard_reset(void);

/**
 * @brief Apply a live camera tuning preset.
 *
 * @param[in] preset Preset index from 0 to 3
 */
esp_err_t camera_ctrl_apply_preset(int preset);

/**
 * @brief Enable or disable hardware 180-degree image flip (vflip + hmirror) and persist to NVS.
 */
esp_err_t camera_ctrl_set_flip180(bool enable);

/**
 * @brief Return whether hardware 180-degree image flip is currently enabled.
 */
bool camera_ctrl_get_flip180(void);

/**
 * @brief Capture one YUV422 frame and convert it to JPEG.
 *
 * The returned buffer is allocated with malloc() and must be freed by the caller.
 * Camera access is serialized with an internal FreeRTOS mutex.
 *
 * @param[out] out_buf JPEG buffer
 * @param[out] out_len JPEG length
 * @param[in] quality JPEG quality (1-100)
 */
esp_err_t camera_ctrl_capture_jpeg(uint8_t **out_buf, size_t *out_len, int quality);

/**
 * @brief Capture one YUV422 frame and convert it to RGB888.
 *
 * The caller owns rgb888_buf. It must provide at least width * height * 3
 * bytes for the configured QVGA frame size.
 *
 * @param[out] rgb888_buf RGB888 destination buffer
 * @param[out] out_w Captured frame width
 * @param[out] out_h Captured frame height
 */
esp_err_t camera_ctrl_capture_rgb888(uint8_t *rgb888_buf, int *out_w, int *out_h);

/**
 * @brief Capture one JPEG frame and emit base64 over UART for host verification.
 */
esp_err_t camera_ctrl_capture_and_dump_once(void);

#ifdef __cplusplus
}
#endif
