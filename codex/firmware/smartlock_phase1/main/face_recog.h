#pragma once

#include <stddef.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Initialize local face detection, recognition, persistence, and task.
 */
esp_err_t face_recog_init(void);

/**
 * @brief Capture and enroll the largest face in the current camera frame.
 *
 * @param[out] msg_buf UTF-8 status message buffer
 * @param[in] msg_len Size of msg_buf
 */
esp_err_t face_recog_enroll_once(char *msg_buf, size_t msg_len);

/**
 * @brief Delete every enrolled face from persistent storage.
 */
esp_err_t face_recog_clear_all(void);

/**
 * @brief Return the number of enrolled face features.
 */
int face_recog_enrolled_count(void);

#ifdef __cplusplus
}
#endif
