#pragma once

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Initialize LEDC PWM (50 Hz, 12-bit) for the MG996R servo and move to standby angle.
 */
esp_err_t servo_ctrl_init(void);

/**
 * @brief Set the servo target angle (clamped to 0..CONFIG_SMARTLOCK_SERVO_MAX_ANGLE degrees).
 */
esp_err_t servo_ctrl_set_angle(int angle);

/**
 * @brief Execute one door-unlock stroke: press angle -> hold -> standby angle.
 */
void servo_ctrl_trigger_unlock(void);

#ifdef __cplusplus
}
#endif
