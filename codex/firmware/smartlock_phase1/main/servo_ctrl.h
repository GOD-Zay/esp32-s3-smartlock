#pragma once

#include <stdbool.h>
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
 * @brief Persist the door-unlock press angle (clamped to 60..CONFIG_SMARTLOCK_SERVO_MAX_ANGLE).
 */
esp_err_t servo_ctrl_set_press_angle(int angle_deg);

/**
 * @brief Get the persisted door-unlock press angle.
 */
int servo_ctrl_get_press_angle(void);

/**
 * @brief Execute one door-unlock stroke: press angle -> hold -> standby angle.
 */
void servo_ctrl_trigger_unlock(void);

/**
 * @brief Queue one non-blocking door-unlock request for the control task.
 */
void servo_ctrl_request_unlock(void);

/**
 * @brief Atomically consume a queued door-unlock request.
 */
bool servo_ctrl_consume_unlock_request(void);

#ifdef __cplusplus
}
#endif
