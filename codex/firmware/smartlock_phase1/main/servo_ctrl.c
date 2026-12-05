#include "servo_ctrl.h"

#include "driver/ledc.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

static const char *TAG = "servo_ctrl";

#define SERVO_LEDC_MODE      LEDC_LOW_SPEED_MODE
#define SERVO_LEDC_TIMER     LEDC_TIMER_0
#define SERVO_LEDC_CHANNEL   LEDC_CHANNEL_0
#define SERVO_LEDC_RES       LEDC_TIMER_12_BIT
#define SERVO_LEDC_FREQ_HZ   50
#define SERVO_PERIOD_US      20000
#define SERVO_MIN_PULSE_US   500
#define SERVO_MAX_PULSE_US   2500

static uint32_t angle_to_duty(int angle)
{
    int max_angle = CONFIG_SMARTLOCK_SERVO_MAX_ANGLE;
    if (angle < 0) {
        angle = 0;
    } else if (angle > max_angle) {
        angle = max_angle;
    }

    uint32_t pulse_us = SERVO_MIN_PULSE_US +
                        ((SERVO_MAX_PULSE_US - SERVO_MIN_PULSE_US) * (uint32_t)angle) / (uint32_t)max_angle;
    uint32_t max_duty = (1U << 12) - 1U;
    return (pulse_us * max_duty) / SERVO_PERIOD_US;
}

esp_err_t servo_ctrl_init(void)
{
    ledc_timer_config_t timer_cfg = {
        .speed_mode = SERVO_LEDC_MODE,
        .duty_resolution = SERVO_LEDC_RES,
        .timer_num = SERVO_LEDC_TIMER,
        .freq_hz = SERVO_LEDC_FREQ_HZ,
        .clk_cfg = LEDC_AUTO_CLK,
    };
    esp_err_t err = ledc_timer_config(&timer_cfg);
    if (err != ESP_OK) {
        return err;
    }

    ledc_channel_config_t ch_cfg = {
        .gpio_num = CONFIG_SMARTLOCK_SERVO_GPIO,
        .speed_mode = SERVO_LEDC_MODE,
        .channel = SERVO_LEDC_CHANNEL,
        .intr_type = LEDC_INTR_DISABLE,
        .timer_sel = SERVO_LEDC_TIMER,
        .duty = angle_to_duty(CONFIG_SMARTLOCK_SERVO_STANDBY_ANGLE),
        .hpoint = 0,
    };
    err = ledc_channel_config(&ch_cfg);
    if (err != ESP_OK) {
        return err;
    }

    ESP_LOGI(TAG, "Servo initialized on GPIO%d (max=%d deg, standby=%d deg, unlock=%d deg)",
             CONFIG_SMARTLOCK_SERVO_GPIO,
             CONFIG_SMARTLOCK_SERVO_MAX_ANGLE,
             CONFIG_SMARTLOCK_SERVO_STANDBY_ANGLE,
             CONFIG_SMARTLOCK_SERVO_PRESS_ANGLE);
    return ESP_OK;
}

esp_err_t servo_ctrl_set_angle(int angle)
{
    uint32_t duty = angle_to_duty(angle);
    esp_err_t err = ledc_set_duty(SERVO_LEDC_MODE, SERVO_LEDC_CHANNEL, duty);
    if (err != ESP_OK) {
        return err;
    }
    return ledc_update_duty(SERVO_LEDC_MODE, SERVO_LEDC_CHANNEL);
}

void servo_ctrl_trigger_unlock(void)
{
    ESP_LOGI(TAG, "UNLOCK ACTION: pressing handle (%d deg) for %d ms",
             CONFIG_SMARTLOCK_SERVO_PRESS_ANGLE,
             CONFIG_SMARTLOCK_SERVO_HOLD_MS);
    ESP_ERROR_CHECK(servo_ctrl_set_angle(CONFIG_SMARTLOCK_SERVO_PRESS_ANGLE));
    vTaskDelay(pdMS_TO_TICKS(CONFIG_SMARTLOCK_SERVO_HOLD_MS));

    ESP_LOGI(TAG, "UNLOCK ACTION: returning to standby (%d deg)",
             CONFIG_SMARTLOCK_SERVO_STANDBY_ANGLE);
    ESP_ERROR_CHECK(servo_ctrl_set_angle(CONFIG_SMARTLOCK_SERVO_STANDBY_ANGLE));
}
