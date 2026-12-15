#include "servo_ctrl.h"

#include <stdint.h>

#include "driver/ledc.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/task.h"
#include "nvs.h"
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
#define SERVO_PRESS_MIN_ANGLE 30
#define SERVO_NVS_NAMESPACE   "servo_cfg"
#define SERVO_NVS_PRESS_KEY   "press_deg"

static int32_t s_press_angle = CONFIG_SMARTLOCK_SERVO_PRESS_ANGLE;
static portMUX_TYPE s_unlock_request_lock = portMUX_INITIALIZER_UNLOCKED;
static bool s_unlock_requested;

static int clamp_press_angle(int angle)
{
    if (angle < SERVO_PRESS_MIN_ANGLE) {
        return SERVO_PRESS_MIN_ANGLE;
    }
    if (angle > CONFIG_SMARTLOCK_SERVO_MAX_ANGLE) {
        return CONFIG_SMARTLOCK_SERVO_MAX_ANGLE;
    }
    return angle;
}

static void load_press_angle(void)
{
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(SERVO_NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to open servo NVS namespace: %s", esp_err_to_name(err));
        return;
    }

    int32_t saved_angle = CONFIG_SMARTLOCK_SERVO_PRESS_ANGLE;
    err = nvs_get_i32(nvs, SERVO_NVS_PRESS_KEY, &saved_angle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        saved_angle = CONFIG_SMARTLOCK_SERVO_PRESS_ANGLE;
        err = nvs_set_i32(nvs, SERVO_NVS_PRESS_KEY, saved_angle);
        if (err == ESP_OK) {
            err = nvs_commit(nvs);
        }
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Failed to save default press angle: %s", esp_err_to_name(err));
        }
    } else if (err == ESP_OK) {
        int clamped_angle = clamp_press_angle((int)saved_angle);
        if (clamped_angle != saved_angle) {
            saved_angle = clamped_angle;
            err = nvs_set_i32(nvs, SERVO_NVS_PRESS_KEY, saved_angle);
            if (err == ESP_OK) {
                err = nvs_commit(nvs);
            }
            if (err != ESP_OK) {
                ESP_LOGW(TAG, "Failed to save clamped press angle: %s", esp_err_to_name(err));
            }
        }
    } else {
        ESP_LOGW(TAG, "Failed to load press angle: %s", esp_err_to_name(err));
    }

    s_press_angle = clamp_press_angle((int)saved_angle);
    nvs_close(nvs);
}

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

static esp_err_t servo_ctrl_release(void)
{
    esp_err_t err = ledc_set_duty(SERVO_LEDC_MODE, SERVO_LEDC_CHANNEL, 0);
    if (err != ESP_OK) {
        return err;
    }
    return ledc_update_duty(SERVO_LEDC_MODE, SERVO_LEDC_CHANNEL);
}

esp_err_t servo_ctrl_init(void)
{
    load_press_angle();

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
        .duty = 0,
        .hpoint = 0,
    };
    err = ledc_channel_config(&ch_cfg);
    if (err != ESP_OK) {
        return err;
    }

    ESP_LOGI(TAG, "Servo initialized on GPIO%d (idle PWM released; max=%d deg, standby=%d deg, unlock=%d deg)",
             CONFIG_SMARTLOCK_SERVO_GPIO,
             CONFIG_SMARTLOCK_SERVO_MAX_ANGLE,
             CONFIG_SMARTLOCK_SERVO_STANDBY_ANGLE,
             (int)s_press_angle);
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

esp_err_t servo_ctrl_set_press_angle(int angle_deg)
{
    int angle = clamp_press_angle(angle_deg);
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(SERVO_NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return err;
    }

    err = nvs_set_i32(nvs, SERVO_NVS_PRESS_KEY, angle);
    if (err == ESP_OK) {
        err = nvs_commit(nvs);
    }
    nvs_close(nvs);

    if (err == ESP_OK) {
        s_press_angle = angle;
        ESP_LOGI(TAG, "Press angle updated to %d deg", angle);
    }
    return err;
}

int servo_ctrl_get_press_angle(void)
{
    return (int)s_press_angle;
}

void servo_ctrl_request_unlock(void)
{
    portENTER_CRITICAL(&s_unlock_request_lock);
    s_unlock_requested = true;
    portEXIT_CRITICAL(&s_unlock_request_lock);
}

bool servo_ctrl_consume_unlock_request(void)
{
    portENTER_CRITICAL(&s_unlock_request_lock);
    bool requested = s_unlock_requested;
    s_unlock_requested = false;
    portEXIT_CRITICAL(&s_unlock_request_lock);
    return requested;
}

void servo_ctrl_trigger_unlock(void)
{
    ESP_LOGI(TAG, "UNLOCK ACTION: pressing handle (%d deg) for %d ms",
             (int)s_press_angle,
             CONFIG_SMARTLOCK_SERVO_HOLD_MS);
    ESP_ERROR_CHECK(servo_ctrl_set_angle((int)s_press_angle));
    vTaskDelay(pdMS_TO_TICKS(CONFIG_SMARTLOCK_SERVO_HOLD_MS));

    ESP_LOGI(TAG, "UNLOCK ACTION: returning to standby (%d deg)",
             CONFIG_SMARTLOCK_SERVO_STANDBY_ANGLE);
    ESP_ERROR_CHECK(servo_ctrl_set_angle(CONFIG_SMARTLOCK_SERVO_STANDBY_ANGLE));
    vTaskDelay(pdMS_TO_TICKS(700));

    ESP_ERROR_CHECK(servo_ctrl_release());
    ESP_LOGI(TAG, "UNLOCK ACTION: PWM released (idle silent mode)");
}
