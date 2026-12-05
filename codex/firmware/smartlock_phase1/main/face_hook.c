#include "face_hook.h"

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "sdkconfig.h"

static const char *TAG = "face_hook";

#define DESKTOP_BOOT_GPIO GPIO_NUM_0
#define FACE_LATCH_TIMEOUT_US (10LL * 1000000LL)

static portMUX_TYPE s_face_lock = portMUX_INITIALIZER_UNLOCKED;
static bool s_face_verified = false;
static int64_t s_face_ts_us = 0;

#if CONFIG_SMARTLOCK_BOOT_BTN_SIMULATE_FACE
static int s_last_level = 1;
static int64_t s_last_debounce_us = 0;
#endif

esp_err_t face_hook_init(void)
{
#if CONFIG_SMARTLOCK_BOOT_BTN_SIMULATE_FACE
    gpio_config_t io_conf = {
        .pin_bit_mask = (1ULL << DESKTOP_BOOT_GPIO),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    esp_err_t err = gpio_config(&io_conf);
    if (err != ESP_OK) {
        return err;
    }
    ESP_LOGI(TAG, "Desktop mode: press BOOT button (GPIO0) to simulate face_verified=true");
#else
    /*
     * ESP-WHO Integration Hook (for ESP32-S3-N16R8-CAM):
     * In esp-who examples/human_face_recognition, when similarity > threshold:
     *   face_hook_set_verified(true);
     */
    ESP_LOGI(TAG, "ESP-WHO face hook ready (waiting for camera recognition callback)");
#endif
    return ESP_OK;
}

void face_hook_set_verified(bool verified)
{
    portENTER_CRITICAL(&s_face_lock);
    s_face_verified = verified;
    s_face_ts_us = verified ? esp_timer_get_time() : 0;
    portEXIT_CRITICAL(&s_face_lock);
}

bool face_hook_is_verified(void)
{
    int64_t now_us = esp_timer_get_time();

#if CONFIG_SMARTLOCK_BOOT_BTN_SIMULATE_FACE
    bool trigger_face = false;
    portENTER_CRITICAL(&s_face_lock);
    int level = gpio_get_level(DESKTOP_BOOT_GPIO);
    if (s_last_level == 1 && level == 0 && (now_us - s_last_debounce_us) > 250000LL) {
        s_last_debounce_us = now_us;
        trigger_face = true;
    }
    s_last_level = level;
    portEXIT_CRITICAL(&s_face_lock);

    if (trigger_face) {
        face_hook_set_verified(true);
        ESP_LOGI(TAG, "BOOT pressed -> simulated face_verified = true (valid for 10s)");
    }
#endif

    portENTER_CRITICAL(&s_face_lock);
    bool valid = s_face_verified && ((now_us - s_face_ts_us) <= FACE_LATCH_TIMEOUT_US);
    if (s_face_verified && !valid) {
        s_face_verified = false;
        s_face_ts_us = 0;
    }
    portEXIT_CRITICAL(&s_face_lock);
    return valid;
}

void face_hook_clear(void)
{
    face_hook_set_verified(false);
}
