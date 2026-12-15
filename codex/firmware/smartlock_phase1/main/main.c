#include "ble_ibeacon_scan.h"
#include "camera_ctrl.h"
#include "cloud_client.h"
#include "face_hook.h"
#include "face_recog.h"
#include "servo_ctrl.h"
#include "usb_preview.h"
#include "web_preview.h"

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "driver/gpio.h"
#include "driver/rmt_tx.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

static const char *TAG = "smartlock_main";

static int64_t s_last_face_ble_reject_log_us;

static void turn_off_ws2812_on_gpio(gpio_num_t gpio_num)
{
    rmt_channel_handle_t chan = NULL;
    rmt_encoder_handle_t encoder = NULL;
    bool channel_enabled = false;

    rmt_tx_channel_config_t channel_config = {
        .gpio_num = gpio_num,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = 10000000,
        .mem_block_symbols = 64,
        .trans_queue_depth = 1,
    };
    esp_err_t err = rmt_new_tx_channel(&channel_config, &chan);

    if (err == ESP_OK) {
        rmt_bytes_encoder_config_t encoder_config = {
            .bit0 = {
                .level0 = 1,
                .duration0 = 3,
                .level1 = 0,
                .duration1 = 9,
            },
            .bit1 = {
                .level0 = 1,
                .duration0 = 9,
                .level1 = 0,
                .duration1 = 3,
            },
            .flags.msb_first = 1,
        };
        err = rmt_new_bytes_encoder(&encoder_config, &encoder);
    }

    if (err == ESP_OK) {
        err = rmt_enable(chan);
        channel_enabled = (err == ESP_OK);
    }

    if (err == ESP_OK) {
        const uint8_t zero[3] = {0, 0, 0};
        rmt_transmit_config_t transmit_config = {
            .loop_count = 0,
        };
        err = rmt_transmit(chan, encoder, zero, sizeof(zero), &transmit_config);
        if (err == ESP_OK) {
            err = rmt_tx_wait_all_done(chan, 100);
        }
        vTaskDelay(pdMS_TO_TICKS(1));
    }

    if (err != ESP_OK) {
        ESP_LOGW(TAG, "WS2812 RMT reset failed on GPIO%d: %s", gpio_num, esp_err_to_name(err));
    }

    if (channel_enabled) {
        rmt_disable(chan);
    }
    if (encoder != NULL) {
        rmt_del_encoder(encoder);
    }
    if (chan != NULL) {
        rmt_del_channel(chan);
    }

    gpio_config_t io_config = {
        .pin_bit_mask = 1ULL << gpio_num,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    err = gpio_config(&io_config);
    if (err == ESP_OK) {
        err = gpio_set_level(gpio_num, 0);
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to hold GPIO%d low: %s", gpio_num, esp_err_to_name(err));
    }
}

static void smartlock_control_task(void *arg)
{
    (void)arg;
#if CONFIG_SMARTLOCK_BOOT_BYPASS_BLE_TEST
    ESP_LOGI(TAG, "Control loop started (TEST MODE: press BOOT to trigger servo directly)");
#else
    ESP_LOGI(TAG, "Control loop started (polling every 50 ms)");
#endif

    while (1) {
        if (servo_ctrl_consume_unlock_request()) {
            ESP_LOGI(TAG, "Remote unlock request accepted");
            servo_ctrl_trigger_unlock();
        }

        bool face_ok = face_hook_is_verified();
        bool ble_ok = ble_ibeacon_is_valid((uint32_t)CONFIG_SMARTLOCK_BLE_WINDOW_SEC);

#if CONFIG_SMARTLOCK_BOOT_BYPASS_BLE_TEST
        if (face_ok) {
            ESP_LOGI(TAG, "[TEST MODE] BOOT pressed -> triggering servo directly (ble_ok=%d)", ble_ok);
            usb_preview_send_log("Unlock triggered (BOOT test)");
            servo_ctrl_trigger_unlock();
            face_hook_clear();
        }
#else
        if (face_ok && ble_ok) {
            ESP_LOGI(TAG, "Dual verification PASSED (Face + BLE)! Unlocking door...");
            usb_preview_send_log("双重验证通过（人脸 + 近场蓝牙）！正在开锁...");
            servo_ctrl_trigger_unlock();
            face_hook_clear();
            ble_ibeacon_clear();
        } else if (face_ok && !ble_ok) {
            int64_t now_us = esp_timer_get_time();
            if ((now_us - s_last_face_ble_reject_log_us) >= 2000000LL) {
                s_last_face_ble_reject_log_us = now_us;
                ESP_LOGW(TAG, "Face verified but bonded BLE phone is not close enough");
                usb_preview_send_log("人脸通过，但蓝牙未达近场阈值，拒绝开锁");
            }
            face_hook_clear();
        }
#endif

        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

void app_main(void)
{
    turn_off_ws2812_on_gpio(GPIO_NUM_48);
    turn_off_ws2812_on_gpio(GPIO_NUM_38);

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    ESP_LOGI(TAG, "=== ESP32-S3 SmartLock Phase 1 (Wired Bring-Up) ===");
    ESP_ERROR_CHECK(servo_ctrl_init());
    ESP_ERROR_CHECK(face_hook_init());
    ESP_ERROR_CHECK(ble_ibeacon_scan_init());

    esp_err_t camera_err = camera_ctrl_init();
    if (camera_err != ESP_OK) {
        ESP_LOGW(TAG, "Camera init failed; check 18P Dupont wires and 24P FPC orientation");
    } else {
        esp_err_t face_err = face_recog_init();
        if (face_err != ESP_OK) {
            ESP_LOGE(TAG, "Face recognition init failed: %s", esp_err_to_name(face_err));
        }
    }

    esp_err_t web_err = web_preview_start();
    if (web_err != ESP_OK) {
        ESP_LOGE(TAG, "Camera web preview failed to start: %s", esp_err_to_name(web_err));
    }

    esp_err_t cloud_err = cloud_client_start();
    if (cloud_err != ESP_OK) {
        ESP_LOGW(TAG, "Cloud client failed to start: %s", esp_err_to_name(cloud_err));
    }

    esp_err_t usb_err = usb_preview_start();
    if (usb_err != ESP_OK) {
        ESP_LOGE(TAG, "USB camera preview failed to start: %s", esp_err_to_name(usb_err));
    }

    if (xTaskCreate(smartlock_control_task, "smartlock_ctrl", 4096, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Failed to create control task (internal RAM exhausted)");
    }
    ESP_LOGI(TAG, "Startup complete: free internal RAM=%u bytes, free PSRAM=%u bytes",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
}
