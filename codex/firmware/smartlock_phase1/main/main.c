#include "ble_ibeacon_scan.h"
#include "camera_ctrl.h"
#include "face_hook.h"
#include "face_recog.h"
#include "servo_ctrl.h"
#include "usb_preview.h"
#include "web_preview.h"

#include "esp_err.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

static const char *TAG = "smartlock_main";

static int64_t s_last_face_ble_reject_log_us;

static void smartlock_control_task(void *arg)
{
    (void)arg;
#if CONFIG_SMARTLOCK_BOOT_BYPASS_BLE_TEST
    ESP_LOGI(TAG, "Control loop started (TEST MODE: press BOOT to trigger servo directly)");
#else
    ESP_LOGI(TAG, "Control loop started (polling every 500 ms)");
#endif

    while (1) {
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

        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

void app_main(void)
{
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

    esp_err_t usb_err = usb_preview_start();
    if (usb_err != ESP_OK) {
        ESP_LOGE(TAG, "USB camera preview failed to start: %s", esp_err_to_name(usb_err));
    }

    xTaskCreate(smartlock_control_task, "smartlock_ctrl", 4096, NULL, 5, NULL);
}
