#include "usb_preview.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ble_ibeacon_scan.h"
#include "camera_ctrl.h"
#include "driver/usb_serial_jtag.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "face_hook.h"
#include "face_recog.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include "servo_ctrl.h"
#include "web_auth.h"

static const char *TAG = "usb_preview";

#define USB_PREVIEW_RX_BUFFER 1024
#define USB_PREVIEW_TX_BUFFER 4096
#define USB_PREVIEW_TASK_STACK 6144
#define USB_PREVIEW_TASK_CORE 0
#define USB_PREVIEW_TASK_PRIORITY 4
#define USB_PREVIEW_COMMAND_MAX 96
#define USB_PREVIEW_FRAME_INTERVAL_MS 10
#define USB_PREVIEW_JPEG_QUALITY 70
#define USB_PREVIEW_FRAME_MAGIC_SIZE 4
#define USB_PREVIEW_LENGTH_SIZE 4
#define USB_PREVIEW_FRAME_TRAILER_SIZE 2
#define USB_PREVIEW_WRITE_CHUNK_SIZE 4096
#define USB_PREVIEW_WRITE_TIMEOUT_TICKS pdMS_TO_TICKS(100)

static const uint8_t s_frame_magic[USB_PREVIEW_FRAME_MAGIC_SIZE] = {0xAA, 0x55, 0x4A, 0x50};
static const uint8_t s_frame_trailer[USB_PREVIEW_FRAME_TRAILER_SIZE] = {0x0D, 0x0A};

static SemaphoreHandle_t s_tx_mutex;
static volatile bool s_started;
static volatile bool s_streaming;

static void json_escape(const char *src, char *dst, size_t dst_size)
{
    static const char hex[] = "0123456789abcdef";
    size_t out = 0;

    if (dst == NULL || dst_size == 0) {
        return;
    }
    if (src == NULL) {
        src = "";
    }

    while (*src != '\0' && out + 1 < dst_size) {
        unsigned char ch = (unsigned char)*src++;
        if (ch == '"' || ch == '\\') {
            if (out + 2 >= dst_size) {
                break;
            }
            dst[out++] = '\\';
            dst[out++] = (char)ch;
        } else if (ch == '\n' || ch == '\r' || ch == '\t' || ch < 0x20) {
            if (out + 6 >= dst_size) {
                break;
            }
            dst[out++] = '\\';
            dst[out++] = 'u';
            dst[out++] = '0';
            dst[out++] = '0';
            dst[out++] = hex[ch >> 4];
            dst[out++] = hex[ch & 0x0f];
        } else {
            dst[out++] = (char)ch;
        }
    }
    dst[out] = '\0';
}

static bool take_tx_mutex(void)
{
    return s_tx_mutex != NULL &&
           xSemaphoreTake(s_tx_mutex, USB_PREVIEW_WRITE_TIMEOUT_TICKS) == pdTRUE;
}

static esp_err_t write_usb_all_locked(const void *data, size_t len)
{
    const uint8_t *bytes = (const uint8_t *)data;
    size_t total = 0;

    while (total < len) {
        size_t chunk = len - total;
        if (chunk > USB_PREVIEW_WRITE_CHUNK_SIZE) {
            chunk = USB_PREVIEW_WRITE_CHUNK_SIZE;
        }

        int written = usb_serial_jtag_write_bytes(bytes + total, chunk,
                                                  USB_PREVIEW_WRITE_TIMEOUT_TICKS);
        if (written <= 0) {
            return ESP_FAIL;
        }
        total += (size_t)written;
    }
    return ESP_OK;
}

static esp_err_t write_usb_all(const void *data, size_t len)
{
    if (!take_tx_mutex()) {
        return ESP_ERR_TIMEOUT;
    }

    esp_err_t err = write_usb_all_locked(data, len);
    if (err == ESP_OK) {
        usb_serial_jtag_wait_tx_done(USB_PREVIEW_WRITE_TIMEOUT_TICKS);
    }

    xSemaphoreGive(s_tx_mutex);
    return err;
}

void usb_preview_send_log(const char *msg)
{
    char line[512];
    if (!s_started || msg == NULL) {
        return;
    }

    int len = snprintf(line, sizeof(line), "\n<<<LOG>>>%s<<<LOG_END>>>\n", msg);
    if (len <= 0 || (size_t)len >= sizeof(line)) {
        return;
    }
    write_usb_all(line, (size_t)len);
}

static void emit_result(const char *json)
{
    char line[512];
    int len = snprintf(line, sizeof(line), "<<<CMD_RES>>>%s<<<CMD_END>>>\n",
                       json != NULL ? json : "{}");
    if (len <= 0) {
        return;
    }
    if ((size_t)len >= sizeof(line)) {
        len = (int)sizeof(line) - 1;
    }
    write_usb_all(line, (size_t)len);
}

static void emit_face_result(bool ok, const char *message)
{
    char escaped[256];
    char json[384];
    json_escape(message, escaped, sizeof(escaped));
    snprintf(json, sizeof(json),
             "{\"ok\":%s,\"enrolled\":%d,\"message\":\"%s\"}",
             ok ? "true" : "false", face_recog_enrolled_count(), escaped);
    emit_result(json);
}

static void emit_state_result(bool ok, const char *state_key, bool state_value, const char *message)
{
    char escaped[192];
    char json[320];
    json_escape(message, escaped, sizeof(escaped));
    snprintf(json, sizeof(json),
             "{\"ok\":%s,\"%s\":%s,\"message\":\"%s\"}",
             ok ? "true" : "false", state_key, state_value ? "true" : "false", escaped);
    emit_result(json);
}

static void emit_ble_status_result(bool ok, const char *message)
{
    char escaped[128];
    char json[448];
    int8_t rssi = ble_ibeacon_get_last_rssi();
    int8_t threshold = ble_ibeacon_get_rssi_threshold();
    bool ble_ok = ble_ibeacon_is_valid((uint32_t)CONFIG_SMARTLOCK_BLE_WINDOW_SEC);

    json_escape(message, escaped, sizeof(escaped));
    snprintf(json, sizeof(json),
             "{\"ok\":%s,\"bonded\":%d,\"rssi\":%d,\"threshold\":%d,"
             "\"ble_ok\":%s,\"pairing\":%s,\"servo_angle\":%d,\"message\":\"%s\"}",
             ok ? "true" : "false",
             ble_ibeacon_get_bonded_count(),
             rssi,
             threshold,
             ble_ok ? "true" : "false",
             ble_ibeacon_is_pairing() ? "true" : "false",
             servo_ctrl_get_press_angle(),
             escaped);
    emit_result(json);
}

static void emit_servo_status_result(bool ok, const char *message)
{
    char escaped[128];
    char json[256];
    json_escape(message, escaped, sizeof(escaped));
    snprintf(json, sizeof(json),
             "{\"ok\":%s,\"servo_angle\":%d,\"message\":\"%s\"}",
             ok ? "true" : "false",
             servo_ctrl_get_press_angle(),
             escaped);
    emit_result(json);
}

static void emit_web_password_result(bool ok, const char *message)
{
    char escaped[128];
    char json[256];
    json_escape(message, escaped, sizeof(escaped));
    snprintf(json, sizeof(json),
             "{\"ok\":%s,\"message\":\"%s\"}",
             ok ? "true" : "false", escaped);
    emit_result(json);
}

static esp_err_t write_preview_frame(const uint8_t *data, size_t len)
{
    if (!take_tx_mutex()) {
        return ESP_ERR_TIMEOUT;
    }

    uint32_t jpg_len_le = (uint32_t)len;
    esp_err_t err = write_usb_all_locked(s_frame_magic, sizeof(s_frame_magic));
    if (err == ESP_OK) {
        err = write_usb_all_locked(&jpg_len_le, sizeof(jpg_len_le));
    }
    if (err == ESP_OK) {
        err = write_usb_all_locked(data, len);
    }
    if (err == ESP_OK) {
        err = write_usb_all_locked(s_frame_trailer, sizeof(s_frame_trailer));
    }
    if (err == ESP_OK) {
        usb_serial_jtag_wait_tx_done(USB_PREVIEW_WRITE_TIMEOUT_TICKS);
    }

    xSemaphoreGive(s_tx_mutex);
    return err;
}

static esp_err_t stream_jpeg_once(void)
{
    uint8_t *jpg_buf = NULL;
    size_t jpg_len = 0;
    esp_err_t err = camera_ctrl_capture_jpeg(&jpg_buf, &jpg_len, USB_PREVIEW_JPEG_QUALITY);
    if (err != ESP_OK) {
        return err;
    }

    err = write_preview_frame(jpg_buf, jpg_len);
    free(jpg_buf);
    return err;
}

static void handle_command(const char *command)
{
    if (strcmp(command, "STREAM_ON") == 0) {
        s_streaming = true;
        emit_state_result(true, "streaming", true, "USB camera stream started");
    } else if (strcmp(command, "STREAM_OFF") == 0) {
        s_streaming = false;
        emit_state_result(true, "streaming", false, "USB camera stream stopped");
    } else if (strcmp(command, "ENROLL") == 0) {
        char message[160] = {0};
        esp_err_t err = face_recog_enroll_once(message, sizeof(message));
        emit_face_result(err == ESP_OK, message);
    } else if (strcmp(command, "CLEAR") == 0) {
        esp_err_t err = face_recog_clear_all();
        if (err == ESP_OK) {
            face_hook_clear();
        }
        emit_face_result(err == ESP_OK,
                         err == ESP_OK ? "Face database cleared" : "Failed to clear face database");
    } else if (strcmp(command, "RF_OFF") == 0) {
        esp_err_t wifi_err = esp_wifi_stop();
        esp_err_t ble_err = ble_ibeacon_set_enabled(false);
        bool wifi_ok = wifi_err == ESP_OK || wifi_err == ESP_ERR_WIFI_STATE ||
                       wifi_err == ESP_ERR_WIFI_NOT_STARTED;
        bool ok = wifi_ok && ble_err == ESP_OK;
        emit_state_result(ok, "rf", false, ok ? "Wi-Fi and BLE disabled" : "Failed to disable RF");
    } else if (strcmp(command, "RF_ON") == 0) {
        esp_err_t wifi_err = esp_wifi_start();
        esp_err_t ble_err = ble_ibeacon_set_enabled(true);
        bool wifi_ok = wifi_err == ESP_OK || wifi_err == ESP_ERR_WIFI_STATE;
        bool ok = wifi_ok && ble_err == ESP_OK;
        emit_state_result(ok, "rf", true, ok ? "Wi-Fi and BLE enabled" : "Failed to enable RF");
    } else if (strcmp(command, "BLE_PAIR") == 0) {
        esp_err_t err = ble_ibeacon_start_pairing(120);
        emit_ble_status_result(err == ESP_OK,
                               err == ESP_OK ?
                               "Pairing mode enabled for 120 seconds" :
                               "Failed to start BLE pairing");
    } else if (strcmp(command, "BLE_CLEAR") == 0) {
        esp_err_t err = ble_ibeacon_clear_bonds();
        emit_ble_status_result(err == ESP_OK,
                               err == ESP_OK ?
                               "BLE bonds and IRKs cleared" :
                               "Failed to clear BLE bonds");
    } else if (strncmp(command, "BLE_RSSI ", 9) == 0) {
        char *end = NULL;
        long value = strtol(command + 9, &end, 10);
        esp_err_t err = ESP_ERR_INVALID_ARG;
        if (end != command + 9 && end != NULL && *end == '\0' &&
            value >= -85 && value <= -35) {
            err = ble_ibeacon_set_rssi_threshold((int8_t)value);
        }
        emit_ble_status_result(err == ESP_OK,
                               err == ESP_OK ?
                               "BLE RSSI threshold updated" :
                               "RSSI threshold must be -85..-35 dBm");
    } else if (strncmp(command, "SERVO_ANGLE ", 12) == 0) {
        char *end = NULL;
        long value = strtol(command + 12, &end, 10);
        esp_err_t err = ESP_ERR_INVALID_ARG;
        if (end != command + 12 && end != NULL && *end == '\0' &&
            value >= 60 && value <= 270) {
            err = servo_ctrl_set_press_angle((int)value);
        }
        emit_servo_status_result(err == ESP_OK,
                                 err == ESP_OK ?
                                 "Servo angle updated" :
                                 "Servo angle must be 60..270");
    } else if (strcmp(command, "SERVO_TEST") == 0) {
        servo_ctrl_trigger_unlock();
        emit_servo_status_result(true, "Servo test complete");
    } else if (strcmp(command, "SERVO_STATUS") == 0) {
        emit_servo_status_result(true, "Servo status");
    } else if (strcmp(command, "BLE_STATUS") == 0) {
        emit_ble_status_result(true, "BLE status");
    } else if (strcmp(command, "WEB_PWD_RESET") == 0) {
        esp_err_t err = web_auth_reset_password_default();
        emit_web_password_result(
            err == ESP_OK,
            err == ESP_OK ? "后台密码已重置为默认密码" : "后台密码重置失败");
    } else if (strncmp(command, "WEB_PWD_SET ", 12) == 0) {
        esp_err_t err = web_auth_force_set_password(command + 12);
        emit_web_password_result(
            err == ESP_OK,
            err == ESP_OK ? "后台密码已更新" : "后台密码更新失败，长度必须为6到63位");
    } else {
        emit_state_result(false, "command", false, "Unknown command");
    }
}

static void usb_preview_task(void *arg)
{
    (void)arg;
    char command[USB_PREVIEW_COMMAND_MAX];
    size_t command_len = 0;
    bool command_overflow = false;
    TickType_t last_frame = xTaskGetTickCount() - pdMS_TO_TICKS(USB_PREVIEW_FRAME_INTERVAL_MS);

    ESP_LOGI(TAG, "Native USB Serial/JTAG data channel ready (ESP_LOG remains on UART0)");

    while (true) {
        uint8_t rx[64];
        int rx_len = usb_serial_jtag_read_bytes(rx, sizeof(rx), pdMS_TO_TICKS(20));
        for (int i = 0; i < rx_len; i++) {
            char ch = (char)rx[i];
            if (ch == '\r') {
                continue;
            }
            if (ch == '\n') {
                if (!command_overflow) {
                    command[command_len] = '\0';
                    if (command_len > 0) {
                        handle_command(command);
                    }
                }
                command_len = 0;
                command_overflow = false;
            } else if (ch != '\0' && !command_overflow) {
                if (command_len + 1 < sizeof(command)) {
                    command[command_len++] = ch;
                } else {
                    command_overflow = true;
                }
            }
        }

        if (!s_streaming) {
            continue;
        }

        TickType_t now = xTaskGetTickCount();
        TickType_t elapsed = now - last_frame;
        TickType_t interval = pdMS_TO_TICKS(USB_PREVIEW_FRAME_INTERVAL_MS);
        if (elapsed < interval) {
            vTaskDelay(interval - elapsed);
            now = xTaskGetTickCount();
        }

        esp_err_t err = stream_jpeg_once();
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "USB frame skipped: %s", esp_err_to_name(err));
        }
        last_frame = now;
    }
}

esp_err_t usb_preview_start(void)
{
    if (s_started) {
        return ESP_OK;
    }

    if (s_tx_mutex == NULL) {
        s_tx_mutex = xSemaphoreCreateMutex();
        if (s_tx_mutex == NULL) {
            ESP_LOGE(TAG, "Failed to create USB TX mutex");
            return ESP_ERR_NO_MEM;
        }
    }

    if (!usb_serial_jtag_is_driver_installed()) {
        usb_serial_jtag_driver_config_t config = {
            .tx_buffer_size = USB_PREVIEW_TX_BUFFER,
            .rx_buffer_size = USB_PREVIEW_RX_BUFFER,
        };
        esp_err_t err = usb_serial_jtag_driver_install(&config);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to install USB Serial/JTAG driver: %s", esp_err_to_name(err));
            return err;
        }
    }

    BaseType_t created = xTaskCreatePinnedToCore(
        usb_preview_task, "usb_preview", USB_PREVIEW_TASK_STACK, NULL,
        USB_PREVIEW_TASK_PRIORITY, NULL, USB_PREVIEW_TASK_CORE);
    if (created != pdPASS) {
        ESP_LOGE(TAG, "Failed to create USB preview task");
        return ESP_ERR_NO_MEM;
    }

    s_started = true;
    return ESP_OK;
}
