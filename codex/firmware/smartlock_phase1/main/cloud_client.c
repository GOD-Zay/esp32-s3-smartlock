#include "cloud_client.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "ble_ibeacon_scan.h"
#include "cJSON.h"
#include "camera_ctrl.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "face_hook.h"
#include "face_recog.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/task.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"
#include "sdkconfig.h"
#include "servo_ctrl.h"
#include "web_preview.h"

static const char *TAG = "cloud_client";

#define CLOUD_TASK_STACK             8192
#define CLOUD_TASK_PRIORITY          4
#define CLOUD_TASK_CORE              0
#define CLOUD_RX_CAP                 4096
#define CLOUD_TX_CAP                 65536
#define CLOUD_WS_MAX_HEADER          14
#define CLOUD_STATUS_INTERVAL_US     (2LL * 1000 * 1000)
#define CLOUD_STREAM_INTERVAL_US     (140LL * 1000)
#define CLOUD_PING_INTERVAL_US       (20LL * 1000 * 1000)
#define CLOUD_RX_TIMEOUT_US          (45LL * 1000 * 1000)
#define CLOUD_RECONNECT_DELAY_US     (3LL * 1000 * 1000)
#define CLOUD_CONNECT_TIMEOUT_SEC    5

typedef enum {
    WS_FRAME_OPEN = 0x1,
    WS_FRAME_CLOSE = 0x8,
    WS_FRAME_PING = 0x9,
    WS_FRAME_PONG = 0xA,
    WS_FRAME_BINARY = 0x2,
} ws_opcode_t;

typedef enum {
    WS_READ_CONTINUE = 0,
    WS_READ_RECONNECT = 1,
} ws_read_result_t;

static bool s_started;
static bool s_cloud_streaming;
static portMUX_TYPE s_stream_state_lock = portMUX_INITIALIZER_UNLOCKED;
static uint8_t *s_ws_rx_buf;
static uint8_t *s_ws_tx_buf;
static size_t s_ws_rx_used;

static bool cloud_config_value_present(const char *value)
{
    return value != NULL && value[0] != '\0' && strcmp(value, "***") != 0;
}

static bool cloud_config_value_safe(const char *value)
{
    return value != NULL &&
           strchr(value, '\r') == NULL &&
           strchr(value, '\n') == NULL;
}

static void set_cloud_streaming(bool enabled)
{
    portENTER_CRITICAL(&s_stream_state_lock);
    s_cloud_streaming = enabled;
    portEXIT_CRITICAL(&s_stream_state_lock);
}

bool cloud_client_is_streaming(void)
{
    portENTER_CRITICAL(&s_stream_state_lock);
    bool streaming = s_cloud_streaming;
    portEXIT_CRITICAL(&s_stream_state_lock);
    return streaming;
}

static bool socket_send_all(int sock, const uint8_t *data, size_t length)
{
    size_t sent_total = 0;
    while (sent_total < length) {
        ssize_t sent = send(sock, data + sent_total, length - sent_total, 0);
        if (sent > 0) {
            sent_total += (size_t)sent;
            continue;
        }
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

static int connect_cloud_socket(void)
{
    char port[8];
    snprintf(port, sizeof(port), "%d", CONFIG_SMARTLOCK_CLOUD_PORT);

    struct addrinfo hints = {
        .ai_family = AF_INET,
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
    };
    struct addrinfo *results = NULL;
    int resolve_rc = getaddrinfo(CONFIG_SMARTLOCK_CLOUD_HOST, port, &hints, &results);
    if (resolve_rc != 0 || results == NULL) {
        ESP_LOGW(TAG, "Cloud host resolve failed: %s (rc=%d)",
                 CONFIG_SMARTLOCK_CLOUD_HOST, resolve_rc);
        return -1;
    }

    int sock = -1;
    for (const struct addrinfo *addr = results; addr != NULL; addr = addr->ai_next) {
        sock = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);
        if (sock < 0) {
            continue;
        }

        int nodelay = 1;
        (void)setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        struct timeval timeout = {
            .tv_sec = CLOUD_CONNECT_TIMEOUT_SEC,
            .tv_usec = 0,
        };
        (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

        if (connect(sock, addr->ai_addr, addr->ai_addrlen) == 0) {
            break;
        }
        close(sock);
        sock = -1;
    }
    freeaddrinfo(results);
    return sock;
}

static bool cloud_ws_handshake(int sock)
{
    int request_len = snprintf(
        (char *)s_ws_tx_buf, CLOUD_TX_CAP,
        "GET /ws/device HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "X-Device-Key: %s\r\n"
        "\r\n",
        CONFIG_SMARTLOCK_CLOUD_HOST, CONFIG_SMARTLOCK_CLOUD_PORT,
        CONFIG_SMARTLOCK_CLOUD_DEVICE_KEY);
    if (request_len <= 0 || (size_t)request_len >= CLOUD_TX_CAP) {
        ESP_LOGE(TAG, "Cloud WebSocket handshake request is too large");
        return false;
    }
    if (!socket_send_all(sock, s_ws_tx_buf, (size_t)request_len)) {
        ESP_LOGW(TAG, "Cloud WebSocket handshake send failed: errno=%d", errno);
        return false;
    }

    size_t received = 0;
    bool complete = false;
    while (received < CLOUD_RX_CAP - 1) {
        ssize_t result = recv(sock, s_ws_rx_buf + received, 1, 0);
        if (result == 1) {
            received++;
            s_ws_rx_buf[received] = '\0';
            if (received >= 4 &&
                memcmp(s_ws_rx_buf + received - 4, "\r\n\r\n", 4) == 0) {
                complete = true;
                break;
            }
            continue;
        }
        if (result < 0 && errno == EINTR) {
            continue;
        }
        break;
    }

    if (!complete || strstr((const char *)s_ws_rx_buf, " 101") == NULL) {
        ESP_LOGW(TAG, "Cloud WebSocket handshake was rejected");
        return false;
    }
    return true;
}

static size_t ws_header_size(size_t payload_len)
{
    if (payload_len <= 125) {
        return 6;
    }
    if (payload_len <= UINT16_MAX) {
        return 8;
    }
    return 14;
}

static bool ws_send_masked_buffer(int sock, uint8_t opcode, size_t payload_len,
                                  size_t header_len)
{
    if (header_len < 6 || header_len > CLOUD_WS_MAX_HEADER ||
        payload_len > CLOUD_TX_CAP - header_len) {
        return false;
    }

    s_ws_tx_buf[0] = (uint8_t)(0x80U | (opcode & 0x0fU));
    if (payload_len <= 125) {
        s_ws_tx_buf[1] = (uint8_t)(0x80U | payload_len);
    } else if (payload_len <= UINT16_MAX) {
        s_ws_tx_buf[1] = 0x80U | 126U;
        s_ws_tx_buf[2] = (uint8_t)(payload_len >> 8);
        s_ws_tx_buf[3] = (uint8_t)payload_len;
    } else {
        s_ws_tx_buf[1] = 0x80U | 127U;
        uint64_t length = payload_len;
        for (size_t i = 0; i < 8; i++) {
            s_ws_tx_buf[2 + i] = (uint8_t)(length >> (56U - (unsigned)(i * 8)));
        }
    }

    uint8_t *mask = s_ws_tx_buf + header_len - 4;
    uint8_t *payload = s_ws_tx_buf + header_len;
    esp_fill_random(mask, 4);
    for (size_t i = 0; i < payload_len; i++) {
        payload[i] ^= mask[i % 4];
    }

    return socket_send_all(sock, s_ws_tx_buf, header_len + payload_len);
}

static bool ws_send_frame(int sock, uint8_t opcode, const uint8_t *payload,
                          size_t payload_len)
{
    size_t header_len = ws_header_size(payload_len);
    if (payload_len > CLOUD_TX_CAP - header_len) {
        ESP_LOGW(TAG, "WebSocket payload too large: %u bytes", (unsigned)payload_len);
        return false;
    }
    if (payload_len > 0) {
        memcpy(s_ws_tx_buf + header_len, payload, payload_len);
    }
    return ws_send_masked_buffer(sock, opcode, payload_len, header_len);
}

static bool ws_send_json(int sock, cJSON *root)
{
    uint8_t *print_buffer = s_ws_tx_buf + CLOUD_WS_MAX_HEADER;
    int print_capacity = (int)(CLOUD_TX_CAP - CLOUD_WS_MAX_HEADER);
    if (!cJSON_PrintPreallocated(root, (char *)print_buffer, print_capacity, false)) {
        return false;
    }

    size_t payload_len = strlen((const char *)print_buffer);
    size_t header_len = ws_header_size(payload_len);
    if (header_len < CLOUD_WS_MAX_HEADER) {
        memmove(s_ws_tx_buf + header_len, print_buffer, payload_len);
    }
    return ws_send_masked_buffer(sock, WS_FRAME_OPEN, payload_len, header_len);
}

static bool json_add_string(cJSON *object, const char *name, const char *value)
{
    return cJSON_AddItemToObject(object, name, cJSON_CreateString(value)) != 0;
}

static bool json_add_number(cJSON *object, const char *name, double value)
{
    return cJSON_AddItemToObject(object, name, cJSON_CreateNumber(value)) != 0;
}

static bool json_add_bool(cJSON *object, const char *name, bool value)
{
    return cJSON_AddItemToObject(object, name, cJSON_CreateBool(value)) != 0;
}

static bool send_status_frame(int sock)
{
    char wifi_ssid[33];
    web_preview_get_sta_ssid(wifi_ssid, sizeof(wifi_ssid));

    int face_faces = 0;
    int face_score = -1;
    int face_age = -1;
    face_recog_get_last(&face_faces, &face_score, &face_age);

    cJSON *root = cJSON_CreateObject();
    if (root == NULL) {
        return false;
    }

    bool valid = true;
    valid &= json_add_string(root, "type", "status");
    valid &= json_add_bool(root, "ble_ok",
                           ble_ibeacon_is_valid(CONFIG_SMARTLOCK_BLE_WINDOW_SEC));
    valid &= json_add_bool(root, "face_ok", face_hook_is_verified());
    valid &= json_add_number(root, "enrolled", face_recog_enrolled_count());
    valid &= json_add_string(root, "mode", "dual_verify");
    valid &= json_add_number(root, "servo_angle", servo_ctrl_get_press_angle());
    valid &= json_add_number(root, "ble_bonded", ble_ibeacon_get_bonded_count());
    valid &= json_add_bool(root, "ble_pairing", ble_ibeacon_is_pairing());
    valid &= json_add_number(root, "ble_rssi_thr", ble_ibeacon_get_rssi_threshold());
    valid &= json_add_number(root, "ble_rssi", ble_ibeacon_get_last_rssi());
    valid &= json_add_bool(root, "ble_connected", ble_ibeacon_is_connected());
    valid &= json_add_bool(root, "cam_flip180", camera_ctrl_get_flip180());
    valid &= json_add_number(root, "face_faces", face_faces);
    valid &= json_add_number(root, "face_score", face_score);
    valid &= json_add_number(root, "face_age", face_age);
    valid &= json_add_number(root, "face_thr", face_recog_threshold_x100());
    valid &= json_add_string(root, "wifi_ssid", wifi_ssid);

    bool sent = valid && ws_send_json(sock, root);
    cJSON_Delete(root);
    return sent;
}

static bool send_ack_frame(int sock, bool has_id, int id, bool ok,
                           const char *message)
{
    cJSON *root = cJSON_CreateObject();
    if (root == NULL) {
        return false;
    }

    bool valid = true;
    valid &= json_add_string(root, "type", "ack");
    if (has_id) {
        valid &= json_add_number(root, "id", id);
    }
    valid &= json_add_bool(root, "ok", ok);
    valid &= json_add_string(root, "message", message);

    bool sent = valid && ws_send_json(sock, root);
    cJSON_Delete(root);
    return sent;
}

static bool json_get_integer(const cJSON *item, int min_value, int max_value,
                             int *out_value)
{
    if (!cJSON_IsNumber(item)) {
        return false;
    }
    double value = cJSON_GetNumberValue(item);
    if (value < (double)min_value || value > (double)max_value) {
        return false;
    }
    int integer = (int)value;
    if ((double)integer != value) {
        return false;
    }
    *out_value = integer;
    return true;
}

static bool handle_text_command(int sock, const uint8_t *payload, size_t payload_len,
                                bool *command_executed)
{
    *command_executed = false;

    cJSON *root = cJSON_ParseWithLength((const char *)payload, payload_len);
    if (root == NULL || !cJSON_IsObject(root)) {
        cJSON_Delete(root);
        ESP_LOGW(TAG, "Ignoring malformed cloud command");
        return true;
    }

    bool has_id = false;
    int id = 0;
    const cJSON *id_item = cJSON_GetObjectItemCaseSensitive(root, "id");
    if (id_item != NULL) {
        if (!json_get_integer(id_item, INT_MIN, INT_MAX, &id)) {
            ESP_LOGW(TAG, "Ignoring cloud command with non-integer id");
            cJSON_Delete(root);
            return true;
        }
        has_id = true;
    }

    const cJSON *command_item = cJSON_GetObjectItemCaseSensitive(root, "cmd");
    if (!cJSON_IsString(command_item) || command_item->valuestring == NULL) {
        bool sent = !has_id ||
                    send_ack_frame(sock, true, id, false, "Missing or invalid cmd");
        cJSON_Delete(root);
        *command_executed = has_id;
        return sent;
    }

    const char *command = command_item->valuestring;
    bool has_ack = true;
    bool ack_ok = true;
    const char *ack_message = "";
    char dynamic_message[192] = {0};

    if (strcmp(command, "stream") == 0) {
        const cJSON *on_item = cJSON_GetObjectItemCaseSensitive(root, "on");
        if (!cJSON_IsBool(on_item)) {
            has_ack = has_id;
            ack_ok = false;
            ack_message = "Missing or invalid on";
        } else {
            set_cloud_streaming(cJSON_IsTrue(on_item));
            has_ack = has_id;
            ack_message = "Video stream state updated";
        }
    } else if (strcmp(command, "unlock") == 0 ||
               strcmp(command, "servo_test") == 0) {
        servo_ctrl_request_unlock();
        ack_message = "已触发开锁动作";
    } else if (strcmp(command, "servo_angle") == 0) {
        int angle = 0;
        const cJSON *angle_item = cJSON_GetObjectItemCaseSensitive(root, "angle");
        if (!json_get_integer(angle_item, 30, 270, &angle)) {
            ack_ok = false;
            ack_message = "角度必须在 30 到 270 之间";
        } else {
            esp_err_t err = servo_ctrl_set_press_angle(angle);
            ack_ok = (err == ESP_OK);
            ack_message = ack_ok ? "舵机角度已更新" : "舵机角度保存失败";
        }
    } else if (strcmp(command, "face_verify") == 0) {
        face_hook_set_verified(true);
        ack_message = "已触发行人脸验证";
    } else if (strcmp(command, "enroll") == 0) {
        char enroll_message[160] = {0};
        esp_err_t err = face_recog_enroll_once(enroll_message, sizeof(enroll_message));
        ack_ok = (err == ESP_OK);
        snprintf(dynamic_message, sizeof(dynamic_message), "%s",
                 enroll_message[0] != '\0' ? enroll_message : "Face enrollment failed");
        ack_message = dynamic_message;
    } else if (strcmp(command, "clear_faces") == 0) {
        esp_err_t err = face_recog_clear_all();
        face_hook_clear();
        ack_ok = (err == ESP_OK);
        ack_message = ack_ok ? "人脸库已清空" : "清空人脸库失败";
    } else if (strcmp(command, "cam_tune") == 0) {
        int preset = 0;
        const cJSON *preset_item = cJSON_GetObjectItemCaseSensitive(root, "preset");
        if (!json_get_integer(preset_item, 0, 3, &preset)) {
            ack_ok = false;
            ack_message = "预设必须在 0 到 3 之间";
        } else {
            esp_err_t err = camera_ctrl_apply_preset(preset);
            ack_ok = (err == ESP_OK);
            ack_message = ack_ok ? "摄像头预设已应用" : "摄像头预设应用失败";
        }
    } else if (strcmp(command, "cam_flip") == 0) {
        const cJSON *enable_item = cJSON_GetObjectItemCaseSensitive(root, "enable");
        if (!cJSON_IsBool(enable_item)) {
            ack_ok = false;
            ack_message = "Missing or invalid enable";
        } else {
            esp_err_t err = camera_ctrl_set_flip180(cJSON_IsTrue(enable_item));
            ack_ok = (err == ESP_OK);
            ack_message = ack_ok ? "摄像头翻转设置已更新" : "摄像头翻转设置失败";
        }
    } else if (strcmp(command, "cam_reset") == 0) {
        esp_err_t err = camera_ctrl_hard_reset();
        ack_ok = (err == ESP_OK);
        ack_message = ack_ok ? "摄像头硬件复位完成" : "摄像头硬件复位失败";
    } else if (strcmp(command, "ble_pair") == 0) {
        esp_err_t err = ble_ibeacon_start_pairing(120);
        ack_ok = (err == ESP_OK);
        ack_message = ack_ok ? "蓝牙配对广播已开启" : "蓝牙配对广播开启失败";
    } else if (strcmp(command, "ble_clear") == 0) {
        esp_err_t err = ble_ibeacon_clear_bonds();
        ack_ok = (err == ESP_OK);
        ack_message = ack_ok ? "蓝牙绑定已清空" : "清空蓝牙绑定失败";
    } else if (strcmp(command, "ble_rssi") == 0) {
        int rssi = 0;
        const cJSON *rssi_item = cJSON_GetObjectItemCaseSensitive(root, "rssi");
        if (!json_get_integer(rssi_item, -85, -35, &rssi)) {
            ack_ok = false;
            ack_message = "RSSI 阈值必须在 -85 到 -35 之间";
        } else {
            esp_err_t err = ble_ibeacon_set_rssi_threshold((int8_t)rssi);
            ack_ok = (err == ESP_OK);
            ack_message = ack_ok ? "蓝牙 RSSI 阈值已更新" : "蓝牙 RSSI 阈值保存失败";
        }
    } else if (strcmp(command, "wifi_set") == 0) {
        const cJSON *ssid_item = cJSON_GetObjectItemCaseSensitive(root, "ssid");
        const cJSON *pass_item = cJSON_GetObjectItemCaseSensitive(root, "pass");
        const char *ssid = cJSON_IsString(ssid_item) ? ssid_item->valuestring : NULL;
        const char *password = cJSON_IsString(pass_item) ? pass_item->valuestring : NULL;
        size_t ssid_len = ssid != NULL ? strlen(ssid) : 0;
        size_t password_len = password != NULL ? strlen(password) : 0;

        if (ssid_len < 1 || ssid_len > 32 || password_len < 8 || password_len > 63) {
            ack_ok = false;
            ack_message = "SSID 必须为 1-32 字节，密码必须为 8-63 字节";
        } else {
            bool sent = send_ack_frame(sock, has_id, id, true,
                                       "正在切换至新 Wi-Fi...");
            if (!sent) {
                cJSON_Delete(root);
                return false;
            }
            vTaskDelay(pdMS_TO_TICKS(20));
            esp_err_t err = web_preview_set_sta_credentials(ssid, password);
            if (err != ESP_OK) {
                ESP_LOGW(TAG, "Wi-Fi credential switch failed: %s", esp_err_to_name(err));
            }
            cJSON_Delete(root);
            *command_executed = true;
            return true;
        }
    } else {
        has_ack = has_id;
        ack_ok = false;
        ack_message = "Unknown command";
    }

    bool sent = true;
    if (has_ack) {
        sent = send_ack_frame(sock, has_id, id, ack_ok, ack_message);
    }
    cJSON_Delete(root);
    if (sent) {
        *command_executed = true;
    }
    return sent;
}

static ws_read_result_t process_ws_frames(int sock, int64_t *last_rx_us,
                                          bool *command_executed)
{
    size_t consumed = 0;

    while (s_ws_rx_used - consumed >= 2) {
        uint8_t *frame = s_ws_rx_buf + consumed;
        size_t available = s_ws_rx_used - consumed;
        uint8_t opcode = frame[0] & 0x0fU;
        bool masked = (frame[1] & 0x80U) != 0;
        size_t payload_len = frame[1] & 0x7fU;
        size_t header_len = 2;

        if (payload_len == 126) {
            if (available < 4) {
                break;
            }
            payload_len = ((size_t)frame[2] << 8) | frame[3];
            header_len = 4;
        } else if (payload_len == 127) {
            if (available < 10) {
                break;
            }
            uint64_t extended = 0;
            for (size_t i = 0; i < 8; i++) {
                extended = (extended << 8) | frame[2 + i];
            }
            if (extended > CLOUD_RX_CAP) {
                return WS_READ_RECONNECT;
            }
            payload_len = (size_t)extended;
            header_len = 10;
        }

        if (masked) {
            header_len += 4;
        }
        if (header_len > available || payload_len > CLOUD_RX_CAP - header_len) {
            if (payload_len > CLOUD_RX_CAP - header_len) {
                return WS_READ_RECONNECT;
            }
            break;
        }
        size_t frame_len = header_len + payload_len;
        if (available < frame_len) {
            break;
        }

        uint8_t *payload = frame + header_len;
        if (masked) {
            const uint8_t *mask = frame + header_len - 4;
            for (size_t i = 0; i < payload_len; i++) {
                payload[i] ^= mask[i % 4];
            }
        }

        if (opcode >= 0x8U && ((frame[0] & 0x80U) == 0 || payload_len > 125)) {
            return WS_READ_RECONNECT;
        }

        switch (opcode) {
        case WS_FRAME_PING:
            if (!ws_send_frame(sock, WS_FRAME_PONG, payload, payload_len)) {
                return WS_READ_RECONNECT;
            }
            break;

        case WS_FRAME_PONG:
        case WS_FRAME_BINARY:
            break;

        case WS_FRAME_CLOSE:
            return WS_READ_RECONNECT;

        case WS_FRAME_OPEN:
            if ((frame[0] & 0x80U) == 0) {
                ESP_LOGW(TAG, "Fragmented text commands are not supported");
                break;
            }
            if (!handle_text_command(sock, payload, payload_len, command_executed)) {
                return WS_READ_RECONNECT;
            }
            break;

        default:
            break;
        }

        consumed += frame_len;
        *last_rx_us = esp_timer_get_time();
    }

    if (consumed > 0) {
        memmove(s_ws_rx_buf, s_ws_rx_buf + consumed, s_ws_rx_used - consumed);
        s_ws_rx_used -= consumed;
    }
    return WS_READ_CONTINUE;
}

static void run_cloud_session(int sock)
{
    s_ws_rx_used = 0;
    set_cloud_streaming(false);

    int64_t now_us = esp_timer_get_time();
    int64_t last_rx_us = now_us;
    int64_t last_status_us = now_us;
    int64_t last_stream_us = 0;
    int64_t last_ping_us = now_us;

    if (!send_status_frame(sock)) {
        return;
    }

    while (web_preview_is_sta_connected()) {
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(sock, &read_fds);
        struct timeval select_timeout = {
            .tv_sec = 0,
            .tv_usec = 40 * 1000,
        };

        int ready = select(sock + 1, &read_fds, NULL, NULL, &select_timeout);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        bool command_executed = false;
        if (ready > 0 && FD_ISSET(sock, &read_fds)) {
            if (s_ws_rx_used >= CLOUD_RX_CAP) {
                break;
            }
            ssize_t received = recv(sock, s_ws_rx_buf + s_ws_rx_used,
                                    CLOUD_RX_CAP - s_ws_rx_used, 0);
            if (received > 0) {
                s_ws_rx_used += (size_t)received;
                ws_read_result_t result =
                    process_ws_frames(sock, &last_rx_us, &command_executed);
                if (result == WS_READ_RECONNECT) {
                    break;
                }
            } else if (received == 0) {
                break;
            } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                break;
            }
        }

        now_us = esp_timer_get_time();

        if (command_executed ||
            (now_us - last_status_us) >= CLOUD_STATUS_INTERVAL_US) {
            if (!send_status_frame(sock)) {
                break;
            }
            last_status_us = now_us;
        }

        if (cloud_client_is_streaming() &&
            (now_us - last_stream_us) >= CLOUD_STREAM_INTERVAL_US) {
            uint8_t *jpg = NULL;
            size_t jpg_len = 0;
            esp_err_t capture_err = camera_ctrl_capture_jpeg(&jpg, &jpg_len, 28);
            if (capture_err == ESP_OK) {
                bool sent = ws_send_frame(sock, WS_FRAME_BINARY, jpg, jpg_len);
                free(jpg);
                if (!sent) {
                    break;
                }
            }
            last_stream_us = now_us;
        }

        if ((now_us - last_rx_us) >= CLOUD_PING_INTERVAL_US &&
            (now_us - last_ping_us) >= CLOUD_PING_INTERVAL_US) {
            if (!ws_send_frame(sock, WS_FRAME_PING, NULL, 0)) {
                break;
            }
            last_ping_us = now_us;
        }

        if ((now_us - last_rx_us) >= CLOUD_RX_TIMEOUT_US) {
            ESP_LOGW(TAG, "Cloud WebSocket receive timeout");
            break;
        }
    }

    set_cloud_streaming(false);
}

static void cloud_client_task(void *arg)
{
    (void)arg;

    bool wait_logged = false;
    while (true) {
        while (!web_preview_is_sta_connected()) {
            if (!wait_logged) {
                ESP_LOGI(TAG, "Waiting for Wi-Fi station connection");
                wait_logged = true;
            }
            vTaskDelay(pdMS_TO_TICKS(500));
        }
        wait_logged = false;

        int sock = connect_cloud_socket();
        if (sock < 0 || !cloud_ws_handshake(sock)) {
            if (sock >= 0) {
                close(sock);
            }
            vTaskDelay(pdMS_TO_TICKS(CLOUD_RECONNECT_DELAY_US / 1000));
            continue;
        }

        ESP_LOGI(TAG, "Cloud WebSocket connected to %s:%d",
                 CONFIG_SMARTLOCK_CLOUD_HOST, CONFIG_SMARTLOCK_CLOUD_PORT);
        run_cloud_session(sock);
        set_cloud_streaming(false);
        shutdown(sock, SHUT_RDWR);
        close(sock);
        ESP_LOGW(TAG, "Cloud WebSocket disconnected; retrying");
        vTaskDelay(pdMS_TO_TICKS(CLOUD_RECONNECT_DELAY_US / 1000));
    }
}

esp_err_t cloud_client_start(void)
{
    if (s_started) {
        return ESP_OK;
    }
    if (!cloud_config_value_present(CONFIG_SMARTLOCK_CLOUD_HOST) ||
        !cloud_config_value_present(CONFIG_SMARTLOCK_CLOUD_DEVICE_KEY)) {
        ESP_LOGI(TAG, "Cloud client disabled (host or device key is unconfigured)");
        return ESP_OK;
    }
    if (!cloud_config_value_safe(CONFIG_SMARTLOCK_CLOUD_HOST) ||
        !cloud_config_value_safe(CONFIG_SMARTLOCK_CLOUD_DEVICE_KEY)) {
        ESP_LOGE(TAG, "Cloud host/device key contains invalid control characters");
        return ESP_ERR_INVALID_ARG;
    }

    s_ws_rx_buf =
        (uint8_t *)heap_caps_malloc(CLOUD_RX_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s_ws_tx_buf =
        (uint8_t *)heap_caps_malloc(CLOUD_TX_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (s_ws_rx_buf == NULL || s_ws_tx_buf == NULL) {
        heap_caps_free(s_ws_rx_buf);
        heap_caps_free(s_ws_tx_buf);
        s_ws_rx_buf = NULL;
        s_ws_tx_buf = NULL;
        ESP_LOGE(TAG, "Failed to allocate cloud WebSocket buffers in PSRAM");
        return ESP_ERR_NO_MEM;
    }

    if (xTaskCreatePinnedToCore(cloud_client_task, "cloud_client", CLOUD_TASK_STACK,
                                NULL, CLOUD_TASK_PRIORITY, NULL,
                                CLOUD_TASK_CORE) != pdPASS) {
        heap_caps_free(s_ws_rx_buf);
        heap_caps_free(s_ws_tx_buf);
        s_ws_rx_buf = NULL;
        s_ws_tx_buf = NULL;
        return ESP_ERR_NO_MEM;
    }

    s_started = true;
    return ESP_OK;
}
