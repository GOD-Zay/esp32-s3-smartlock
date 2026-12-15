#include "face_recog.h"

#include <algorithm>
#include <cstdio>
#include <list>
#include <sys/stat.h>
#include <vector>

#include "ble_ibeacon_scan.h"
#include "camera_ctrl.h"
#include "cloud_client.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_spiffs.h"
#include "esp_timer.h"
#include "face_hook.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "human_face_detect.hpp"
#include "human_face_recognition.hpp"
#include "sdkconfig.h"
#include "usb_preview.h"
#include "web_preview.h"

static const char *TAG = "face_recog";
static const char *DB_PATH = "/spiffs/face.db";
static constexpr int FACE_TASK_STACK = 10240;
static constexpr int FACE_TASK_CORE = 1;
static constexpr int FACE_TASK_PRIORITY = 3;
static constexpr int FACE_TURBO_POLL_MS = 120;
static constexpr int FACE_IDLE_POLL_MS = 800;
static constexpr size_t FACE_IMAGE_BYTES = 320 * 240 * 3;
static constexpr float FACE_MATCH_THRESHOLD = 0.45f;
static constexpr int FACE_STREAM_POLL_MS = 500;
static constexpr int FACE_LOST_POLLS_TO_REARM = 1;
static constexpr int64_t FACE_REARM_COOLDOWN_US = 2000 * 1000LL;

static SemaphoreHandle_t s_face_mutex;
static portMUX_TYPE s_count_lock = portMUX_INITIALIZER_UNLOCKED;
static int s_enrolled_count;
static bool s_initialized;
static bool s_event_latched;
static int s_face_lost_polls;
static int64_t s_last_match_us;
static uint8_t *s_rgb888_buf;
static HumanFaceDetect *s_detector;
static HumanFaceRecognizer *s_recognizer;
static volatile int s_last_faces;
static volatile int s_last_score_x100 = -1;
static volatile int64_t s_last_poll_us;

static int face_poll_interval_ms(void)
{
    return ble_ibeacon_is_valid((uint32_t)CONFIG_SMARTLOCK_BLE_WINDOW_SEC)
               ? FACE_TURBO_POLL_MS
               : FACE_IDLE_POLL_MS;
}

static void set_message(char *msg_buf, size_t msg_len, const char *message)
{
    if (msg_buf != NULL && msg_len > 0) {
        snprintf(msg_buf, msg_len, "%s", message);
    }
}

static bool capture_and_detect(dl::image::img_t *image,
                               std::list<dl::detect::result_t> **detections)
{
    int width = 0;
    int height = 0;
    esp_err_t err = camera_ctrl_capture_rgb888(s_rgb888_buf, &width, &height);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "RGB888 capture failed: %s", esp_err_to_name(err));
        return false;
    }

    image->data = s_rgb888_buf;
    image->width = static_cast<uint16_t>(width);
    image->height = static_cast<uint16_t>(height);
    image->pix_type = dl::image::DL_IMAGE_PIX_TYPE_RGB888;
    std::list<dl::detect::result_t> *detected_faces = &s_detector->run(*image);
    *detections = detected_faces;
    if (!detected_faces->empty()) {
        ESP_LOGI(TAG, "Face detect count=%u", (unsigned)detected_faces->size());
    }
    return true;
}

static void face_recog_task(void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "Face recognition task started on core %d", FACE_TASK_CORE);

    while (true) {
        const int poll_ms =
            (web_preview_has_client() || cloud_client_is_streaming())
                ? FACE_STREAM_POLL_MS
                : face_poll_interval_ms();
        if (face_recog_enrolled_count() <= 0) {
            vTaskDelay(pdMS_TO_TICKS(poll_ms));
            continue;
        }

        if (xSemaphoreTake(s_face_mutex, pdMS_TO_TICKS(2000)) != pdTRUE) {
            vTaskDelay(pdMS_TO_TICKS(poll_ms));
            continue;
        }

        dl::image::img_t image = {};
        std::list<dl::detect::result_t> *detections = nullptr;
        std::vector<dl::recognition::result_t> results;
        int64_t inference_start_us = esp_timer_get_time();
        if (capture_and_detect(&image, &detections) &&
            detections != nullptr && !detections->empty()) {
            results = s_recognizer->recognize(image, *detections);
        }
        int64_t inference_ms = (esp_timer_get_time() - inference_start_us) / 1000;
        s_last_faces = (detections != nullptr) ? (int)detections->size() : 0;
        s_last_score_x100 = results.empty() ? -1 : (int)(results.front().similarity * 100.0f);
        s_last_poll_us = esp_timer_get_time();
        if (!results.empty()) {
            ESP_LOGI(TAG, "Recognize: faces=%d best_id=%d score=%.2f thr=%.2f (%lld ms)",
                     s_last_faces, results.front().id, results.front().similarity,
                     FACE_MATCH_THRESHOLD, (long long)inference_ms);
        }

        char status[160];
        if (!results.empty() && results.front().similarity > FACE_MATCH_THRESHOLD) {
            s_face_lost_polls = 0;
            s_last_match_us = esp_timer_get_time();
            const dl::recognition::result_t &match = results.front();
            snprintf(status, sizeof(status),
                     "Face recognized! id=%d score=%.2f (%lld ms) -> UNLOCK",
                     match.id, match.similarity, (long long)inference_ms);
            usb_preview_send_log(status);
            if (!s_event_latched) {
                ESP_LOGI(TAG, "Face recognized! id=%d score=%.2f (%lld ms) -> UNLOCK",
                         match.id, match.similarity, (long long)inference_ms);
                face_hook_set_verified(true);
                s_event_latched = true;
            }
        } else if (!results.empty()) {
            s_face_lost_polls = 0;
            snprintf(status, sizeof(status), "Face detected, not matched (score=%.2f)",
                     results.front().similarity);
            usb_preview_send_log(status);
        } else if (detections != nullptr && !detections->empty()) {
            s_face_lost_polls = 0;
            usb_preview_send_log("Face detected, recognition returned no match score");
        } else {
            if (s_event_latched &&
                (esp_timer_get_time() - s_last_match_us) >= FACE_REARM_COOLDOWN_US) {
                s_face_lost_polls++;
                if (s_face_lost_polls >= FACE_LOST_POLLS_TO_REARM) {
                    s_event_latched = false;
                }
            } else {
                s_face_lost_polls = 0;
            }
        }

        xSemaphoreGive(s_face_mutex);
        vTaskDelay(pdMS_TO_TICKS(poll_ms));
    }
}

extern "C" esp_err_t face_recog_init(void)
{
    if (s_initialized) {
        return ESP_OK;
    }

    if (!esp_spiffs_mounted("storage")) {
        esp_vfs_spiffs_conf_t spiffs_config = {
            .base_path = "/spiffs",
            .partition_label = "storage",
            .max_files = 4,
            .format_if_mount_failed = true,
        };
        esp_err_t err = esp_vfs_spiffs_register(&spiffs_config);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to mount face database storage: %s", esp_err_to_name(err));
            return err;
        }
    }

    s_face_mutex = xSemaphoreCreateMutex();
    if (s_face_mutex == NULL) {
        return ESP_ERR_NO_MEM;
    }

    s_rgb888_buf =
        static_cast<uint8_t *>(heap_caps_malloc(FACE_IMAGE_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (s_rgb888_buf == NULL) {
        ESP_LOGE(TAG, "Failed to allocate RGB888 frame buffer in PSRAM");
        return ESP_ERR_NO_MEM;
    }

    s_detector = new HumanFaceDetect(HumanFaceDetect::MSRMNP_S8_V1, false);
    s_recognizer =
        new HumanFaceRecognizer(DB_PATH, HumanFaceFeat::MFN_S8_V1, false);

    struct stat st;
    if (stat(DB_PATH, &st) != 0) {
        ESP_LOGE(TAG, "Face database was not created at %s", DB_PATH);
        return ESP_FAIL;
    }

    s_enrolled_count = s_recognizer->get_num_feats();
    s_initialized = true;

    if (xTaskCreatePinnedToCoreWithCaps(face_recog_task, "face_recog", FACE_TASK_STACK, NULL,
                                        FACE_TASK_PRIORITY, NULL, FACE_TASK_CORE,
                                        MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS) {
        s_initialized = false;
        return ESP_ERR_NO_MEM;
    }

    ESP_LOGI(TAG, "Face recognition ready, %d face(s) enrolled", s_enrolled_count);
    return ESP_OK;
}

extern "C" esp_err_t face_recog_enroll_once(char *msg_buf, size_t msg_len)
{
    if (!s_initialized) {
        set_message(msg_buf, msg_len, "人脸识别尚未初始化");
        return ESP_ERR_INVALID_STATE;
    }

    if (xSemaphoreTake(s_face_mutex, pdMS_TO_TICKS(5000)) != pdTRUE) {
        set_message(msg_buf, msg_len, "摄像头正忙，请稍后重试");
        return ESP_ERR_TIMEOUT;
    }

    dl::image::img_t image = {};
    std::list<dl::detect::result_t> *detections = nullptr;
    if (!capture_and_detect(&image, &detections)) {
        xSemaphoreGive(s_face_mutex);
        set_message(msg_buf, msg_len, "摄像头抓拍失败，请重试");
        return ESP_FAIL;
    }

    if (detections->empty()) {
        xSemaphoreGive(s_face_mutex);
        set_message(msg_buf, msg_len, "未检测到人脸，请正对镜头后重试");
        return ESP_ERR_NOT_FOUND;
    }

    esp_err_t err = s_recognizer->enroll(image, *detections);
    if (err != ESP_OK) {
        xSemaphoreGive(s_face_mutex);
        set_message(msg_buf, msg_len, "人脸录入失败，请重试");
        return err;
    }

    int count = s_recognizer->get_num_feats();
    portENTER_CRITICAL(&s_count_lock);
    s_enrolled_count = count;
    portEXIT_CRITICAL(&s_count_lock);
    s_event_latched = false;
    s_face_lost_polls = 0;

    xSemaphoreGive(s_face_mutex);
    if (msg_buf != NULL && msg_len > 0) {
        snprintf(msg_buf, msg_len, "录入成功，当前共 %d 张人脸", count);
    }
    ESP_LOGI(TAG, "Enrolled face, total=%d", count);
    return ESP_OK;
}

extern "C" esp_err_t face_recog_clear_all(void)
{
    if (!s_initialized) {
        return ESP_ERR_INVALID_STATE;
    }

    if (xSemaphoreTake(s_face_mutex, pdMS_TO_TICKS(5000)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    esp_err_t err = s_recognizer->clear_all_feats();
    if (err == ESP_OK) {
        portENTER_CRITICAL(&s_count_lock);
        s_enrolled_count = 0;
        portEXIT_CRITICAL(&s_count_lock);
        s_event_latched = false;
        s_face_lost_polls = 0;
    }

    xSemaphoreGive(s_face_mutex);
    return err;
}

extern "C" void face_recog_get_last(int *faces, int *score_x100, int *age_ms)
{
    int64_t last = s_last_poll_us;
    if (faces != NULL) {
        *faces = s_last_faces;
    }
    if (score_x100 != NULL) {
        *score_x100 = s_last_score_x100;
    }
    if (age_ms != NULL) {
        *age_ms = last == 0 ? -1 : (int)((esp_timer_get_time() - last) / 1000);
    }
}

extern "C" int face_recog_threshold_x100(void)
{
    return (int)(FACE_MATCH_THRESHOLD * 100.0f + 0.5f);
}

extern "C" int face_recog_enrolled_count(void)
{
    portENTER_CRITICAL(&s_count_lock);
    int count = s_enrolled_count;
    portEXIT_CRITICAL(&s_count_lock);
    return count;
}
