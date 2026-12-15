#include "camera_ctrl.h"
#include "camera_pins.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "driver/gpio.h"
#include "driver/ledc.h"
#include "esp_camera.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "img_converters.h"
#include "mbedtls/base64.h"
#include "nvs.h"

#define CAMERA_FRAME_WIDTH 320
#define CAMERA_FRAME_HEIGHT 240
#define CAMERA_FRAME_BYTES (CAMERA_FRAME_WIDTH * CAMERA_FRAME_HEIGHT * 2)
#define CAMERA_RGB_BYTES (CAMERA_FRAME_WIDTH * CAMERA_FRAME_HEIGHT * 3)

#define CAMERA_NVS_NAMESPACE "cam_cfg"
#define CAMERA_NVS_FLIP_KEY  "flip180"

static const char *TAG = "camera_ctrl";
static SemaphoreHandle_t s_camera_mutex;
static SemaphoreHandle_t s_jpeg_scratch_mutex;
static SemaphoreHandle_t s_rgb_scratch_mutex;
static uint8_t *s_jpeg_scratch;
static uint8_t *s_rgb_scratch;
static bool s_flip180 = true;
static int s_current_preset = -1;
static unsigned int s_consecutive_fail_count;

static void load_flip180(void)
{
    nvs_handle_t nvs;
    if (nvs_open(CAMERA_NVS_NAMESPACE, NVS_READONLY, &nvs) == ESP_OK) {
        uint8_t val = 1;
        if (nvs_get_u8(nvs, CAMERA_NVS_FLIP_KEY, &val) == ESP_OK) {
            s_flip180 = (val != 0);
        }
        nvs_close(nvs);
    }
}

static int camera_apply_preset_to_sensor(sensor_t *s, int preset)
{
    uint8_t clkrc;
    gainceiling_t gainceiling;
    int ae_level;

    switch (preset) {
    case 0:
        clkrc = 0x07;
        gainceiling = GAINCEILING_2X;
        ae_level = 0;
        break;
    case 1:
        clkrc = 0x0F;
        gainceiling = GAINCEILING_2X;
        ae_level = 1;
        break;
    case 2:
        clkrc = 0x07;
        gainceiling = GAINCEILING_16X;
        ae_level = 2;
        break;
    case 3:
        clkrc = 0x03;
        gainceiling = GAINCEILING_2X;
        ae_level = 0;
        break;
    default:
        return -1;
    }

    int result = 0;
    result |= s->set_reg(s, 0x0011, 0xFF, clkrc);
    result |= s->set_gainceiling(s, gainceiling);
    result |= s->set_aec2(s, 1);
    result |= s->set_ae_level(s, ae_level);
    result |= s->set_reg(s, 0x0113, 0x20, 0x20);
    return result;
}

static esp_err_t camera_hw_start_locked(void)
{
    camera_config_t config = {
        .pin_pwdn = CAM_PIN_PWDN,
        .pin_reset = CAM_PIN_RESET,
        .pin_xclk = CAM_PIN_XCLK,
        .pin_sccb_sda = CAM_PIN_SIOD,
        .pin_sccb_scl = CAM_PIN_SIOC,

        .pin_d7 = CAM_PIN_D7,
        .pin_d6 = CAM_PIN_D6,
        .pin_d5 = CAM_PIN_D5,
        .pin_d4 = CAM_PIN_D4,
        .pin_d3 = CAM_PIN_D3,
        .pin_d2 = CAM_PIN_D2,
        .pin_d1 = CAM_PIN_D1,
        .pin_d0 = CAM_PIN_D0,
        .pin_vsync = CAM_PIN_VSYNC,
        .pin_href = CAM_PIN_HREF,
        .pin_pclk = CAM_PIN_PCLK,

        .xclk_freq_hz = 24000000,
        .ledc_timer = LEDC_TIMER_1,
        .ledc_channel = LEDC_CHANNEL_1,

        .pixel_format = PIXFORMAT_YUV422,
        .frame_size = FRAMESIZE_QVGA,
        .jpeg_quality = 12,
        .fb_count = 1,
        .fb_location = CAMERA_FB_IN_PSRAM,
        .grab_mode = CAMERA_GRAB_WHEN_EMPTY,
    };

    esp_err_t err = esp_camera_init(&config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_camera_init failed: %s (0x%x)", esp_err_to_name(err), err);
        return err;
    }

    sensor_t *s = esp_camera_sensor_get();
    if (s == NULL) {
        ESP_LOGE(TAG, "Camera initialized without a sensor");
        return ESP_FAIL;
    }

    int result = 0;
    result |= s->set_whitebal(s, 1);
    result |= s->set_awb_gain(s, 1);
    result |= s->set_wb_mode(s, 0);
    result |= s->set_exposure_ctrl(s, 1);
    result |= s->set_aec2(s, 1);
    result |= s->set_ae_level(s, 1);
    result |= s->set_gain_ctrl(s, 1);
    result |= s->set_gainceiling(s, GAINCEILING_4X);
    result |= s->set_bpc(s, 1);
    result |= s->set_wpc(s, 1);
    result |= s->set_raw_gma(s, 1);
    result |= s->set_lenc(s, 1);
    result |= s->set_contrast(s, 0);
    result |= s->set_saturation(s, 0);
    result |= s->set_vflip(s, s_flip180 ? 1 : 0);
    result |= s->set_hmirror(s, s_flip180 ? 1 : 0);
    result |= s->set_reg(s, 0x0113, 0x20, 0x20);

    if (result != 0) {
        ESP_LOGW(TAG, "One or more initial camera sensor settings failed");
    }

    if (s_current_preset >= 0 &&
        camera_apply_preset_to_sensor(s, s_current_preset) != 0) {
        ESP_LOGW(TAG, "Failed to restore camera preset %d", s_current_preset);
    }

    ESP_LOGI(TAG, "OV2640 YUV422 QVGA ready! PID=0x%04x VER=0x%02x flip180=%d preset=%d",
             s->id.PID, s->id.VER, s_flip180 ? 1 : 0, s_current_preset);
    return ESP_OK;
}

static esp_err_t camera_hw_reset_locked(void)
{
    esp_err_t deinit_err = esp_camera_deinit();
    if (deinit_err != ESP_OK) {
        ESP_LOGW(TAG, "esp_camera_deinit failed during recovery: %s",
                 esp_err_to_name(deinit_err));
    }

    gpio_config_t reset_config = {
        .pin_bit_mask = 1ULL << CAM_PIN_RESET,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    esp_err_t err = gpio_config(&reset_config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to configure camera reset GPIO: %s", esp_err_to_name(err));
        return err;
    }

    err = gpio_set_level(CAM_PIN_RESET, 0);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to assert camera reset GPIO: %s", esp_err_to_name(err));
        return err;
    }
    vTaskDelay(pdMS_TO_TICKS(40));
    err = gpio_set_level(CAM_PIN_RESET, 1);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to release camera reset GPIO: %s", esp_err_to_name(err));
        return err;
    }
    vTaskDelay(pdMS_TO_TICKS(40));

    ESP_LOGW(TAG, "Restarting camera hardware after reset pulse");
    return camera_hw_start_locked();
}

static void camera_note_capture_failure_locked(void)
{
    s_consecutive_fail_count++;
    if (s_consecutive_fail_count < 3) {
        return;
    }

    s_consecutive_fail_count = 0;
    ESP_LOGW(TAG, "Camera capture failed 3 consecutive times; resetting hardware");
    esp_err_t err = camera_hw_reset_locked();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Camera hardware recovery failed: %s", esp_err_to_name(err));
    }
}

static inline uint8_t clamp_rgb_component(int value)
{
    if (value < 0) {
        return 0;
    }
    if (value > 255) {
        return 255;
    }
    return (uint8_t)value;
}

static void yuv422_to_rgb888_direct(const uint8_t *yuv, uint8_t *rgb, size_t pixel_count)
{
    const size_t pair_count = pixel_count / 2;

    for (size_t i = 0; i < pair_count; i++) {
        const int y0 = (int)yuv[0] - 16;
        const int u = (int)yuv[1] - 128;
        const int y1 = (int)yuv[2] - 16;
        const int v = (int)yuv[3] - 128;

        rgb[0] = clamp_rgb_component((298 * y0 + 409 * v + 128) >> 8);
        rgb[1] = clamp_rgb_component((298 * y0 - 100 * u - 208 * v + 128) >> 8);
        rgb[2] = clamp_rgb_component((298 * y0 + 516 * u + 128) >> 8);
        rgb[3] = clamp_rgb_component((298 * y1 + 409 * v + 128) >> 8);
        rgb[4] = clamp_rgb_component((298 * y1 - 100 * u - 208 * v + 128) >> 8);
        rgb[5] = clamp_rgb_component((298 * y1 + 516 * u + 128) >> 8);

        yuv += 4;
        rgb += 6;
    }
}

static void yuv422_denoise_chroma_vertical(uint8_t *buf, size_t width, size_t height)
{
    if (buf == NULL || width < 2 || height < 3 || width > CAMERA_FRAME_WIDTH) {
        return;
    }

    const size_t row_stride = width * 2;
    uint8_t original_rows[5][CAMERA_FRAME_WIDTH];

    for (size_t row = 0; row < height; row++) {
        uint8_t *row_buf = buf + row * row_stride;
        uint8_t *original_row = original_rows[row % 5];
        for (size_t col = 0; col < width; col++) {
            original_row[col] = row_buf[col * 2 + 1];
        }

        for (size_t col = 0; col < width; col++) {
            unsigned int sum = 0;
            for (int offset = -2; offset <= 2; offset++) {
                int source_row = (int)row + offset;
                if (source_row < 0) {
                    source_row = 0;
                } else if (source_row >= (int)height) {
                    source_row = (int)height - 1;
                }

                uint8_t chroma;
                if ((size_t)source_row <= row) {
                    chroma = original_rows[(size_t)source_row % 5][col];
                } else {
                    chroma = buf[(size_t)source_row * row_stride + col * 2 + 1];
                }
                sum += chroma;
            }
            row_buf[col * 2 + 1] = (uint8_t)((sum + 2) / 5);
        }
    }
}

static esp_err_t camera_ctrl_init_buffers(void)
{
    if (s_jpeg_scratch_mutex == NULL) {
        s_jpeg_scratch_mutex = xSemaphoreCreateMutex();
    }
    if (s_rgb_scratch_mutex == NULL) {
        s_rgb_scratch_mutex = xSemaphoreCreateMutex();
    }
    if (s_jpeg_scratch_mutex == NULL || s_rgb_scratch_mutex == NULL) {
        ESP_LOGE(TAG, "Failed to create frame scratch mutexes");
        return ESP_ERR_NO_MEM;
    }

    if (s_jpeg_scratch == NULL) {
        s_jpeg_scratch =
            (uint8_t *)heap_caps_malloc(CAMERA_FRAME_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    if (s_rgb_scratch == NULL) {
        s_rgb_scratch =
            (uint8_t *)heap_caps_malloc(CAMERA_FRAME_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    if (s_jpeg_scratch == NULL || s_rgb_scratch == NULL) {
        heap_caps_free(s_jpeg_scratch);
        heap_caps_free(s_rgb_scratch);
        s_jpeg_scratch = NULL;
        s_rgb_scratch = NULL;
        ESP_LOGE(TAG, "Failed to allocate %u-byte PSRAM frame scratch buffers",
                 (unsigned)CAMERA_FRAME_BYTES);
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

esp_err_t camera_ctrl_init(void)
{
    if (s_camera_mutex == NULL) {
        s_camera_mutex = xSemaphoreCreateMutex();
        if (s_camera_mutex == NULL) {
            ESP_LOGE(TAG, "Failed to create camera mutex");
            return ESP_ERR_NO_MEM;
        }
    }

    esp_err_t err = camera_ctrl_init_buffers();
    if (err != ESP_OK) {
        return err;
    }

    load_flip180();
    return camera_hw_start_locked();
}

esp_err_t camera_ctrl_hard_reset(void)
{
    if (s_camera_mutex == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    if (xSemaphoreTake(s_camera_mutex, portMAX_DELAY) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    esp_err_t err = camera_hw_reset_locked();
    xSemaphoreGive(s_camera_mutex);
    return err;
}

esp_err_t camera_ctrl_set_flip180(bool enable)
{
    if (s_camera_mutex == NULL) {
        return ESP_ERR_INVALID_STATE;
    }

    if (xSemaphoreTake(s_camera_mutex, portMAX_DELAY) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    sensor_t *s = esp_camera_sensor_get();
    int res = 0;
    if (s != NULL) {
        res |= s->set_vflip(s, enable ? 1 : 0);
        res |= s->set_hmirror(s, enable ? 1 : 0);
    }
    xSemaphoreGive(s_camera_mutex);

    if (res != 0) {
        return ESP_FAIL;
    }

    s_flip180 = enable;
    nvs_handle_t nvs;
    if (nvs_open(CAMERA_NVS_NAMESPACE, NVS_READWRITE, &nvs) == ESP_OK) {
        nvs_set_u8(nvs, CAMERA_NVS_FLIP_KEY, enable ? 1 : 0);
        nvs_commit(nvs);
        nvs_close(nvs);
    }
    ESP_LOGI(TAG, "Camera 180-deg flip set to %d", enable ? 1 : 0);
    return ESP_OK;
}

bool camera_ctrl_get_flip180(void)
{
    return s_flip180;
}

esp_err_t camera_ctrl_apply_preset(int preset)
{
    if (preset < 0 || preset > 3) {
        return ESP_ERR_INVALID_ARG;
    }

    if (s_camera_mutex == NULL) {
        ESP_LOGE(TAG, "Camera is not initialized");
        return ESP_ERR_INVALID_STATE;
    }

    if (xSemaphoreTake(s_camera_mutex, portMAX_DELAY) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    sensor_t *s = esp_camera_sensor_get();
    if (s == NULL) {
        xSemaphoreGive(s_camera_mutex);
        return ESP_ERR_INVALID_STATE;
    }

    int result = camera_apply_preset_to_sensor(s, preset);

    if (result != 0) {
        xSemaphoreGive(s_camera_mutex);
        ESP_LOGE(TAG, "Failed to apply camera preset %d", preset);
        return ESP_FAIL;
    }

    s_current_preset = preset;
    xSemaphoreGive(s_camera_mutex);
    ESP_LOGI(TAG, "Applied camera preset %d", preset);
    return ESP_OK;
}

esp_err_t camera_ctrl_capture_jpeg(uint8_t **out_buf, size_t *out_len, int quality)
{
    if (out_buf == NULL || out_len == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    *out_buf = NULL;
    *out_len = 0;

    if (s_camera_mutex == NULL) {
        ESP_LOGE(TAG, "Camera is not initialized");
        return ESP_ERR_INVALID_STATE;
    }

    if (xSemaphoreTake(s_jpeg_scratch_mutex, portMAX_DELAY) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    if (xSemaphoreTake(s_camera_mutex, portMAX_DELAY) != pdTRUE) {
        xSemaphoreGive(s_jpeg_scratch_mutex);
        return ESP_ERR_TIMEOUT;
    }

    camera_fb_t *fb = esp_camera_fb_get();
    if (fb == NULL) {
        camera_note_capture_failure_locked();
        xSemaphoreGive(s_jpeg_scratch_mutex);
        xSemaphoreGive(s_camera_mutex);
        ESP_LOGE(TAG, "Camera capture failed (esp_camera_fb_get returned NULL)");
        return ESP_FAIL;
    }
    s_consecutive_fail_count = 0;

    if (fb->format != PIXFORMAT_YUV422 || fb->len > CAMERA_FRAME_BYTES) {
        ESP_LOGE(TAG, "Unexpected camera frame (format=%d len=%u)", fb->format,
                 (unsigned)fb->len);
        esp_camera_fb_return(fb);
        xSemaphoreGive(s_jpeg_scratch_mutex);
        xSemaphoreGive(s_camera_mutex);
        return ESP_ERR_INVALID_STATE;
    }

    if (quality < 1) {
        quality = 1;
    } else if (quality > 100) {
        quality = 100;
    }

    size_t frame_len = fb->len;
    size_t frame_width = fb->width;
    size_t frame_height = fb->height;
    pixformat_t frame_format = fb->format;
    memcpy(s_jpeg_scratch, fb->buf, frame_len);
    esp_camera_fb_return(fb);
    xSemaphoreGive(s_camera_mutex);

    yuv422_denoise_chroma_vertical(s_jpeg_scratch, frame_width, frame_height);

    uint8_t *jpg_buf = NULL;
    size_t jpg_len = 0;
    bool converted = fmt2jpg(s_jpeg_scratch, frame_len, (uint16_t)frame_width,
                             (uint16_t)frame_height, frame_format, (uint8_t)quality,
                             &jpg_buf, &jpg_len);
    xSemaphoreGive(s_jpeg_scratch_mutex);

    if (!converted || jpg_buf == NULL || jpg_len == 0) {
        free(jpg_buf);
        ESP_LOGE(TAG, "YUV422 to JPEG conversion failed");
        return ESP_FAIL;
    }

    *out_buf = jpg_buf;
    *out_len = jpg_len;
    return ESP_OK;
}

esp_err_t camera_ctrl_capture_rgb888(uint8_t *rgb888_buf, int *out_w, int *out_h)
{
    if (rgb888_buf == NULL || out_w == NULL || out_h == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    *out_w = 0;
    *out_h = 0;

    if (s_camera_mutex == NULL) {
        ESP_LOGE(TAG, "Camera is not initialized");
        return ESP_ERR_INVALID_STATE;
    }

    if (xSemaphoreTake(s_rgb_scratch_mutex, portMAX_DELAY) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    if (xSemaphoreTake(s_camera_mutex, portMAX_DELAY) != pdTRUE) {
        xSemaphoreGive(s_rgb_scratch_mutex);
        return ESP_ERR_TIMEOUT;
    }

    camera_fb_t *fb = esp_camera_fb_get();
    if (fb == NULL) {
        camera_note_capture_failure_locked();
        xSemaphoreGive(s_rgb_scratch_mutex);
        xSemaphoreGive(s_camera_mutex);
        ESP_LOGE(TAG, "Camera capture failed (esp_camera_fb_get returned NULL)");
        return ESP_FAIL;
    }
    s_consecutive_fail_count = 0;

    if (fb->format != PIXFORMAT_YUV422) {
        ESP_LOGE(TAG, "Unexpected camera format: %d", fb->format);
        esp_camera_fb_return(fb);
        xSemaphoreGive(s_rgb_scratch_mutex);
        xSemaphoreGive(s_camera_mutex);
        return ESP_ERR_INVALID_STATE;
    }

    if (fb->len > CAMERA_FRAME_BYTES) {
        ESP_LOGE(TAG, "Camera frame is too large: %u bytes", (unsigned)fb->len);
        esp_camera_fb_return(fb);
        xSemaphoreGive(s_rgb_scratch_mutex);
        xSemaphoreGive(s_camera_mutex);
        return ESP_ERR_INVALID_SIZE;
    }

    size_t frame_len = fb->len;
    size_t frame_width = fb->width;
    size_t frame_height = fb->height;
    memcpy(s_rgb_scratch, fb->buf, frame_len);
    esp_camera_fb_return(fb);
    xSemaphoreGive(s_camera_mutex);

    yuv422_denoise_chroma_vertical(s_rgb_scratch, frame_width, frame_height);
    yuv422_to_rgb888_direct(s_rgb_scratch, rgb888_buf, frame_width * frame_height);
    xSemaphoreGive(s_rgb_scratch_mutex);

    *out_w = (int)frame_width;
    *out_h = (int)frame_height;
    return ESP_OK;
}

esp_err_t camera_ctrl_capture_and_dump_once(void)
{
    uint8_t *jpg_buf = NULL;
    size_t jpg_len = 0;
    esp_err_t err = camera_ctrl_capture_jpeg(&jpg_buf, &jpg_len, 80);
    if (err != ESP_OK) {
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Encoded JPEG: %u bytes (head=%02X %02X)",
             (unsigned)jpg_len, jpg_buf[0], jpg_buf[1]);

    size_t b64_cap = ((jpg_len + 2) / 3) * 4 + 4;
    unsigned char *b64_buf = malloc(b64_cap);
    if (!b64_buf) {
        free(jpg_buf);
        ESP_LOGE(TAG, "Out of memory for base64 buffer");
        return ESP_ERR_NO_MEM;
    }

    size_t b64_len = 0;
    int rc = mbedtls_base64_encode(b64_buf, b64_cap, &b64_len, jpg_buf, jpg_len);
    free(jpg_buf);

    if (rc != 0) {
        free(b64_buf);
        ESP_LOGE(TAG, "mbedtls_base64_encode failed: %d", rc);
        return ESP_FAIL;
    }

    printf("\n<<<CAM_JPG_BEGIN>>>\n");
    size_t pos = 0;
    int line_count = 0;
    while (pos < b64_len) {
        size_t chunk = b64_len - pos;
        if (chunk > 120) {
            chunk = 120;
        }
        fwrite(b64_buf + pos, 1, chunk, stdout);
        putchar('\n');
        pos += chunk;
        line_count++;
        if ((line_count % 4) == 0) {
            fflush(stdout);
            vTaskDelay(pdMS_TO_TICKS(5));
        }
    }
    printf("<<<CAM_JPG_END>>>\n");
    fflush(stdout);

    free(b64_buf);
    return ESP_OK;
}
