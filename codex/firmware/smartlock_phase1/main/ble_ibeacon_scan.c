#include "ble_ibeacon_scan.h"

#include <ctype.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/semphr.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs.h"
#include "psa/crypto.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "usb_preview.h"

static const char *TAG = "ble_ibeacon";

#define IRK_NAMESPACE "ble_irk"
#define IRK_MAX_SLOTS 4
#define IRK_LEN 16
#define DEFAULT_RSSI_THRESHOLD (-58)
#define OWNER_LOG_INTERVAL_US 2500000LL
#define LAST_RSSI_FRESH_US 10000000LL
#define PAIRING_DEVICE_NAME "ESP32-SmartLock"

static uint8_t s_target_uuid[16];
static uint8_t s_own_addr_type;
static portMUX_TYPE s_ble_lock = portMUX_INITIALIZER_UNLOCKED;
static bool s_ble_verified;
static bool s_scan_enabled = true;
static bool s_host_synced;
static bool s_pairing;
static int8_t s_rssi_threshold = DEFAULT_RSSI_THRESHOLD;
static int8_t s_last_rssi = -127;
static int64_t s_last_seen_us;
static int64_t s_last_owner_log_us;
static uint8_t s_irks[IRK_MAX_SLOTS][IRK_LEN];
static uint8_t s_bonded_count;
static ble_addr_t s_peer_id_addrs[IRK_MAX_SLOTS];
static uint8_t s_peer_id_count;
static SemaphoreHandle_t s_bond_lock;
static bool s_initialized;
static uint16_t s_owner_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static esp_timer_handle_t s_owner_rssi_timer;

static const ble_uuid128_t s_pairing_service_uuid =
    BLE_UUID128_INIT(0x50, 0xea, 0xda, 0x30, 0x88, 0x83, 0xb8, 0x9f,
                     0x60, 0x4f, 0x15, 0xf3, 0x01, 0x00, 0xc9, 0x8e);
static const ble_uuid128_t s_pairing_characteristic_uuid =
    BLE_UUID128_INIT(0x50, 0xea, 0xda, 0x30, 0x88, 0x83, 0xb8, 0x9f,
                     0x60, 0x4f, 0x15, 0xf3, 0x02, 0x00, 0xc9, 0x8e);
static const ble_uuid16_t s_hid_service_uuid = BLE_UUID16_INIT(0x1812);
static const ble_uuid16_t s_hid_information_uuid = BLE_UUID16_INIT(0x2A4A);
static uint8_t s_pairing_characteristic_value = 0x01;
static const uint8_t s_hid_information_value[] = {0x11, 0x01, 0x00, 0x02};

static int ble_gap_event_cb(struct ble_gap_event *event, void *arg);
void ble_store_config_init(void);
static esp_err_t start_ble_scan(void);
static void start_background_adv_if_needed(void);

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = (char)tolower((unsigned char)c);
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    return -1;
}

static bool parse_uuid_hex(const char *hex, uint8_t out[16])
{
    size_t idx = 0;
    for (size_t i = 0; hex[i] != '\0' && idx < IRK_LEN; i++) {
        if (hex[i] == '-') {
            continue;
        }
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[idx++] = (uint8_t)((hi << 4) | lo);
        i++;
    }
    return idx == IRK_LEN;
}

static bool threshold_is_valid(int threshold)
{
    return threshold >= -85 && threshold <= -35;
}

static bool is_resolvable_private_address(const ble_addr_t *addr)
{
    return addr->type == BLE_ADDR_RANDOM &&
           (addr->val[5] & 0xc0) == 0x40;
}

static bool peer_identity_matches_address(const uint8_t addr[6])
{
    bool matches = false;

    portENTER_CRITICAL(&s_ble_lock);
    for (uint8_t i = 0; i < s_peer_id_count; i++) {
        if (memcmp(s_peer_id_addrs[i].val, addr, 6) == 0) {
            matches = true;
            break;
        }
    }
    portEXIT_CRITICAL(&s_ble_lock);
    return matches;
}

static void remember_peer_identity_address(const ble_addr_t *addr)
{
    portENTER_CRITICAL(&s_ble_lock);
    for (uint8_t i = 0; i < s_peer_id_count; i++) {
        if (memcmp(s_peer_id_addrs[i].val, addr->val, 6) == 0) {
            portEXIT_CRITICAL(&s_ble_lock);
            return;
        }
    }
    if (s_peer_id_count < IRK_MAX_SLOTS) {
        s_peer_id_addrs[s_peer_id_count++] = *addr;
    }
    portEXIT_CRITICAL(&s_ble_lock);
}

static bool irk_matches_with_key(const uint8_t key[IRK_LEN], const uint8_t addr[6])
{
    static const uint8_t plaintext_prefix[16] = {0};
    uint8_t plaintext[16];
    uint8_t ciphertext[16];

    memcpy(plaintext, plaintext_prefix, sizeof(plaintext));
    plaintext[13] = addr[5];
    plaintext[14] = addr[4];
    plaintext[15] = addr[3];

    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECB_NO_PADDING);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, 128);

    psa_status_t status = psa_import_key(&attributes, key, IRK_LEN, &key_id);
    psa_reset_key_attributes(&attributes);
    if (status != PSA_SUCCESS) {
        return false;
    }

    size_t output_len = 0;
    status = psa_cipher_encrypt(key_id, PSA_ALG_ECB_NO_PADDING,
                                plaintext, sizeof(plaintext),
                                ciphertext, sizeof(ciphertext), &output_len);
    (void)psa_destroy_key(key_id);

    return status == PSA_SUCCESS && output_len == sizeof(ciphertext) &&
           ciphertext[13] == addr[2] &&
           ciphertext[14] == addr[1] &&
           ciphertext[15] == addr[0];
}

static bool irk_matches_address(const uint8_t addr[6])
{
    uint8_t irks[IRK_MAX_SLOTS][IRK_LEN];
    uint8_t count;

    portENTER_CRITICAL(&s_ble_lock);
    count = s_bonded_count;
    memcpy(irks, s_irks, sizeof(irks));
    portEXIT_CRITICAL(&s_ble_lock);

    for (uint8_t i = 0; i < count; i++) {
        uint8_t reversed[IRK_LEN];
        for (size_t j = 0; j < IRK_LEN; j++) {
            reversed[j] = irks[i][IRK_LEN - 1 - j];
        }

        /* Check both orders so IRK persistence cannot be broken by endianness. */
        if (irk_matches_with_key(irks[i], addr) ||
            irk_matches_with_key(reversed, addr)) {
            return true;
        }
    }
    return false;
}

static bool address_matches_saved_irk(const ble_addr_t *addr)
{
    return is_resolvable_private_address(addr) &&
           irk_matches_address(addr->val);
}

static void load_bonded_peer_identity_addresses(void)
{
    ble_addr_t peer_addrs[IRK_MAX_SLOTS] = {0};
    int num_peers = 0;
    int rc = ble_store_util_bonded_peers(peer_addrs, &num_peers, IRK_MAX_SLOTS);
    if (rc != 0) {
        ESP_LOGW(TAG, "Bonded peer address load failed: rc=%d", rc);
        return;
    }

    uint8_t count = (uint8_t)(num_peers > IRK_MAX_SLOTS ?
                              IRK_MAX_SLOTS : num_peers);
    portENTER_CRITICAL(&s_ble_lock);
    memset(s_peer_id_addrs, 0, sizeof(s_peer_id_addrs));
    memcpy(s_peer_id_addrs, peer_addrs, count * sizeof(peer_addrs[0]));
    s_peer_id_count = count;
    portEXIT_CRITICAL(&s_ble_lock);

    ESP_LOGI(TAG, "Loaded %u bonded peer identity address(es)", (unsigned)count);
}

static esp_err_t load_irks_from_nvs(void)
{
    nvs_handle_t handle;
    uint8_t loaded[IRK_MAX_SLOTS][IRK_LEN] = {0};
    uint8_t loaded_count = 0;

    esp_err_t err = nvs_open(IRK_NAMESPACE, NVS_READONLY, &handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    if (err != ESP_OK) {
        return err;
    }

    for (uint8_t slot = 0; slot < IRK_MAX_SLOTS; slot++) {
        char key[8];
        uint8_t irk[IRK_LEN];
        size_t length = sizeof(irk);
        snprintf(key, sizeof(key), "irk%u", (unsigned)slot);
        err = nvs_get_blob(handle, key, irk, &length);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            continue;
        }
        if (err != ESP_OK || length != IRK_LEN) {
            ESP_LOGW(TAG, "Ignoring invalid IRK slot %u: %s", (unsigned)slot,
                     esp_err_to_name(err));
            continue;
        }
        memcpy(loaded[loaded_count++], irk, IRK_LEN);
    }
    nvs_close(handle);

    portENTER_CRITICAL(&s_ble_lock);
    memset(s_irks, 0, sizeof(s_irks));
    memcpy(s_irks, loaded, sizeof(loaded));
    s_bonded_count = loaded_count;
    portEXIT_CRITICAL(&s_ble_lock);
    return ESP_OK;
}

static esp_err_t load_threshold_from_nvs(void)
{
    nvs_handle_t handle;
    int8_t threshold = (int8_t)CONFIG_SMARTLOCK_BLE_RSSI_THRESHOLD;

    esp_err_t err = nvs_open(IRK_NAMESPACE, NVS_READONLY, &handle);
    if (err == ESP_OK) {
        int8_t saved;
        if (nvs_get_i8(handle, "rssi_thr", &saved) == ESP_OK &&
            threshold_is_valid(saved)) {
            threshold = saved;
        }
        nvs_close(handle);
    } else if (err != ESP_ERR_NVS_NOT_FOUND) {
        return err;
    }

    portENTER_CRITICAL(&s_ble_lock);
    s_rssi_threshold = threshold;
    portEXIT_CRITICAL(&s_ble_lock);
    return ESP_OK;
}

static esp_err_t save_peer_irk(const uint8_t irk[IRK_LEN])
{
    if (s_bond_lock == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    if (xSemaphoreTake(s_bond_lock, pdMS_TO_TICKS(1000)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    uint8_t count;
    portENTER_CRITICAL(&s_ble_lock);
    count = s_bonded_count;
    for (uint8_t i = 0; i < count; i++) {
        if (memcmp(s_irks[i], irk, IRK_LEN) == 0) {
            portEXIT_CRITICAL(&s_ble_lock);
            xSemaphoreGive(s_bond_lock);
            return ESP_OK;
        }
    }
    portEXIT_CRITICAL(&s_ble_lock);

    if (count >= IRK_MAX_SLOTS) {
        xSemaphoreGive(s_bond_lock);
        return ESP_ERR_NO_MEM;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(IRK_NAMESPACE, NVS_READWRITE, &handle);
    if (err == ESP_OK) {
        char key[8];
        snprintf(key, sizeof(key), "irk%u", (unsigned)count);
        err = nvs_set_blob(handle, key, irk, IRK_LEN);
        if (err == ESP_OK) {
            err = nvs_set_u8(handle, "count", (uint8_t)(count + 1));
        }
        if (err == ESP_OK) {
            err = nvs_commit(handle);
        }
        nvs_close(handle);
    }

    if (err == ESP_OK) {
        portENTER_CRITICAL(&s_ble_lock);
        memcpy(s_irks[count], irk, IRK_LEN);
        s_bonded_count = (uint8_t)(count + 1);
        portEXIT_CRITICAL(&s_ble_lock);
    }

    xSemaphoreGive(s_bond_lock);
    return err;
}

static esp_err_t erase_saved_irks(void)
{
    nvs_handle_t handle;
    esp_err_t err = nvs_open(IRK_NAMESPACE, NVS_READWRITE, &handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    if (err != ESP_OK) {
        return err;
    }

    for (uint8_t slot = 0; slot < IRK_MAX_SLOTS; slot++) {
        char key[8];
        snprintf(key, sizeof(key), "irk%u", (unsigned)slot);
        esp_err_t erase_err = nvs_erase_key(handle, key);
        if (erase_err != ESP_OK && erase_err != ESP_ERR_NVS_NOT_FOUND) {
            err = erase_err;
        }
    }
    if (err == ESP_OK) {
        esp_err_t count_err = nvs_set_u8(handle, "count", 0);
        if (count_err != ESP_OK) {
            err = count_err;
        }
    }
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);
    return err;
}

static void update_owner_proximity(int8_t rssi, int64_t now_us)
{
    int8_t threshold;
    portENTER_CRITICAL(&s_ble_lock);
    threshold = s_rssi_threshold;
    s_last_rssi = rssi;
    s_last_seen_us = now_us;
    s_ble_verified = rssi >= threshold;
    portEXIT_CRITICAL(&s_ble_lock);

    if ((now_us - s_last_owner_log_us) >= OWNER_LOG_INTERVAL_US) {
        char message[128];
        if (rssi >= threshold) {
            snprintf(message, sizeof(message),
                     "主人手机靠近: RSSI=%d dBm (通过, 阈值=%d)", rssi, threshold);
        } else {
            snprintf(message, sizeof(message),
                     "主人手机距离过远: RSSI=%d dBm (需 >= %d)", rssi, threshold);
        }
        s_last_owner_log_us = now_us;
        usb_preview_send_log(message);
    }
}

static int configure_pairing_adv_fields(void)
{
    struct ble_hs_adv_fields fields = {0};
    static const ble_uuid16_t hid_uuids[] = {BLE_UUID16_INIT(0x1812)};

    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids16 = (ble_uuid16_t *)hid_uuids;
    fields.num_uuids16 = 1;
    fields.uuids16_is_complete = 1;
    fields.appearance = 0x03C0;
    fields.appearance_is_present = 1;
    fields.name = (uint8_t *)PAIRING_DEVICE_NAME;
    fields.name_len = (uint8_t)strlen(PAIRING_DEVICE_NAME);
    fields.name_is_complete = 1;
    return ble_gap_adv_set_fields(&fields);
}

static void start_background_adv_if_needed(void)
{
    bool host_synced;
    bool scan_enabled;
    bool pairing;
    uint8_t bonded_count;
    uint16_t owner_conn_handle;

    portENTER_CRITICAL(&s_ble_lock);
    host_synced = s_host_synced;
    scan_enabled = s_scan_enabled;
    pairing = s_pairing;
    bonded_count = s_bonded_count;
    owner_conn_handle = s_owner_conn_handle;
    portEXIT_CRITICAL(&s_ble_lock);

    if (!host_synced || !scan_enabled || pairing || bonded_count == 0 ||
        owner_conn_handle != BLE_HS_CONN_HANDLE_NONE || ble_gap_adv_active()) {
        return;
    }

    int rc = configure_pairing_adv_fields();
    if (rc != 0) {
        ESP_LOGW(TAG, "Background advertisement fields failed: rc=%d", rc);
        return;
    }

    struct ble_gap_adv_params adv_params = {
        .conn_mode = BLE_GAP_CONN_MODE_UND,
        .disc_mode = BLE_GAP_DISC_MODE_GEN,
        .itvl_min = 160,
        .itvl_max = 240,
    };
    rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER, &adv_params,
                           ble_gap_event_cb, NULL);
    if (rc == BLE_HS_EALREADY) {
        return;
    }
    if (rc != 0) {
        ESP_LOGW(TAG, "Background advertisement start failed: rc=%d", rc);
        return;
    }
    ESP_LOGI(TAG, "Background HID reconnect advertisement started");
}

static void owner_rssi_timer_cb(void *arg)
{
    (void)arg;

    bool scan_enabled;
    uint16_t conn_handle;
    portENTER_CRITICAL(&s_ble_lock);
    scan_enabled = s_scan_enabled;
    conn_handle = s_owner_conn_handle;
    portEXIT_CRITICAL(&s_ble_lock);

    if (!scan_enabled || conn_handle == BLE_HS_CONN_HANDLE_NONE) {
        return;
    }

    int8_t rssi;
    if (ble_gap_conn_rssi(conn_handle, &rssi) == 0) {
        update_owner_proximity(rssi, esp_timer_get_time());
    }
}

static void process_beacon_fallback(const struct ble_gap_event *event, int64_t now_us)
{
    uint8_t count;
    portENTER_CRITICAL(&s_ble_lock);
    count = s_bonded_count;
    portEXIT_CRITICAL(&s_ble_lock);
    if (count != 0) {
        return;
    }

    struct ble_hs_adv_fields fields;
    int rc = ble_hs_adv_parse_fields(&fields, event->disc.data, event->disc.length_data);
    if (rc != 0 || fields.mfg_data == NULL || fields.mfg_data_len != 25) {
        return;
    }

    const uint8_t *m = fields.mfg_data;
    /* Apple iBeacon header: CompanyID=0x004C (little-endian), Type=0x02, Length=0x15. */
    if (m[0] != 0x4c || m[1] != 0x00 || m[2] != 0x02 || m[3] != 0x15) {
        return;
    }

    const uint8_t *uuid = &m[4];
    uint16_t major = (uint16_t)((m[20] << 8) | m[21]);
    uint16_t minor = (uint16_t)((m[22] << 8) | m[23]);
    bool id_match = memcmp(uuid, s_target_uuid, sizeof(s_target_uuid)) == 0 &&
                    major == (uint16_t)CONFIG_SMARTLOCK_BLE_MAJOR &&
                    minor == (uint16_t)CONFIG_SMARTLOCK_BLE_MINOR;
    if (!id_match) {
        return;
    }

    update_owner_proximity(event->disc.rssi, now_us);
    ESP_LOGI(TAG, "Fallback iBeacon matched: Major=%u Minor=%u RSSI=%d dBm",
             major, minor, event->disc.rssi);
}

static void process_discovery(const struct ble_gap_event *event)
{
    bool enabled;
    portENTER_CRITICAL(&s_ble_lock);
    enabled = s_scan_enabled;
    portEXIT_CRITICAL(&s_ble_lock);
    if (!enabled) {
        return;
    }

    int64_t now_us = esp_timer_get_time();
    if (peer_identity_matches_address(event->disc.addr.val) ||
        (is_resolvable_private_address(&event->disc.addr) &&
         irk_matches_address(event->disc.addr.val))) {
        update_owner_proximity(event->disc.rssi, now_us);
        return;
    }

    process_beacon_fallback(event, now_us);
}

static int pairing_gatt_access(uint16_t conn_handle, uint16_t attr_handle,
                               struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn_handle;
    (void)attr_handle;
    (void)arg;

    if (ctxt->op != BLE_GATT_ACCESS_OP_READ_CHR) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    int rc = os_mbuf_append(ctxt->om, &s_pairing_characteristic_value,
                            sizeof(s_pairing_characteristic_value));
    return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

static int hid_information_gatt_access(uint16_t conn_handle, uint16_t attr_handle,
                                       struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn_handle;
    (void)attr_handle;
    (void)arg;

    if (ctxt->op != BLE_GATT_ACCESS_OP_READ_CHR) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    int rc = os_mbuf_append(ctxt->om, s_hid_information_value,
                            sizeof(s_hid_information_value));
    return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

static const struct ble_gatt_svc_def s_pairing_services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_hid_service_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &s_hid_information_uuid.u,
                .access_cb = hid_information_gatt_access,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC,
            },
            {0},
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_pairing_service_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &s_pairing_characteristic_uuid.u,
                .access_cb = pairing_gatt_access,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC,
            },
            {0},
        },
    },
    {0},
};

static bool handle_encryption_change(uint16_t conn_handle)
{
    struct ble_gap_conn_desc desc;
    int rc = ble_gap_conn_find(conn_handle, &desc);
    if (rc != 0) {
        ESP_LOGW(TAG, "Encrypted connection lookup failed: rc=%d", rc);
        return false;
    }
    remember_peer_identity_address(&desc.peer_id_addr);

    struct ble_store_key_sec key_sec = {
        .peer_addr = desc.peer_id_addr,
        .idx = 0,
    };
    struct ble_store_value_sec value_sec = {0};
    rc = ble_store_read_peer_sec(&key_sec, &value_sec);
    if (rc != 0) {
        ESP_LOGW(TAG, "Peer security record lookup failed: rc=%d", rc);
        return false;
    }
    if (!value_sec.irk_present) {
        ESP_LOGW(TAG, "Peer bonded without an identity resolving key");
        return false;
    }

    esp_err_t err = save_peer_irk(value_sec.irk);
    if (err == ESP_OK) {
        usb_preview_send_log("iPhone 配对成功！IRK 已永久保存");
        rc = ble_gap_terminate(conn_handle, BLE_ERR_REM_USER_CONN_TERM);
        if (rc != 0) {
            ESP_LOGW(TAG, "Pairing connection terminate failed: rc=%d", rc);
        }
        ESP_LOGI(TAG, "Stored iPhone IRK, bonded_count=%d", ble_ibeacon_get_bonded_count());
    } else {
        ESP_LOGE(TAG, "Failed to persist iPhone IRK: %s", esp_err_to_name(err));
    }
    return err == ESP_OK;
}

static void restart_scan_if_needed(void)
{
    bool enabled;
    portENTER_CRITICAL(&s_ble_lock);
    enabled = s_scan_enabled;
    portEXIT_CRITICAL(&s_ble_lock);
    if (enabled && !ble_gap_disc_active()) {
        (void)start_ble_scan();
    }
}

static int ble_gap_event_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;

    switch (event->type) {
    case BLE_GAP_EVENT_DISC:
        process_discovery(event);
        return 0;

    case BLE_GAP_EVENT_DISC_COMPLETE:
        (void)start_ble_scan();
        return 0;

    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            bool pairing;
            portENTER_CRITICAL(&s_ble_lock);
            pairing = s_pairing;
            portEXIT_CRITICAL(&s_ble_lock);

            if (pairing) {
                int rc = ble_gap_security_initiate(event->connect.conn_handle);
                if (rc != 0 && rc != BLE_HS_EALREADY) {
                    ESP_LOGW(TAG, "Security initiation failed: rc=%d", rc);
                }
            } else {
                struct ble_gap_conn_desc desc;
                int rc = ble_gap_conn_find(event->connect.conn_handle, &desc);
                bool matched =
                    rc == 0 &&
                    (peer_identity_matches_address(desc.peer_id_addr.val) ||
                     address_matches_saved_irk(&desc.peer_ota_addr));

                if (matched) {
                    portENTER_CRITICAL(&s_ble_lock);
                    s_owner_conn_handle = event->connect.conn_handle;
                    portEXIT_CRITICAL(&s_ble_lock);

                    rc = ble_gap_security_initiate(event->connect.conn_handle);
                    if (rc != 0 && rc != BLE_HS_EALREADY) {
                        ESP_LOGW(TAG, "Owner security initiation failed: rc=%d", rc);
                    }

                    int8_t rssi;
                    rc = ble_gap_conn_rssi(event->connect.conn_handle, &rssi);
                    if (rc == 0) {
                        update_owner_proximity(rssi, esp_timer_get_time());
                    }
                    if (!ble_gap_disc_active()) {
                        (void)start_ble_scan();
                    }
                    ESP_LOGI(TAG, "Bonded owner reconnected (handle=%u)",
                             (unsigned)event->connect.conn_handle);
                } else {
                    rc = ble_gap_terminate(event->connect.conn_handle,
                                           BLE_ERR_REM_USER_CONN_TERM);
                    if (rc != 0) {
                        ESP_LOGW(TAG, "Unknown central terminate failed: rc=%d", rc);
                    }
                }
            }
        } else {
            portENTER_CRITICAL(&s_ble_lock);
            s_pairing = false;
            portEXIT_CRITICAL(&s_ble_lock);
            start_background_adv_if_needed();
        }
        return 0;

    case BLE_GAP_EVENT_DISCONNECT:
        portENTER_CRITICAL(&s_ble_lock);
        s_pairing = false;
        if (event->disconnect.conn.conn_handle == s_owner_conn_handle) {
            s_owner_conn_handle = BLE_HS_CONN_HANDLE_NONE;
        }
        portEXIT_CRITICAL(&s_ble_lock);
        restart_scan_if_needed();
        start_background_adv_if_needed();
        return 0;

    case BLE_GAP_EVENT_ADV_COMPLETE:
        portENTER_CRITICAL(&s_ble_lock);
        s_pairing = false;
        portEXIT_CRITICAL(&s_ble_lock);
        restart_scan_if_needed();
        start_background_adv_if_needed();
        return 0;

    case BLE_GAP_EVENT_ENC_CHANGE:
        if (event->enc_change.status == 0) {
            bool pairing;
            portENTER_CRITICAL(&s_ble_lock);
            pairing = s_pairing;
            portEXIT_CRITICAL(&s_ble_lock);

            if (pairing) {
                bool saved = handle_encryption_change(event->enc_change.conn_handle);
                portENTER_CRITICAL(&s_ble_lock);
                s_pairing = false;
                portEXIT_CRITICAL(&s_ble_lock);
                if (saved) {
                    start_background_adv_if_needed();
                }
            } else {
                portENTER_CRITICAL(&s_ble_lock);
                s_owner_conn_handle = event->enc_change.conn_handle;
                portEXIT_CRITICAL(&s_ble_lock);

                int8_t rssi;
                if (ble_gap_conn_rssi(event->enc_change.conn_handle, &rssi) == 0) {
                    update_owner_proximity(rssi, esp_timer_get_time());
                }
            }
        } else {
            ESP_LOGW(TAG, "Encryption change failed: status=%d",
                     event->enc_change.status);
        }
        return 0;

    default:
        return 0;
    }
}

static esp_err_t start_ble_scan(void)
{
    bool enabled;
    bool synced;
    portENTER_CRITICAL(&s_ble_lock);
    enabled = s_scan_enabled;
    synced = s_host_synced;
    portEXIT_CRITICAL(&s_ble_lock);
    if (!enabled || !synced) {
        return ESP_OK;
    }

    struct ble_gap_disc_params disc_params = {
        .itvl = 240,    /* 150 ms */
        .window = 72,   /* 45 ms (30% scan duty cycle for smooth Wi-Fi STA coex) */
        .filter_policy = 0,
        .limited = 0,
        .passive = 1,
        .filter_duplicates = 0,
    };

    int rc = ble_gap_disc(s_own_addr_type, BLE_HS_FOREVER, &disc_params,
                          ble_gap_event_cb, NULL);
    if (rc == BLE_HS_EALREADY) {
        return ESP_OK;
    }
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gap_disc failed: rc=%d", rc);
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "NimBLE proximity scan started (threshold=%d dBm, window=%ds)",
             ble_ibeacon_get_rssi_threshold(), CONFIG_SMARTLOCK_BLE_WINDOW_SEC);
    return ESP_OK;
}

static void ble_on_reset(int reason)
{
    portENTER_CRITICAL(&s_ble_lock);
    s_host_synced = false;
    s_pairing = false;
    s_ble_verified = false;
    s_last_seen_us = 0;
    s_owner_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    portEXIT_CRITICAL(&s_ble_lock);
    ESP_LOGW(TAG, "NimBLE reset, reason=%d", reason);
}

static void ble_on_sync(void)
{
    load_bonded_peer_identity_addresses();

    int rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_hs_id_infer_auto failed: rc=%d", rc);
        return;
    }

    portENTER_CRITICAL(&s_ble_lock);
    s_host_synced = true;
    portEXIT_CRITICAL(&s_ble_lock);
    (void)start_ble_scan();
    start_background_adv_if_needed();
}

static void nimble_host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

esp_err_t ble_ibeacon_scan_init(void)
{
    if (s_initialized) {
        return ESP_OK;
    }
    if (!parse_uuid_hex(CONFIG_SMARTLOCK_BLE_UUID_HEX, s_target_uuid)) {
        ESP_LOGE(TAG, "Invalid CONFIG_SMARTLOCK_BLE_UUID_HEX: %s",
                 CONFIG_SMARTLOCK_BLE_UUID_HEX);
        return ESP_ERR_INVALID_ARG;
    }

    s_bond_lock = xSemaphoreCreateMutex();
    if (s_bond_lock == NULL) {
        return ESP_ERR_NO_MEM;
    }

    esp_timer_create_args_t rssi_timer_args = {
        .callback = owner_rssi_timer_cb,
        .arg = NULL,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "ble_owner_rssi",
    };
    esp_err_t err = esp_timer_create(&rssi_timer_args, &s_owner_rssi_timer);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Owner RSSI timer creation failed: %s", esp_err_to_name(err));
        vSemaphoreDelete(s_bond_lock);
        s_bond_lock = NULL;
        return err;
    }
    err = esp_timer_start_periodic(s_owner_rssi_timer, 300 * 1000);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Owner RSSI timer start failed: %s", esp_err_to_name(err));
        esp_timer_delete(s_owner_rssi_timer);
        s_owner_rssi_timer = NULL;
        vSemaphoreDelete(s_bond_lock);
        s_bond_lock = NULL;
        return err;
    }

    err = load_irks_from_nvs();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "IRK load failed: %s", esp_err_to_name(err));
    }
    err = load_threshold_from_nvs();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "RSSI threshold load failed: %s", esp_err_to_name(err));
    }

    err = nimble_port_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nimble_port_init failed: %s", esp_err_to_name(err));
        esp_timer_stop(s_owner_rssi_timer);
        esp_timer_delete(s_owner_rssi_timer);
        s_owner_rssi_timer = NULL;
        vSemaphoreDelete(s_bond_lock);
        s_bond_lock = NULL;
        return err;
    }

    ble_hs_cfg.reset_cb = ble_on_reset;
    ble_hs_cfg.sync_cb = ble_on_sync;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist =
        BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist =
        BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    int rc = ble_gatts_count_cfg(s_pairing_services);
    if (rc == 0) {
        rc = ble_gatts_add_svcs(s_pairing_services);
    }
    if (rc == 0) {
        rc = ble_svc_gap_device_name_set(PAIRING_DEVICE_NAME);
    }
    if (rc != 0) {
        ESP_LOGE(TAG, "Pairing GATT/name initialization failed: rc=%d", rc);
        esp_timer_stop(s_owner_rssi_timer);
        esp_timer_delete(s_owner_rssi_timer);
        s_owner_rssi_timer = NULL;
        vSemaphoreDelete(s_bond_lock);
        s_bond_lock = NULL;
        return ESP_FAIL;
    }

    ble_store_config_init();
    nimble_port_freertos_init(nimble_host_task);
    s_initialized = true;

    ESP_LOGI(TAG,
             "BLE ready: IRK bonds=%d threshold=%d dBm fallback iBeacon=%s",
             ble_ibeacon_get_bonded_count(), ble_ibeacon_get_rssi_threshold(),
             ble_ibeacon_get_bonded_count() == 0 ? "enabled" : "disabled");
    return ESP_OK;
}

bool ble_ibeacon_is_valid(uint32_t window_sec)
{
    int64_t now_us = esp_timer_get_time();
    int64_t window_us = (int64_t)window_sec * 1000000LL;

    portENTER_CRITICAL(&s_ble_lock);
    bool valid = s_scan_enabled && s_ble_verified &&
                 s_last_seen_us != 0 &&
                 (now_us - s_last_seen_us) <= window_us;
    portEXIT_CRITICAL(&s_ble_lock);
    return valid;
}

void ble_ibeacon_clear(void)
{
    portENTER_CRITICAL(&s_ble_lock);
    s_ble_verified = false;
    s_last_seen_us = 0;
    portEXIT_CRITICAL(&s_ble_lock);
}

esp_err_t ble_ibeacon_set_enabled(bool enabled)
{
    bool host_synced;
    uint16_t owner_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    portENTER_CRITICAL(&s_ble_lock);
    s_scan_enabled = enabled;
    if (!enabled) {
        s_ble_verified = false;
        s_last_seen_us = 0;
        s_pairing = false;
        owner_conn_handle = s_owner_conn_handle;
        s_owner_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    }
    host_synced = s_host_synced;
    portEXIT_CRITICAL(&s_ble_lock);

    if (!enabled) {
        if (!host_synced) {
            ESP_LOGI(TAG, "NimBLE BLE scanning and pairing disabled");
            return ESP_OK;
        }

        if (owner_conn_handle != BLE_HS_CONN_HANDLE_NONE) {
            int rc = ble_gap_terminate(owner_conn_handle, BLE_ERR_REM_USER_CONN_TERM);
            if (rc != 0 && rc != BLE_HS_ENOTCONN && rc != BLE_HS_EALREADY) {
                ESP_LOGW(TAG, "Owner disconnect failed: rc=%d", rc);
            }
        }

        int rc = ble_gap_disc_cancel();
        if (rc != 0 && rc != BLE_HS_EALREADY) {
            ESP_LOGW(TAG, "ble_gap_disc_cancel failed: rc=%d", rc);
            return ESP_FAIL;
        }
        if (ble_gap_adv_active()) {
            rc = ble_gap_adv_stop();
            if (rc != 0 && rc != BLE_HS_EALREADY) {
                ESP_LOGW(TAG, "ble_gap_adv_stop failed: rc=%d", rc);
                return ESP_FAIL;
            }
        }
        ESP_LOGI(TAG, "NimBLE BLE scanning and pairing disabled");
        return ESP_OK;
    }

    ESP_LOGI(TAG, "NimBLE BLE scanning enabled");
    if (!host_synced) {
        return ESP_OK;
    }
    esp_err_t err = start_ble_scan();
    start_background_adv_if_needed();
    return err;
}

esp_err_t ble_ibeacon_start_pairing(uint32_t duration_sec)
{
    bool synced;
    bool already_pairing;
    portENTER_CRITICAL(&s_ble_lock);
    synced = s_host_synced;
    already_pairing = s_pairing;
    portEXIT_CRITICAL(&s_ble_lock);

    if (!synced) {
        return ESP_ERR_INVALID_STATE;
    }
    if (already_pairing && ble_gap_adv_active()) {
        return ESP_OK;
    }

    if (ble_gap_adv_active()) {
        int rc = ble_gap_adv_stop();
        if (rc != 0 && rc != BLE_HS_EALREADY) {
            ESP_LOGE(TAG, "Background advertisement stop failed: rc=%d", rc);
            return ESP_FAIL;
        }
    }

    int rc = configure_pairing_adv_fields();
    if (rc != 0) {
        ESP_LOGE(TAG, "Pairing advertisement fields failed: rc=%d", rc);
        return ESP_FAIL;
    }

    struct ble_gap_adv_params adv_params = {
        .conn_mode = BLE_GAP_CONN_MODE_UND,
        .disc_mode = BLE_GAP_DISC_MODE_GEN,
        .itvl_min = 48,
        .itvl_max = 96,
    };
    int32_t duration_ms = BLE_HS_FOREVER;
    if (duration_sec > 0) {
        uint64_t requested_ms = (uint64_t)duration_sec * 1000ULL;
        duration_ms = requested_ms > INT32_MAX ? INT32_MAX : (int32_t)requested_ms;
    }

    portENTER_CRITICAL(&s_ble_lock);
    s_pairing = true;
    portEXIT_CRITICAL(&s_ble_lock);
    rc = ble_gap_adv_start(s_own_addr_type, NULL, duration_ms, &adv_params,
                           ble_gap_event_cb, NULL);
    if (rc != 0) {
        portENTER_CRITICAL(&s_ble_lock);
        s_pairing = false;
        portEXIT_CRITICAL(&s_ble_lock);
        ESP_LOGE(TAG, "Pairing advertisement start failed: rc=%d", rc);
        start_background_adv_if_needed();
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Pairing advertisement started as \"%s\" for %lu seconds",
             PAIRING_DEVICE_NAME, (unsigned long)duration_sec);
    usb_preview_send_log("iPhone 配对模式已开启（120秒）：请在系统蓝牙中连接 ESP32-SmartLock");
    return ESP_OK;
}

esp_err_t ble_ibeacon_clear_bonds(void)
{
    if (s_bond_lock == NULL) {
        return ESP_ERR_INVALID_STATE;
    }

    portENTER_CRITICAL(&s_ble_lock);
    s_pairing = false;
    s_ble_verified = false;
    s_last_seen_us = 0;
    uint16_t owner_conn_handle = s_owner_conn_handle;
    s_owner_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    portEXIT_CRITICAL(&s_ble_lock);

    bool synced;
    portENTER_CRITICAL(&s_ble_lock);
    synced = s_host_synced;
    portEXIT_CRITICAL(&s_ble_lock);
    if (synced) {
        if (owner_conn_handle != BLE_HS_CONN_HANDLE_NONE) {
            int rc = ble_gap_terminate(owner_conn_handle, BLE_ERR_REM_USER_CONN_TERM);
            if (rc != 0 && rc != BLE_HS_ENOTCONN && rc != BLE_HS_EALREADY) {
                ESP_LOGW(TAG, "Owner disconnect during bond clear failed: rc=%d", rc);
            }
        }
        if (ble_gap_adv_active()) {
            int rc = ble_gap_adv_stop();
            if (rc != 0 && rc != BLE_HS_EALREADY) {
                ESP_LOGW(TAG, "Advertisement stop during bond clear failed: rc=%d", rc);
            }
        }
    }

    if (xSemaphoreTake(s_bond_lock, pdMS_TO_TICKS(1000)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }
    esp_err_t err = erase_saved_irks();
    if (err == ESP_OK) {
        portENTER_CRITICAL(&s_ble_lock);
        memset(s_irks, 0, sizeof(s_irks));
        s_bonded_count = 0;
        memset(s_peer_id_addrs, 0, sizeof(s_peer_id_addrs));
        s_peer_id_count = 0;
        s_last_rssi = -127;
        portEXIT_CRITICAL(&s_ble_lock);
    }
    xSemaphoreGive(s_bond_lock);
    if (err != ESP_OK) {
        return err;
    }

    int rc = ble_store_clear();
    if (synced && ble_gap_adv_active()) {
        (void)ble_gap_adv_stop();
    }
    if (rc != 0) {
        ESP_LOGW(TAG, "NimBLE bond store clear failed: rc=%d", rc);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t ble_ibeacon_set_rssi_threshold(int8_t threshold_dbm)
{
    if (!threshold_is_valid(threshold_dbm)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_bond_lock == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    if (xSemaphoreTake(s_bond_lock, pdMS_TO_TICKS(1000)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(IRK_NAMESPACE, NVS_READWRITE, &handle);
    if (err == ESP_OK) {
        err = nvs_set_i8(handle, "rssi_thr", threshold_dbm);
        if (err == ESP_OK) {
            err = nvs_commit(handle);
        }
        nvs_close(handle);
    }

    if (err == ESP_OK) {
        portENTER_CRITICAL(&s_ble_lock);
        s_rssi_threshold = threshold_dbm;
        if (s_ble_verified && s_last_rssi < threshold_dbm) {
            s_ble_verified = false;
        }
        portEXIT_CRITICAL(&s_ble_lock);
    }
    xSemaphoreGive(s_bond_lock);
    return err;
}

int8_t ble_ibeacon_get_rssi_threshold(void)
{
    int8_t threshold;
    portENTER_CRITICAL(&s_ble_lock);
    threshold = s_rssi_threshold;
    portEXIT_CRITICAL(&s_ble_lock);
    return threshold;
}

int ble_ibeacon_get_bonded_count(void)
{
    int count;
    portENTER_CRITICAL(&s_ble_lock);
    count = s_bonded_count;
    portEXIT_CRITICAL(&s_ble_lock);
    return count;
}

int8_t ble_ibeacon_get_last_rssi(void)
{
    int64_t now_us = esp_timer_get_time();
    int8_t rssi = -127;

    portENTER_CRITICAL(&s_ble_lock);
    if (s_scan_enabled && s_last_seen_us != 0 &&
        (now_us - s_last_seen_us) <= LAST_RSSI_FRESH_US) {
        rssi = s_last_rssi;
    }
    portEXIT_CRITICAL(&s_ble_lock);
    return rssi;
}

bool ble_ibeacon_is_pairing(void)
{
    bool pairing;
    portENTER_CRITICAL(&s_ble_lock);
    pairing = s_pairing;
    portEXIT_CRITICAL(&s_ble_lock);
    return pairing;
}

bool ble_ibeacon_is_connected(void)
{
    bool connected;
    portENTER_CRITICAL(&s_ble_lock);
    connected = s_owner_conn_handle != BLE_HS_CONN_HANDLE_NONE;
    portEXIT_CRITICAL(&s_ble_lock);
    return connected;
}
