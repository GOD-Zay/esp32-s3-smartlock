#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Initialize NimBLE, saved IRKs, and continuous BLE proximity scanning.
 */
esp_err_t ble_ibeacon_scan_init(void);

/**
 * @brief Return true if a bonded iPhone or fallback iBeacon is near within window_sec.
 */
bool ble_ibeacon_is_valid(uint32_t window_sec);

/**
 * @brief Clear cached BLE verification state after an unlock cycle.
 */
void ble_ibeacon_clear(void);

/**
 * @brief Enable or disable BLE scanning and cached verification.
 */
esp_err_t ble_ibeacon_set_enabled(bool enabled);

/**
 * @brief Advertise as ESP32-SmartLock and request bonding for duration_sec.
 */
esp_err_t ble_ibeacon_start_pairing(uint32_t duration_sec);

/**
 * @brief Clear persisted IRKs and NimBLE bonding records.
 */
esp_err_t ble_ibeacon_clear_bonds(void);

/**
 * @brief Persist the close-range RSSI threshold in the range -85..-35 dBm.
 */
esp_err_t ble_ibeacon_set_rssi_threshold(int8_t threshold_dbm);

/**
 * @brief Return the active close-range RSSI threshold.
 */
int8_t ble_ibeacon_get_rssi_threshold(void);

/**
 * @brief Return the number of persisted iPhone IRKs.
 */
int ble_ibeacon_get_bonded_count(void);

/**
 * @brief Return the latest bonded-phone RSSI, or -127 if unseen for 10 seconds.
 */
int8_t ble_ibeacon_get_last_rssi(void);

/**
 * @brief Return true while pairing advertising is active or pairing is in progress.
 */
bool ble_ibeacon_is_pairing(void);

/**
 * @brief Return true while a bonded owner connection is active.
 */
bool ble_ibeacon_is_connected(void);

#ifdef __cplusplus
}
#endif
