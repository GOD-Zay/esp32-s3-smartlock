idf_component_register(
    SRCS
        "main.c"
        "servo_ctrl.c"
        "ble_ibeacon_scan.c"
        "face_hook.c"
        "face_recog.cpp"
        "camera_ctrl.c"
        "web_preview.c"
        "web_auth.c"
        "usb_preview.c"
    INCLUDE_DIRS "."
    PRIV_INCLUDE_DIRS
        "${IDF_PATH}/components/mbedtls/mbedtls/tf-psa-crypto/drivers/builtin/include"
    REQUIRES
        esp_driver_ledc
        esp_driver_gpio
        esp_driver_rmt
        esp_driver_uart
        esp_driver_usb_serial_jtag
        bt
        nvs_flash
        esp_timer
        mbedtls
        esp_wifi
        esp_event
        esp_netif
        esp_http_server
        spiffs
        human_face_detect
        human_face_recognition
)

# ESP-IDF 6 moved the legacy AES-ECB API behind this source-local identifier.
set_source_files_properties(
    ble_ibeacon_scan.c
    PROPERTIES COMPILE_DEFINITIONS MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
)
