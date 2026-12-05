#pragma once

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Start the UART0 command handler and USB camera frame stream.
 */
esp_err_t usb_preview_start(void);

/**
 * @brief Send a newline-delimited log event over the USB Serial/JTAG data port.
 */
void usb_preview_send_log(const char *msg);

#ifdef __cplusplus
}
#endif
