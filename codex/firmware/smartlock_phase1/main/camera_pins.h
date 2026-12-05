#pragma once

/**
 * @file camera_pins.h
 * @brief Locked Phase 1 camera pinout for GOOUUU ESP32-S3-N16R8 V3 + 套 2A (BY-OV2640-V1.4).
 *
 * Notes:
 * - 套 2A (BY-OV2640-V1.4) carries an onboard 24MHz oscillator (Y1), so CAM_PIN_XCLK is -1.
 * - Octal PSRAM pins (GPIO35, GPIO36, GPIO37) are strictly avoided.
 * - GPIO2 is reserved for the DS3218 PRO servo PWM signal.
 * - GPIO38, GPIO39, GPIO40, GPIO41, GPIO42, GPIO47 are kept free for future SPI LCD expansion.
 */

#define CAM_PIN_PWDN    14
#define CAM_PIN_RESET   13
#define CAM_PIN_XCLK    (-1)
#define CAM_PIN_SIOD    4   /* 套 2A: SDA */
#define CAM_PIN_SIOC    5   /* 套 2A: SCL */

#define CAM_PIN_D7      12
#define CAM_PIN_D6      11
#define CAM_PIN_D5      10
#define CAM_PIN_D4      9
#define CAM_PIN_D3      8
#define CAM_PIN_D2      18
#define CAM_PIN_D1      17
#define CAM_PIN_D0      16

#define CAM_PIN_VSYNC   6   /* 套 2A: VS */
#define CAM_PIN_HREF    7   /* 套 2A: HS */
#define CAM_PIN_PCLK    15  /* 套 2A: PCLK */
