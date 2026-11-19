/*
 * Demonstration LEDs.
 *
 *   Device LED (HONEYGUARD_DEVICE_LED_GPIO, default 23): stands in for the
 *   IoT device being guarded, e.g. a CCTV camera. ON in normal operation,
 *   OFF while an attack is in progress.
 *
 *   Alert LED (HONEYGUARD_ALERT_LED_GPIO, default 2 = the blue LED on many
 *   ESP32 DevKit V1 boards): OFF normally, BLINKS while an attack is in
 *   progress.
 *
 * "In progress" = an event was detected within the last
 * HONEYGUARD_ALERT_HOLD_MS (default 5000 ms). The LEDs are driven only by
 * what the honeypot detects; nothing an attacker sends controls them.
 * A pin set to -1 disables that LED.
 */
#pragma once

#include <stdbool.h>

/* Configure the pins and start the LED task. Safe to call once at start-up. */
void hg_led_init(void);
