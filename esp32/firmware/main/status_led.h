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
 *   The LEDs fall into two roles:
 *     Safe LEDs  (device LED D23 + extra LED on HONEYGUARD_EXTRA_LED5_GPIO,
 *                 default 25): ON in normal operation, OFF during an attack.
 *     Alarm LEDs (blue alert LED + extra LEDs on HONEYGUARD_EXTRA_LED{1..4},
 *                 defaults 18/19/21/22): OFF in normal operation, BLINK
 *                 together during an attack.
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
