/*
 * HONEYGUARD build configuration: local values from wifi_config.h plus
 * defaults for everything optional. Edit wifi_config.h, not this file.
 */
#pragma once

#include "wifi_config.h"

#ifndef HONEYGUARD_WIFI_SSID
#error "Define HONEYGUARD_WIFI_SSID in main/wifi_config.h (copy wifi_config.example.h)"
#endif
#ifndef HONEYGUARD_WIFI_PASSWORD
#error "Define HONEYGUARD_WIFI_PASSWORD in main/wifi_config.h"
#endif
#ifndef HONEYGUARD_BACKEND_HOST
#error "Define HONEYGUARD_BACKEND_HOST (backend PC IPv4 address) in main/wifi_config.h"
#endif

#ifndef HONEYGUARD_BACKEND_PORT
#define HONEYGUARD_BACKEND_PORT 8000
#endif
#ifndef HONEYGUARD_NODE_ID
#define HONEYGUARD_NODE_ID "HONEYGUARD-ESP32-01"
#endif
#ifndef HONEYGUARD_DEVICE_TOKEN
#define HONEYGUARD_DEVICE_TOKEN ""
#endif

#ifndef HONEYGUARD_ENABLE_HTTP
#define HONEYGUARD_ENABLE_HTTP 1
#endif
#ifndef HONEYGUARD_ENABLE_TELNET
#define HONEYGUARD_ENABLE_TELNET 1
#endif
#ifndef HONEYGUARD_ENABLE_MQTT
#define HONEYGUARD_ENABLE_MQTT 1
#endif

#ifndef HONEYGUARD_CAPTURE_PASSWORDS
#define HONEYGUARD_CAPTURE_PASSWORDS 0
#endif
#ifndef HONEYGUARD_PAYLOAD_SAMPLE_BYTES
#define HONEYGUARD_PAYLOAD_SAMPLE_BYTES 96
#endif
#ifndef HONEYGUARD_HTTP_REPORT_ALL
#define HONEYGUARD_HTTP_REPORT_ALL 0
#endif
#ifndef HONEYGUARD_TELNET_FAKE_SHELL
#define HONEYGUARD_TELNET_FAKE_SHELL 1
#endif
/* 1 = keep ESP-IDF's Wi-Fi modem sleep (saves power, adds latency). */
#ifndef HONEYGUARD_WIFI_POWER_SAVE
#define HONEYGUARD_WIFI_POWER_SAVE 0
#endif
/* Demonstration LEDs (status_led.h). -1 = no LED.
 * Device LED: external LED standing in for the guarded IoT device; on
 * normally, off during an attack. Default D23 (pin -> resistor -> LED -> GND).
 * Alert LED: off normally, blinks during an attack. Default GPIO 2, the
 * DevKit V1 blue LED. */
#ifndef HONEYGUARD_DEVICE_LED_GPIO
#define HONEYGUARD_DEVICE_LED_GPIO 23
#endif
#ifndef HONEYGUARD_ALERT_LED_GPIO
#define HONEYGUARD_ALERT_LED_GPIO 2
#endif
/* An attack counts as "in progress" this long after its last event. */
#ifndef HONEYGUARD_ALERT_HOLD_MS
#define HONEYGUARD_ALERT_HOLD_MS 5000
#endif

/* Three extra demo LEDs. ON steady in normal operation; while an attack is
 * in progress they BLINK together with the blue alert LED. Each pin ->
 * resistor -> LED -> GND, like the device LED. -1 = no LED. */
#ifndef HONEYGUARD_EXTRA_LED1_GPIO
#define HONEYGUARD_EXTRA_LED1_GPIO 18
#endif
#ifndef HONEYGUARD_EXTRA_LED2_GPIO
#define HONEYGUARD_EXTRA_LED2_GPIO 19
#endif
#ifndef HONEYGUARD_EXTRA_LED3_GPIO
#define HONEYGUARD_EXTRA_LED3_GPIO 21
#endif
#ifndef HONEYGUARD_EXTRA_LED4_GPIO
#define HONEYGUARD_EXTRA_LED4_GPIO 22
#endif
#ifndef HONEYGUARD_EXTRA_LED5_GPIO
#define HONEYGUARD_EXTRA_LED5_GPIO 25
#endif
/* Time allowed to connect to the backend and get its answer. */
#ifndef HONEYGUARD_BACKEND_TIMEOUT_MS
#define HONEYGUARD_BACKEND_TIMEOUT_MS 5000
#endif

/* Reporter: queue depth, per-service events per minute, retry policy. */
#ifndef HONEYGUARD_QUEUE_LENGTH
#define HONEYGUARD_QUEUE_LENGTH 12
#endif
#ifndef HONEYGUARD_RATE_MAX_EVENTS
#define HONEYGUARD_RATE_MAX_EVENTS 30
#endif
#ifndef HONEYGUARD_REPORT_MAX_ATTEMPTS
#define HONEYGUARD_REPORT_MAX_ATTEMPTS 5
#endif
#ifndef HONEYGUARD_REPORT_BACKOFF_MS
#define HONEYGUARD_REPORT_BACKOFF_MS 1000
#endif
/* Wait after Wi-Fi (re)connects before the first heartbeat. */
#ifndef HONEYGUARD_NET_SETTLE_MS
#define HONEYGUARD_NET_SETTLE_MS 2000
#endif

#ifndef HONEYGUARD_HEARTBEAT_MS
#define HONEYGUARD_HEARTBEAT_MS 60000
#endif

#define HONEYGUARD_FW_VERSION "2.0.0"
