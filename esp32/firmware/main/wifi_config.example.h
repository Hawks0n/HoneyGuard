/*
 * Local HONEYGUARD configuration.
 *
 * Copy this file to wifi_config.h (same folder) and fill it in.
 * wifi_config.h is git-ignored: never commit real credentials.
 */
#pragma once

/* ---- Required ---------------------------------------------------------- */
#define HONEYGUARD_WIFI_SSID      "YOUR_WIFI_NAME"
#define HONEYGUARD_WIFI_PASSWORD  "YOUR_WIFI_PASSWORD"

/* IPv4 address of the PC running the backend, as seen from the ESP32. */
#define HONEYGUARD_BACKEND_HOST   "192.168.1.100"

/* ---- Optional (defaults shown; see honeyguard_config.h) ----------------- */
/* #define HONEYGUARD_BACKEND_PORT          8000                   */
/* #define HONEYGUARD_NODE_ID               "HONEYGUARD-ESP32-01"  */
/* Must equal HONEYGUARD_DEVICE_TOKEN in the backend .env, if that is set. */
/* #define HONEYGUARD_DEVICE_TOKEN          ""                     */
/* #define HONEYGUARD_ENABLE_HTTP           1                      */
/* #define HONEYGUARD_ENABLE_TELNET         1                      */
/* #define HONEYGUARD_ENABLE_MQTT           1                      */
/* 1 = store submitted passwords. Isolated lab only; see the security doc. */
/* #define HONEYGUARD_CAPTURE_PASSWORDS     0                      */
/* Bytes of each MQTT message / field copied into an event.               */
/* #define HONEYGUARD_PAYLOAD_SAMPLE_BYTES  96                     */
/* 1 = report every HTTP request, not only suspicious ones.               */
/* #define HONEYGUARD_HTTP_REPORT_ALL       0                      */
/* 1 = second Telnet login "succeeds" into a decoy prompt.                */
/* #define HONEYGUARD_TELNET_FAKE_SHELL     1                      */
/* 1 = keep Wi-Fi modem sleep: less power, slower and less reliable.      */
/* #define HONEYGUARD_WIFI_POWER_SAVE       0                      */
/* Device LED (on normally, off during an attack); -1 = none.           */
/* #define HONEYGUARD_DEVICE_LED_GPIO       23                     */
/* Alert LED (blinks during an attack): 2 = DevKit V1 blue LED.           */
/* #define HONEYGUARD_ALERT_LED_GPIO        2                      */
/* How long after the last event the attack state lasts (ms).            */
/* #define HONEYGUARD_ALERT_HOLD_MS         5000                   */
/* Milliseconds to connect to the backend and receive its answer.        */
/* #define HONEYGUARD_BACKEND_TIMEOUT_MS    5000                   */
