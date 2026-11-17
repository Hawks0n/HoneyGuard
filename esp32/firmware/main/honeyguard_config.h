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
#ifndef HONEYGUARD_HEARTBEAT_MS
#define HONEYGUARD_HEARTBEAT_MS 60000
#endif

#define HONEYGUARD_FW_VERSION "2.0.0"
