#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
enum { WIFI_EVENT_STA_START, WIFI_EVENT_STA_DISCONNECTED };
typedef enum { WIFI_AUTH_OPEN, WIFI_AUTH_WPA2_PSK = 3 } wifi_auth_mode_t;
typedef enum { WIFI_MODE_STA } wifi_mode_t;
typedef enum { WIFI_IF_STA } wifi_interface_t;
typedef struct { uint8_t ssid[33]; int8_t rssi; uint8_t primary; wifi_auth_mode_t authmode; } wifi_ap_record_t;
typedef struct { int unused; } wifi_scan_config_t;
typedef struct { uint8_t reason; } wifi_event_sta_disconnected_t;
typedef struct { int unused; } wifi_init_config_t;
#define WIFI_INIT_CONFIG_DEFAULT() {0}
typedef struct {
    struct {
        uint8_t ssid[32];
        uint8_t password[64];
        struct { wifi_auth_mode_t authmode; } threshold;
        struct { bool capable; bool required; } pmf_cfg;
    } sta;
} wifi_config_t;
esp_err_t esp_wifi_init(const wifi_init_config_t *);
esp_err_t esp_wifi_set_mode(wifi_mode_t);
esp_err_t esp_wifi_set_config(wifi_interface_t, wifi_config_t *);
esp_err_t esp_wifi_start(void);
typedef enum { WIFI_PS_NONE, WIFI_PS_MIN_MODEM, WIFI_PS_MAX_MODEM } wifi_ps_type_t;
esp_err_t esp_wifi_set_ps(wifi_ps_type_t type);
esp_err_t esp_wifi_connect(void);
esp_err_t esp_wifi_scan_start(const wifi_scan_config_t *, bool);
esp_err_t esp_wifi_scan_get_ap_num(uint16_t *);
esp_err_t esp_wifi_scan_get_ap_records(uint16_t *, wifi_ap_record_t *);
