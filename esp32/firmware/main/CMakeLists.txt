idf_component_register(
    SRCS "honeyguard_main.c" "mqtt_honeypot.c"
    INCLUDE_DIRS "."
    REQUIRES
        esp_wifi
        esp_event
        esp_netif
        nvs_flash
        esp_http_server
        esp_http_client
        espressif__cjson
)
