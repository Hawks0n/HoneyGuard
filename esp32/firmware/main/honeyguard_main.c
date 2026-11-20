/*
 * HONEYGUARD firmware entry point: Wi-Fi, the HTTP honeypot (port 80) and
 * start-up of the Telnet (23) and MQTT (1883) honeypots and the reporter.
 *
 * Local settings live in wifi_config.h (see wifi_config.example.h).
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "esp_event.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "nvs_flash.h"

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

#include "honeyguard_config.h"
#include "honeyguard_report.h"
#include "http_detect.h"
#include "mqtt_honeypot.h"
#include "status_led.h"
#include "telnet_honeypot.h"

#define WIFI_SCAN_MAX_RESULTS 10
#define WIFI_CONNECT_TIMEOUT_MS 30000

static const char *TAG = "HONEYGUARD";

static EventGroupHandle_t wifi_event_group;
static const EventBits_t WIFI_CONNECTED_BIT = BIT0;

/* Fixed-size scan buffer: no dynamic allocation per scan. */
static wifi_ap_record_t scan_records[WIFI_SCAN_MAX_RESULTS];

/* Wi-Fi event handler. */
static void wifi_event_handler(
    void *arg,
    esp_event_base_t event_base,
    int32_t event_id,
    void *event_data)
{
    if (event_base == WIFI_EVENT &&
        event_id == WIFI_EVENT_STA_START) {

        /* Scan first; connection begins after the scan. */
        ESP_LOGI(TAG, "Wi-Fi started");

    } else if (event_base == WIFI_EVENT &&
               event_id == WIFI_EVENT_STA_DISCONNECTED) {

        wifi_event_sta_disconnected_t *event =
            (wifi_event_sta_disconnected_t *)event_data;

        xEventGroupClearBits(
            wifi_event_group,
            WIFI_CONNECTED_BIT
        );

        ESP_LOGW(
            TAG,
            "Wi-Fi disconnected; reason=%d; retrying",
            event->reason
        );

        esp_err_t err = esp_wifi_connect();

        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Reconnect request failed: %s",
                     esp_err_to_name(err));
        }

    } else if (event_base == IP_EVENT &&
               event_id == IP_EVENT_STA_GOT_IP) {

        ip_event_got_ip_t *event =
            (ip_event_got_ip_t *)event_data;

        ESP_LOGI(
            TAG,
            "Connected; IP: " IPSTR,
            IP2STR(&event->ip_info.ip)
        );

        char ip_text[16];

        snprintf(ip_text, sizeof(ip_text), IPSTR,
                 IP2STR(&event->ip_info.ip));
        honeyguard_report_set_ip(ip_text);

        xEventGroupSetBits(
            wifi_event_group,
            WIFI_CONNECTED_BIT
        );
    }
}

/* Used by the event reporter: true while Wi-Fi is connected with an IP. */
bool hg_platform_network_up(void)
{
    return wifi_event_group != NULL &&
           (xEventGroupGetBits(wifi_event_group) & WIFI_CONNECTED_BIT) != 0;
}

/* Scan nearby access points before initiating connection. */
static void scan_wifi_networks(void)
{
    wifi_scan_config_t config = {0};

    ESP_LOGI(TAG, "Scanning nearby Wi-Fi networks");

    esp_err_t err = esp_wifi_scan_start(&config, true);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Scan failed: %s", esp_err_to_name(err));
        return;
    }

    uint16_t total = 0;

    err = esp_wifi_scan_get_ap_num(&total);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Could not read scan count: %s",
                 esp_err_to_name(err));
        return;
    }

    if (total == 0) {
        ESP_LOGW(TAG, "No access points found");
        return;
    }

    uint16_t count = total;

    if (count > WIFI_SCAN_MAX_RESULTS) {
        count = WIFI_SCAN_MAX_RESULTS;
    }

    err = esp_wifi_scan_get_ap_records(&count, scan_records);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Could not read scan records: %s",
                 esp_err_to_name(err));
        return;
    }

    ESP_LOGI(TAG, "Found %u networks; displaying up to %u",
             (unsigned)total, (unsigned)count);

    for (uint16_t i = 0; i < count; i++) {
        ESP_LOGI(
            TAG,
            "SSID: %s | RSSI: %d dBm | Channel: %u | Auth: %d",
            (char *)scan_records[i].ssid,
            scan_records[i].rssi,
            scan_records[i].primary,
            scan_records[i].authmode
        );
    }
}

/*
 * HTTP honeypot. Captured input is bounded and never executed.
 */
#define MAX_CAPTURE_BODY 512

static const char *request_method_name(httpd_method_t method)
{
    switch (method) {
    case HTTP_GET:    return "GET";
    case HTTP_POST:   return "POST";
    case HTTP_PUT:    return "PUT";
    case HTTP_DELETE: return "DELETE";
    case HTTP_HEAD:   return "HEAD";
    default:          return "OTHER";
    }
}

/*
 * The HTTP server's socket is IPv6, so getpeername() returns a
 * sockaddr_in6 even for IPv4 clients. Reading it as a sockaddr_in gave
 * "0.0.0.0" for every client (found on the board, 18 Nov 2026).
 */
static bool get_client_ip(httpd_req_t *req, char *out, size_t out_size)
{
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    int fd = httpd_req_to_sockfd(req);

    memset(&peer, 0, sizeof(peer));

    if (fd < 0 ||
        getpeername(fd, (struct sockaddr *)&peer, &peer_len) != 0) {
        strlcpy(out, "0.0.0.0", out_size);
        return false;
    }

    return hg_http_peer_to_text((const struct sockaddr *)&peer, out,
                                out_size);
}

/* The HTTP server runs handlers on one task, so this buffer is not shared. */
static char s_decode_scratch[520];

static void report_attack(
    const char *source_ip,
    const char *endpoint,
    const char *method,
    const char *payload)
{
    honeyguard_report_event(
        source_ip, "HTTP", "http", endpoint, method, payload);
}

static esp_err_t honeypot_handler(httpd_req_t *req)
{
    char endpoint[256] = {0};
    char query[256] = {0};
    char body[MAX_CAPTURE_BODY + 1] = {0};
    char payload[513] = {0};
    char source_ip[INET6_ADDRSTRLEN] = "0.0.0.0";

    strlcpy(endpoint, req->uri, sizeof(endpoint));

    char *question = strchr(endpoint, '?');
    if (question != NULL) {
        *question++ = '\0';
        strlcpy(query, question, sizeof(query));
    } else if (httpd_req_get_url_query_str(
                   req, query, sizeof(query)) != ESP_OK) {
        query[0] = '\0';
    }

    const char *method = request_method_name(req->method);

    if (req->content_len > MAX_CAPTURE_BODY) {
        ESP_LOGW(TAG, "Oversized request body: %d bytes",
                 (int)req->content_len);
        get_client_ip(req, source_ip, sizeof(source_ip));
        snprintf(payload, sizeof(payload),
                 "reason=oversized_body&declared_len=%d",
                 (int)req->content_len);
        honeyguard_report_event(source_ip, "HTTP", "http", endpoint,
                                "MALFORMED", payload);
        httpd_resp_set_status(req, "413 Payload Too Large");
        httpd_resp_send(req, "Request body too large", HTTPD_RESP_USE_STRLEN);
        /* ESP_FAIL tells the HTTP server to close this connection. */
        return ESP_FAIL;
    }

    size_t received = 0;
    while (received < req->content_len) {
        int n = httpd_req_recv(
            req, body + received, req->content_len - received);
        if (n <= 0) {
            ESP_LOGW(TAG, "Request body read failed");
            return ESP_FAIL;
        }
        received += (size_t)n;
    }
    body[received] = '\0';

    if (query[0] != '\0' && body[0] != '\0') {
        /* Reserve space for labels and separators; cap captured data. */
        snprintf(payload, sizeof(payload), "query=%.200s&body=%.295s",
                 query, body);
    } else if (query[0] != '\0') {
        snprintf(payload, sizeof(payload), "query=%.505s", query);
    } else {
        strlcpy(payload, body, sizeof(payload));
    }

    ESP_LOGI(TAG, "HTTP %s %s", method, endpoint);

    bool suspicious = hg_http_is_suspicious(
        endpoint, payload, s_decode_scratch, sizeof(s_decode_scratch));

    if (suspicious || HONEYGUARD_HTTP_REPORT_ALL) {
        get_client_ip(req, source_ip, sizeof(source_ip));

        if (suspicious) {
            ESP_LOGW(TAG, "Suspicious request from %s: %s %s",
                     source_ip, method, endpoint);
        }

#if !HONEYGUARD_CAPTURE_PASSWORDS
        hg_http_redact_passwords(payload);
#endif
        report_attack(source_ip, endpoint, method, payload);
    }

    static const char response[] =
        "<!doctype html>"
        "<html><head>"
        "<meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>Device</title>"
        "</head><body>"
        "<h1>Device Web Interface</h1>"
        "<p>Service is online.</p>"
        "</body></html>";

    httpd_resp_set_type(req, "text/html; charset=utf-8");
    return httpd_resp_send(req, response, HTTPD_RESP_USE_STRLEN);
}

/* Start HTTP service on port 80. */
__attribute__((unused))
static httpd_handle_t start_http_server(void)
{
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    httpd_handle_t server = NULL;

    config.server_port = 80;
    config.uri_match_fn = httpd_uri_match_wildcard;

    /*
     * Socket budget (CONFIG_LWIP_MAX_SOCKETS = 16):
     *   HTTP 4 clients + 3 internal, Telnet 1 + 2, MQTT 1 + 1, reporter 1.
     * Oldest idle HTTP connections are recycled instead of refusing new ones.
     */
    config.max_open_sockets = 4;
    config.lru_purge_enable = true;
    config.recv_wait_timeout = 5;
    config.send_wait_timeout = 5;
    config.stack_size = 6144;

    esp_err_t err = httpd_start(&server, &config);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "HTTP server start failed: %s",
                 esp_err_to_name(err));
        return NULL;
    }

    const httpd_uri_t catch_all = {
        .uri = "/*",
        .method = HTTP_ANY,
        .handler = honeypot_handler,
        .user_ctx = NULL
    };

    err = httpd_register_uri_handler(server, &catch_all);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "HTTP handler registration failed: %s",
                 esp_err_to_name(err));
        httpd_stop(server);
        return NULL;
    }

    ESP_LOGI(TAG, "HTTP honeypot listening on port 80");

    return server;
}

/* Initialize Wi-Fi and keep waiting while reconnection is attempted. */
static bool start_wifi(void)
{
    wifi_event_group = xEventGroupCreate();

    if (wifi_event_group == NULL) {
        ESP_LOGE(TAG, "Event group creation failed");
        return false;
    }

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    if (esp_netif_create_default_wifi_sta() == NULL) {
        ESP_LOGE(TAG, "Wi-Fi interface creation failed");
        return false;
    }

    wifi_init_config_t init_config = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init_config));

    ESP_ERROR_CHECK(
        esp_event_handler_register(
            WIFI_EVENT,
            ESP_EVENT_ANY_ID,
            wifi_event_handler,
            NULL
        )
    );

    ESP_ERROR_CHECK(
        esp_event_handler_register(
            IP_EVENT,
            IP_EVENT_STA_GOT_IP,
            wifi_event_handler,
            NULL
        )
    );

    wifi_config_t config = {0};

    strlcpy(
        (char *)config.sta.ssid,
        HONEYGUARD_WIFI_SSID,
        sizeof(config.sta.ssid)
    );

    strlcpy(
        (char *)config.sta.password,
        HONEYGUARD_WIFI_PASSWORD,
        sizeof(config.sta.password)
    );

    /*
     * With a password configured, refuse to join anything weaker than
     * WPA2-PSK, so an open access point that copies the SSID cannot
     * capture the device. An empty password means an open lab network.
     */
    config.sta.threshold.authmode = sizeof(HONEYGUARD_WIFI_PASSWORD) > 1
                                        ? WIFI_AUTH_WPA2_PSK
                                        : WIFI_AUTH_OPEN;
    config.sta.pmf_cfg.capable = true;
    config.sta.pmf_cfg.required = false;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));

    ESP_ERROR_CHECK(
        esp_wifi_set_config(WIFI_IF_STA, &config)
    );

    ESP_ERROR_CHECK(esp_wifi_start());

#if !HONEYGUARD_WIFI_POWER_SAVE
    /*
     * A honeypot is a server, so keep the radio awake. With ESP-IDF's
     * default modem sleep, packets to the board were delayed or lost often
     * enough that several heartbeats an hour timed out on a phone hotspot
     * (board test, 18 Nov 2026). The board is USB powered.
     */
    esp_err_t ps_err = esp_wifi_set_ps(WIFI_PS_NONE);

    if (ps_err == ESP_OK) {
        ESP_LOGI(TAG, "Wi-Fi power save: off");
    } else {
        ESP_LOGW(TAG, "Could not turn off Wi-Fi power save: %s",
                 esp_err_to_name(ps_err));
    }
#endif

    /* Scan before calling esp_wifi_connect(). */
    scan_wifi_networks();

    ESP_LOGI(TAG, "Starting Wi-Fi connection");

    esp_err_t err = esp_wifi_connect();

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Connection request failed: %s",
                 esp_err_to_name(err));
        return false;
    }

    while (true) {
        EventBits_t bits = xEventGroupWaitBits(
            wifi_event_group,
            WIFI_CONNECTED_BIT,
            pdFALSE,
            pdTRUE,
            pdMS_TO_TICKS(WIFI_CONNECT_TIMEOUT_MS)
        );

        if ((bits & WIFI_CONNECTED_BIT) != 0) {
            return true;
        }

        ESP_LOGW(
            TAG,
            "Still waiting for Wi-Fi; checking again in 30 seconds"
        );
    }
}

/* Application entry point. */
void app_main(void)
{
    esp_err_t ret = nvs_flash_init();

    if (ret == ESP_ERR_NVS_NO_FREE_PAGES ||
        ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {

        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }

    ESP_ERROR_CHECK(ret);

    /* First, so the device LED is on from the start. */
    hg_led_init();

    ESP_LOGI(TAG, "Starting HONEYGUARD %s, node %s",
             HONEYGUARD_FW_VERSION, HONEYGUARD_NODE_ID);
    ESP_LOGI(TAG, "Backend: http://%s:%d  device token: %s",
             HONEYGUARD_BACKEND_HOST, (int)HONEYGUARD_BACKEND_PORT,
             sizeof(HONEYGUARD_DEVICE_TOKEN) > 1 ? "set" : "not set");
    ESP_LOGI(TAG, "Services: HTTP=%d TELNET=%d MQTT=%d  capture passwords=%d",
             HONEYGUARD_ENABLE_HTTP, HONEYGUARD_ENABLE_TELNET,
             HONEYGUARD_ENABLE_MQTT, HONEYGUARD_CAPTURE_PASSWORDS);

    /* The reporter starts first so services can queue events immediately;
     * delivery simply retries until Wi-Fi and the backend are reachable. */
    if (honeyguard_report_start() != 0) {
        ESP_LOGE(TAG, "Event reporter initialization failed");
    }

    if (!start_wifi()) {
        ESP_LOGE(TAG, "Wi-Fi initialization failed");
        return;
    }

    /* Each service is independent: one failing to start does not stop
     * the others. */
#if HONEYGUARD_ENABLE_HTTP
    if (start_http_server() == NULL) {
        ESP_LOGE(TAG, "HTTP honeypot initialization failed");
    }
#endif

#if HONEYGUARD_ENABLE_TELNET
    if (telnet_honeypot_start() != ESP_OK) {
        ESP_LOGE(TAG, "Telnet honeypot initialization failed");
    }
#endif

#if HONEYGUARD_ENABLE_MQTT
    if (mqtt_honeypot_start() != ESP_OK) {
        ESP_LOGE(TAG, "MQTT honeypot initialization failed");
    }
#endif

    ESP_LOGI(TAG, "HONEYGUARD is ready");
}
