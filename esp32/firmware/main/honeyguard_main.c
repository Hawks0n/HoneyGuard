
#include <stdbool.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "esp_event.h"
#include "esp_http_server.h"
#include "esp_http_client.h"
#include "cJSON.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "nvs_flash.h"

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

#include "wifi_config.h"
#include "honeyguard_report.h"
#include "mqtt_honeypot.h"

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

        xEventGroupSetBits(
            wifi_event_group,
            WIFI_CONNECTED_BIT
        );
    }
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
 * HONEYGUARD event reporter.
 * Keep captured input bounded and never execute submitted payloads.
 */
#define BACKEND_URL "http://10.226.27.187:8000/attacks"
#define HONEYGUARD_NODE_ID "HONEYGUARD-ESP32-01"
#define MAX_CAPTURE_BODY 512
#define MAX_CAPTURE_QUERY 255
#define MAX_CAPTURE_PAYLOAD 512

static bool contains_ci(const char *text, const char *needle)
{
    if (text == NULL || needle == NULL || *needle == '\0') {
        return false;
    }

    size_t needle_len = strlen(needle);

    for (; *text != '\0'; text++) {
        size_t i = 0;

        while (i < needle_len && text[i] != '\0' &&
               tolower((unsigned char)text[i]) ==
               tolower((unsigned char)needle[i])) {
            i++;
        }

        if (i == needle_len) {
            return true;
        }
    }

    return false;
}

static bool is_sensitive_path(const char *path)
{
    return strcasecmp(path, "/login") == 0 ||
           strcasecmp(path, "/admin") == 0 ||
           strcasecmp(path, "/admin/login") == 0;
}

static bool is_suspicious_request(
    const char *endpoint,
    const char *payload)
{
    if (is_sensitive_path(endpoint)) {
        return true;
    }

    const char *needles[] = {
        "../", ";", "&&", "||", "wget ", "curl ",
        "/bin/sh", "/bin/bash", "chmod ", "rm -rf",
        "password=", "username=", "admin:admin", "root:root"
    };

    for (size_t i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
        if (contains_ci(endpoint, needles[i]) ||
            contains_ci(payload, needles[i])) {
            return true;
        }
    }

    return false;
}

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

static bool get_client_ip(httpd_req_t *req, char *out, size_t out_size)
{
    struct sockaddr_in peer = {0};
    socklen_t peer_len = sizeof(peer);
    int fd = httpd_req_to_sockfd(req);

    if (fd < 0 ||
        getpeername(fd, (struct sockaddr *)&peer, &peer_len) != 0) {
        strlcpy(out, "0.0.0.0", out_size);
        return false;
    }

    if (inet_ntop(AF_INET, &peer.sin_addr, out, out_size) == NULL) {
        strlcpy(out, "0.0.0.0", out_size);
        return false;
    }

    return true;
}

/*
 * Shared by every honeypot service (see honeyguard_report.h).
 * The JSON field names are the backend /attacks contract; do not rename.
 */
void honeyguard_report_event(
    const char *source_ip,
    const char *protocol,
    const char *service,
    const char *endpoint,
    const char *method,
    const char *payload)
{
    cJSON *root = cJSON_CreateObject();

    if (root == NULL) {
        ESP_LOGE(TAG, "Could not allocate attack event JSON");
        return;
    }

    cJSON_AddStringToObject(root, "node_id", HONEYGUARD_NODE_ID);
    cJSON_AddStringToObject(root, "source_ip", source_ip);
    cJSON_AddStringToObject(root, "protocol", protocol);
    cJSON_AddStringToObject(root, "service", service);

    if (endpoint != NULL) {
        cJSON_AddStringToObject(root, "endpoint", endpoint);
    }

    if (method != NULL) {
        cJSON_AddStringToObject(root, "method", method);
    }

    if (payload != NULL && payload[0] != '\0') {
        cJSON_AddStringToObject(root, "payload", payload);
    }

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);

    if (json == NULL) {
        ESP_LOGE(TAG, "Could not serialize attack event");
        return;
    }

    esp_http_client_config_t config = {
        .url = BACKEND_URL,
        .method = HTTP_METHOD_POST,
        .timeout_ms = 1800,
        .disable_auto_redirect = true
    };

    esp_http_client_handle_t client = esp_http_client_init(&config);

    if (client == NULL) {
        ESP_LOGE(TAG, "Could not initialize backend HTTP client");
        cJSON_free(json);
        return;
    }

    esp_http_client_set_header(
        client, "Content-Type", "application/json");

    esp_err_t err = esp_http_client_set_post_field(
        client, json, (int)strlen(json));

    if (err == ESP_OK) {
        err = esp_http_client_perform(client);
    }

    if (err == ESP_OK) {
        int status = esp_http_client_get_status_code(client);

        if (status >= 200 && status < 300) {
            ESP_LOGI(TAG, "Attack event accepted by backend (HTTP %d)",
                     status);
        } else {
            ESP_LOGW(TAG, "Backend rejected event (HTTP %d)", status);
        }
    } else {
        ESP_LOGW(TAG, "Attack report failed: %s", esp_err_to_name(err));
    }

    esp_http_client_cleanup(client);
    cJSON_free(json);
}

/* HTTP events keep the exact fields they were sent with before. */
static void report_attack(
    const char *source_ip,
    const char *endpoint,
    const char *method,
    const char *payload)
{
    honeyguard_report_event(
        source_ip, "HTTP", "http", endpoint, method, payload);
}

/* Lightweight HTTP honeypot handler with suspicious-request reporting. */


/* Start HTTP service on port 80. */
static esp_err_t honeypot_handler(httpd_req_t *req)
{
    char endpoint[256] = {0};
    char query[256] = {0};
    char body[513] = {0};
    char payload[513] = {0};
    char source_ip[INET_ADDRSTRLEN] = "0.0.0.0";

    strlcpy(endpoint, req->uri, sizeof(endpoint));

    char *question = strchr(endpoint, '?');
    if (question != NULL) {
        *question++ = '\0';
        strlcpy(query, question, sizeof(query));
    } else if (httpd_req_get_url_query_str(
                   req, query, sizeof(query)) != ESP_OK) {
        query[0] = '\0';
    }

    if (req->content_len > 512) {
        ESP_LOGW(TAG, "Oversized request body: %d bytes",
                 (int)req->content_len);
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

    const char *method = request_method_name(req->method);
    ESP_LOGI(TAG, "HTTP %s %s", method, endpoint);

    if (is_suspicious_request(endpoint, payload)) {
        get_client_ip(req, source_ip, sizeof(source_ip));
        ESP_LOGW(TAG, "Suspicious request from %s: %s %s",
                 source_ip, method, endpoint);
        report_attack(source_ip, endpoint, method, payload);
    }

    static const char response[] =
        "<!doctype html>"
        "<html><head>"
        "<meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>HONEYGUARD</title>"
        "</head><body>"
        "<h1>HONEYGUARD IoT Honeypot</h1>"
        "<p>ESP32 HTTP service is online.</p>"
        "</body></html>";

    httpd_resp_set_type(req, "text/html; charset=utf-8");
    return httpd_resp_send(req, response, HTTPD_RESP_USE_STRLEN);
}

/* Start HTTP service on port 80. */
static httpd_handle_t start_http_server(void)
{
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    httpd_handle_t server = NULL;

    config.server_port = 80;
    config.uri_match_fn = httpd_uri_match_wildcard;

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

    /* Keep compatible security defaults; inspect scan results first. */
    config.sta.threshold.authmode = WIFI_AUTH_OPEN;
    config.sta.pmf_cfg.capable = true;
    config.sta.pmf_cfg.required = false;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));

    ESP_ERROR_CHECK(
        esp_wifi_set_config(WIFI_IF_STA, &config)
    );

    ESP_ERROR_CHECK(esp_wifi_start());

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

    ESP_LOGI(TAG, "Starting HONEYGUARD");

    if (!start_wifi()) {
        ESP_LOGE(TAG, "Wi-Fi initialization failed");
        return;
    }

    if (start_http_server() == NULL) {
        ESP_LOGE(TAG, "HTTP server initialization failed");
        return;
    }

    /* MQTT is an additional service; HTTP keeps running if it fails. */
    if (mqtt_honeypot_start() != ESP_OK) {
        ESP_LOGE(TAG, "MQTT honeypot initialization failed");
    }

    ESP_LOGI(TAG, "HONEYGUARD is ready");
}
