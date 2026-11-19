/* ESP32 transport for the reporter: HTTP POST to the backend. */
#include <stdio.h>
#include <string.h>

#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"

#include "honeyguard_config.h"
#include "honeyguard_report.h"

static const char *TAG = "HG_BACKEND";

int hg_backend_post(const char *path, const char *json)
{
    char url[160];

    int written = snprintf(url, sizeof(url), "http://%.80s:%d%.48s",
                           HONEYGUARD_BACKEND_HOST,
                           (int)HONEYGUARD_BACKEND_PORT, path);

    if (written < 0 || written >= (int)sizeof(url)) {
        return -1;
    }

    esp_http_client_config_t config = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = HONEYGUARD_BACKEND_TIMEOUT_MS,
        .disable_auto_redirect = true,
    };

    esp_http_client_handle_t client = esp_http_client_init(&config);

    if (client == NULL) {
        ESP_LOGE(TAG, "could not initialise HTTP client");
        return -1;
    }

    int status = -1;

    esp_http_client_set_header(client, "Content-Type", "application/json");

    if (sizeof(HONEYGUARD_DEVICE_TOKEN) > 1) {
        esp_http_client_set_header(
            client, "X-Device-Token", HONEYGUARD_DEVICE_TOKEN);
    }

    esp_err_t err = esp_http_client_set_post_field(
        client, json, (int)strlen(json));

    if (err == ESP_OK) {
        err = esp_http_client_perform(client);
    }

    if (err == ESP_OK) {
        status = esp_http_client_get_status_code(client);
    } else {
        ESP_LOGW(TAG, "POST %s failed: %s", path, esp_err_to_name(err));
    }

    esp_http_client_cleanup(client);

    return status;
}

uint32_t hg_platform_random32(void)
{
    return esp_random();
}

void hg_platform_heap(uint32_t *free_bytes, uint32_t *min_free_bytes)
{
    *free_bytes = esp_get_free_heap_size();
    *min_free_bytes = esp_get_minimum_free_heap_size();
}
