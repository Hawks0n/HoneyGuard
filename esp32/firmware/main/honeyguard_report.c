#include <stdbool.h>
#include <string.h>

#include "esp_log.h"

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "honeyguard_config.h"
#include "honeyguard_report.h"
#include "hg_util.h"

#define REPORT_TASK_STACK   6144
#define REPORT_TASK_PRIO    4
#define RATE_WINDOW_MS      60000
#define RATE_BUCKETS        4       /* http, telnet, mqtt, other */
#define BACKOFF_MAX_MS      15000

static const char *TAG = "HG_REPORT";

/* Field sizes bound the JSON: worst case every char needs one escape. */
typedef struct {
    char id[28];
    char source_ip[48];
    char protocol[24];
    char service[24];
    char endpoint[224];
    char method[24];
    char payload[640];
} hg_event_t;

static QueueHandle_t s_queue;
static SemaphoreHandle_t s_lock;
static hg_event_t s_scratch;            /* guarded by s_lock */
static hg_event_t s_sending;            /* reporter task only */
static char s_json[2304];               /* reporter task only */
static char s_ip[48] = "0.0.0.0";

static uint32_t s_boot_nonce;
static uint32_t s_sequence;
static honeyguard_report_stats_t s_stats;

static uint32_t s_rate_start[RATE_BUCKETS];
static uint32_t s_rate_count[RATE_BUCKETS];

static int rate_bucket(const char *service)
{
    if (strcmp(service, "http") == 0) {
        return 0;
    }
    if (strcmp(service, "telnet") == 0) {
        return 1;
    }
    if (strcmp(service, "mqtt") == 0) {
        return 2;
    }
    return 3;
}

/* One service flooding events cannot use up another service's share. */
static bool rate_allow(const char *service)
{
    int b = rate_bucket(service);
    uint32_t now = hg_now_ms();

    if ((uint32_t)(now - s_rate_start[b]) >= RATE_WINDOW_MS) {
        s_rate_start[b] = now;
        s_rate_count[b] = 0;
    }

    if (s_rate_count[b] >= HONEYGUARD_RATE_MAX_EVENTS) {
        return false;
    }

    s_rate_count[b]++;
    return true;
}

/*
 * Copy into a fixed field as printable ASCII. Services have already escaped
 * raw bytes as \xNN, so a backslash is kept as-is here; any other byte
 * outside 0x20..0x7e (possible in HTTP request data) is escaped now.
 */
static void copy_clean(char *out, size_t out_size, const char *text)
{
    static const char hex[] = "0123456789abcdef";
    hg_sb_t sb;

    hg_sb_init(&sb, out, out_size);

    if (text == NULL) {
        return;
    }

    for (; *text != '\0'; text++) {
        uint8_t c = (uint8_t)*text;

        size_t need = (c >= 0x20 && c <= 0x7e) ? 1 : 4;

        /* Always leave room for the "..." cut marker and the NUL. */
        if (sb.len + need + 4 > out_size) {
            hg_sb_puts(&sb, "...");
            return;
        }

        if (c >= 0x20 && c <= 0x7e) {
            hg_sb_putc(&sb, (char)c);
        } else {
            hg_sb_putc(&sb, '\\');
            hg_sb_putc(&sb, 'x');
            hg_sb_putc(&sb, hex[c >> 4]);
            hg_sb_putc(&sb, hex[c & 0x0f]);
        }
    }
}

void honeyguard_report_event(
    const char *source_ip,
    const char *protocol,
    const char *service,
    const char *endpoint,
    const char *method,
    const char *payload)
{
    if (s_queue == NULL || s_lock == NULL || source_ip == NULL ||
        protocol == NULL || service == NULL) {
        return;
    }

    /* Before rate limiting: the LED shows every detection. */
    hg_platform_event_seen();

    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(200)) != pdTRUE) {
        return;
    }

    if (!rate_allow(service)) {
        s_stats.dropped_rate_limited++;
    } else {
        hg_sb_t id;

        hg_sb_init(&id, s_scratch.id, sizeof(s_scratch.id));
        hg_sb_putu(&id, s_boot_nonce);
        hg_sb_putc(&id, '-');
        hg_sb_putu(&id, ++s_sequence);

        copy_clean(s_scratch.source_ip, sizeof(s_scratch.source_ip), source_ip);
        copy_clean(s_scratch.protocol, sizeof(s_scratch.protocol), protocol);
        copy_clean(s_scratch.service, sizeof(s_scratch.service), service);
        copy_clean(s_scratch.endpoint, sizeof(s_scratch.endpoint), endpoint);
        copy_clean(s_scratch.method, sizeof(s_scratch.method), method);
        copy_clean(s_scratch.payload, sizeof(s_scratch.payload), payload);

        if (xQueueSend(s_queue, &s_scratch, 0) == pdTRUE) {
            s_stats.queued++;
        } else {
            s_stats.dropped_queue_full++;
        }
    }

    xSemaphoreGive(s_lock);
}

void honeyguard_report_set_ip(const char *ip)
{
    if (s_lock != NULL && xSemaphoreTake(s_lock, pdMS_TO_TICKS(200)) == pdTRUE) {
        copy_clean(s_ip, sizeof(s_ip), ip);
        xSemaphoreGive(s_lock);
    }
}

void honeyguard_report_get_stats(honeyguard_report_stats_t *out)
{
    *out = s_stats;
}

/* ------------------------------------------------------------------ JSON */

/* Inputs are already printable ASCII; only '"' and '\\' need escaping. */
static void json_string(hg_sb_t *sb, const char *key, const char *value,
                        bool first)
{
    if (!first) {
        hg_sb_putc(sb, ',');
    }
    hg_sb_putc(sb, '"');
    hg_sb_puts(sb, key);
    hg_sb_puts(sb, "\":\"");

    for (; *value != '\0'; value++) {
        if (*value == '"' || *value == '\\') {
            hg_sb_putc(sb, '\\');
        }
        hg_sb_putc(sb, *value);
    }

    hg_sb_putc(sb, '"');
}

static void json_number(hg_sb_t *sb, const char *key, uint32_t value)
{
    hg_sb_puts(sb, ",\"");
    hg_sb_puts(sb, key);
    hg_sb_puts(sb, "\":");
    hg_sb_putu(sb, value);
}

static void build_event_json(const hg_event_t *e)
{
    hg_sb_t sb;

    hg_sb_init(&sb, s_json, sizeof(s_json));
    hg_sb_putc(&sb, '{');
    json_string(&sb, "node_id", HONEYGUARD_NODE_ID, true);
    json_string(&sb, "event_id", e->id, false);
    json_string(&sb, "source_ip", e->source_ip, false);
    json_string(&sb, "protocol", e->protocol, false);
    json_string(&sb, "service", e->service, false);

    if (e->endpoint[0] != '\0') {
        json_string(&sb, "endpoint", e->endpoint, false);
    }
    if (e->method[0] != '\0') {
        json_string(&sb, "method", e->method, false);
    }
    if (e->payload[0] != '\0') {
        json_string(&sb, "payload", e->payload, false);
    }

    hg_sb_putc(&sb, '}');
}

static void build_heartbeat_json(void)
{
    static const char services[] =
#if HONEYGUARD_ENABLE_HTTP
        "http,"
#endif
#if HONEYGUARD_ENABLE_TELNET
        "telnet,"
#endif
#if HONEYGUARD_ENABLE_MQTT
        "mqtt,"
#endif
        "";
    char list[sizeof(services) + 1];
    char ip[sizeof(s_ip)];
    hg_sb_t sb;

    hg_sb_init(&sb, list, sizeof(list));
    hg_sb_puts(&sb, services);
    if (sb.len > 0) {
        list[sb.len - 1] = '\0';        /* drop the trailing comma */
    }

    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(200)) == pdTRUE) {
        memcpy(ip, s_ip, sizeof(ip));
        xSemaphoreGive(s_lock);
    } else {
        ip[0] = '\0';
    }

    hg_sb_init(&sb, s_json, sizeof(s_json));
    hg_sb_putc(&sb, '{');
    json_string(&sb, "node_id", HONEYGUARD_NODE_ID, true);
    json_number(&sb, "uptime_s", hg_now_ms() / 1000U);
    if (ip[0] != '\0') {
        json_string(&sb, "ip", ip, false);
    }
    json_string(&sb, "services", list, false);
    json_number(&sb, "dropped_events",
                s_stats.dropped_queue_full + s_stats.dropped_rate_limited +
                s_stats.dropped_undeliverable);
    json_string(&sb, "firmware", HONEYGUARD_FW_VERSION, false);
    hg_sb_putc(&sb, '}');
}

/* -------------------------------------------------------------- delivery */

static void deliver(const hg_event_t *e)
{
    uint32_t backoff = HONEYGUARD_REPORT_BACKOFF_MS;

    build_event_json(e);

    for (int attempt = 1; attempt <= HONEYGUARD_REPORT_MAX_ATTEMPTS; attempt++) {
        int status = hg_backend_post("/attacks", s_json);

        if (status >= 200 && status < 300) {
            s_stats.delivered++;
            ESP_LOGI(TAG, "event %s delivered (HTTP %d)", e->id, status);
            return;
        }

        if (status >= 400 && status < 500) {
            /* The backend understood and refused: retrying cannot help. */
            s_stats.rejected_by_backend++;
            ESP_LOGE(TAG, "event %s rejected by backend (HTTP %d)%s", e->id,
                     status, status == 401 ? ": check HONEYGUARD_DEVICE_TOKEN"
                                           : "");
            return;
        }

        ESP_LOGW(TAG, "event %s not delivered (attempt %d/%d, result %d)",
                 e->id, attempt, HONEYGUARD_REPORT_MAX_ATTEMPTS, status);

        if (attempt < HONEYGUARD_REPORT_MAX_ATTEMPTS) {
            vTaskDelay(pdMS_TO_TICKS(backoff));
            backoff = backoff * 2 > BACKOFF_MAX_MS ? BACKOFF_MAX_MS
                                                   : backoff * 2;
        }
    }

    s_stats.dropped_undeliverable++;
    ESP_LOGE(TAG, "event %s dropped: backend unreachable", e->id);
}

static void report_task(void *arg)
{
    /* Heartbeats (and the health line) are due at next_beat. Times are
     * compared as a signed difference so the millisecond counter can wrap. */
    uint32_t next_beat = hg_now_ms();
    bool was_up = false;

    (void)arg;

    for (;;) {
        bool up = hg_platform_network_up();

        if (up && !was_up) {
            /* Wi-Fi has just (re)connected: send a heartbeat shortly, so the
             * dashboard shows the node online again without waiting a full
             * interval, but after a short settle time so it does not fail. */
            next_beat = hg_now_ms() + HONEYGUARD_NET_SETTLE_MS;
        }
        was_up = up;

        if (up) {
            if (xQueueReceive(s_queue, &s_sending, pdMS_TO_TICKS(1000)) == pdTRUE) {
                deliver(&s_sending);
            }
        } else {
            /* No Wi-Fi: events wait in the queue instead of using up their
             * delivery attempts. */
            vTaskDelay(pdMS_TO_TICKS(1000));
        }

        if ((int32_t)(hg_now_ms() - next_beat) >= 0) {
            next_beat = hg_now_ms() + HONEYGUARD_HEARTBEAT_MS;

            if (up) {
                build_heartbeat_json();

                int status = hg_backend_post("/nodes/heartbeat", s_json);

                if (status < 200 || status >= 300) {
                    ESP_LOGW(TAG, "heartbeat not accepted (result %d)", status);
                }
            } else {
                ESP_LOGI(TAG, "heartbeat waiting for Wi-Fi");
            }

            uint32_t heap_free = 0, heap_min = 0;

            hg_platform_heap(&heap_free, &heap_min);
            ESP_LOGI(TAG, "health: heap free %u, lowest %u; events queued %u,"
                     " delivered %u, dropped full/rate/undeliverable %u/%u/%u,"
                     " rejected %u",
                     (unsigned)heap_free, (unsigned)heap_min,
                     (unsigned)s_stats.queued, (unsigned)s_stats.delivered,
                     (unsigned)s_stats.dropped_queue_full,
                     (unsigned)s_stats.dropped_rate_limited,
                     (unsigned)s_stats.dropped_undeliverable,
                     (unsigned)s_stats.rejected_by_backend);
        }
    }
}

int honeyguard_report_start(void)
{
    if (s_queue != NULL) {
        return 0;
    }

    s_boot_nonce = hg_platform_random32();
    s_lock = xSemaphoreCreateMutex();
    s_queue = xQueueCreate(HONEYGUARD_QUEUE_LENGTH, sizeof(hg_event_t));

    if (s_lock == NULL || s_queue == NULL) {
        ESP_LOGE(TAG, "could not allocate report queue");
        return -1;
    }

    if (xTaskCreate(report_task, "hg_report", REPORT_TASK_STACK, NULL,
                    REPORT_TASK_PRIO, NULL) != pdPASS) {
        ESP_LOGE(TAG, "could not start report task");
        return -1;
    }

    ESP_LOGI(TAG, "reporter started: backend http://%s:%d, queue %d",
             HONEYGUARD_BACKEND_HOST, HONEYGUARD_BACKEND_PORT,
             HONEYGUARD_QUEUE_LENGTH);
    return 0;
}
