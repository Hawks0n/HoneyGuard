/*
 * Event reporter shared by every honeypot service.
 *
 * Services call honeyguard_report_event(); it never blocks on the network.
 * Events are copied into a fixed-size queue and a dedicated task delivers
 * them to the backend (POST /attacks) with retry and backoff. When the
 * backend is unreachable the queue fills and further events are counted and
 * dropped, so memory use is bounded and the services keep running.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Create the queue and start the delivery task. Call once at startup.
 * Returns 0 on success, -1 on failure. */
int honeyguard_report_start(void);

/* Queue one event. All strings are NUL-terminated; bytes outside printable
 * ASCII are escaped as \xNN, so callers may pass raw request data.
 * endpoint, method and payload may be NULL. Safe from any task. */
void honeyguard_report_event(
    const char *source_ip,
    const char *protocol,
    const char *service,
    const char *endpoint,
    const char *method,
    const char *payload);

/* Current IPv4 address, included in heartbeats. */
void honeyguard_report_set_ip(const char *ip);

typedef struct {
    uint32_t queued;
    uint32_t delivered;
    uint32_t dropped_queue_full;
    uint32_t dropped_rate_limited;
    uint32_t dropped_undeliverable;
    uint32_t rejected_by_backend;
} honeyguard_report_stats_t;

void honeyguard_report_get_stats(honeyguard_report_stats_t *out);

/*
 * Transport, implemented per platform (backend_client.c on the ESP32).
 * POST a JSON body to the backend path. Returns the HTTP status code, or
 * -1 if the request could not be completed. Must not block for more than
 * a few seconds.
 */
int hg_backend_post(const char *path, const char *json);

/* 32 random bits, used to make event ids unique across reboots. */
uint32_t hg_platform_random32(void);

/* Called once for every event a service detects (drives the status LED). */
void hg_platform_event_seen(void);

/* True while Wi-Fi is connected and has an IP address. */
bool hg_platform_network_up(void);

/* Free and lowest-ever free heap in bytes (0 where unknown). */
void hg_platform_heap(uint32_t *free_bytes, uint32_t *min_free_bytes);
