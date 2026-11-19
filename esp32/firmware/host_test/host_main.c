/*
 * Host build of the HONEYGUARD services for testing on a PC.
 *
 * Runs the real Telnet honeypot, MQTT honeypot and event reporter. Only
 * the transport is replaced:
 *   HG_BACKEND_PORT=<port>  POST events to http://127.0.0.1:<port> like the
 *                           ESP32 does (used for end-to-end tests).
 *   (unset)                 print each JSON body to stdout and report 201
 *                           (used for protocol tests).
 * Prints "READY" on stdout once the listeners are up.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "honeyguard_config.h"
#include "honeyguard_report.h"
#include "mqtt_honeypot.h"
#include "telnet_honeypot.h"

int hg_backend_post(const char *path, const char *json)
{
    const char *port = getenv("HG_BACKEND_PORT");

    if (port == NULL) {
        printf("%s %s\n", path, json);
        fflush(stdout);
        return 201;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    struct timeval tv = {3, 0};
    char buf[4096];
    int status = -1;

    if (fd < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)atoi(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        const char *token = getenv("HG_DEVICE_TOKEN");
        int n = snprintf(buf, sizeof(buf),
                         "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                         "Content-Type: application/json\r\n"
                         "%s%s%s"
                         "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                         path, token ? "X-Device-Token: " : "",
                         token ? token : "", token ? "\r\n" : "",
                         strlen(json), json);
        if (n > 0 && n < (int)sizeof(buf) && send(fd, buf, (size_t)n, 0) == n) {
            ssize_t got = recv(fd, buf, sizeof(buf) - 1, 0);
            if (got > 12) {
                buf[got] = '\0';
                status = atoi(buf + 9);     /* "HTTP/1.1 201 ..." */
            }
        }
    }
    close(fd);
    return status;
}

void hg_platform_event_seen(void)
{
}

/* HG_NETWORK_UP_AFTER_MS simulates Wi-Fi that connects only after a delay. */
static struct timespec s_started;

bool hg_platform_network_up(void)
{
    const char *after = getenv("HG_NETWORK_UP_AFTER_MS");
    struct timespec now;

    if (after == NULL) {
        return true;
    }
    clock_gettime(CLOCK_MONOTONIC, &now);
    long elapsed_ms = (now.tv_sec - s_started.tv_sec) * 1000L +
                      (now.tv_nsec - s_started.tv_nsec) / 1000000L;
    return elapsed_ms >= strtol(after, NULL, 10);
}

void hg_platform_heap(uint32_t *free_bytes, uint32_t *min_free_bytes)
{
    *free_bytes = 0;
    *min_free_bytes = 0;
}

uint32_t hg_platform_random32(void)
{
    const char *fixed = getenv("HG_BOOT_NONCE");
    return fixed ? (uint32_t)strtoul(fixed, NULL, 10) : (uint32_t)getpid();
}

int main(void)
{
    /* lwIP has no SIGPIPE; writing to a closed socket just fails. */
    signal(SIGPIPE, SIG_IGN);
    clock_gettime(CLOCK_MONOTONIC, &s_started);
    if (honeyguard_report_start() != 0) return 1;
    honeyguard_report_set_ip("127.0.0.1");
    if (telnet_honeypot_start() != ESP_OK) return 1;
    if (mqtt_honeypot_start() != ESP_OK) return 1;
    printf("READY\n");
    fflush(stdout);
    for (;;) pause();
}
