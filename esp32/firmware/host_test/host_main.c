/*
 * Host build of the MQTT honeypot for protocol testing on a PC.
 * Replaces the backend reporter with one JSON line per event on stdout.
 */
#include <stdio.h>
#include <unistd.h>
#include "honeyguard_report.h"
#include "mqtt_honeypot.h"

static void json_str(const char *s)
{
    putchar('"');
    for (; s && *s; s++) {
        if (*s == '"' || *s == '\\') putchar('\\');
        putchar(*s);
    }
    putchar('"');
}

void honeyguard_report_event(const char *source_ip, const char *protocol,
                             const char *service, const char *endpoint,
                             const char *method, const char *payload)
{
    printf("{\"node_id\":\"HOST-TEST\",\"source_ip\":"); json_str(source_ip);
    printf(",\"protocol\":"); json_str(protocol);
    printf(",\"service\":"); json_str(service);
    printf(",\"endpoint\":"); json_str(endpoint);
    printf(",\"method\":"); json_str(method);
    printf(",\"payload\":"); json_str(payload);
    printf("}\n");
    fflush(stdout);
}

int main(void)
{
    if (mqtt_honeypot_start() != ESP_OK) return 1;
    for (;;) pause();
}
