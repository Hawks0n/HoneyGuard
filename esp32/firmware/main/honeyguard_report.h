#pragma once

/*
 * Shared event reporter. Implemented in honeyguard_main.c.
 *
 * Posts one event to the backend /attacks endpoint. Blocks for at most the
 * HTTP client timeout. Safe to call from any task. All strings must be
 * NUL-terminated, valid UTF-8 (callers that handle raw network bytes must
 * escape them first). endpoint, method and payload may be NULL.
 */
void honeyguard_report_event(
    const char *source_ip,
    const char *protocol,
    const char *service,
    const char *endpoint,
    const char *method,
    const char *payload);
