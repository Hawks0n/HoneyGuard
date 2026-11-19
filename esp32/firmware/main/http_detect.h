/* Decides which HTTP requests the device reports. Portable C. */
#pragma once

#include <stdbool.h>
#include <stddef.h>

/*
 * True if the path or payload matches a reporting rule. Both the raw text
 * and its percent-decoded form are checked. scratch is working memory of
 * scratch_size bytes (at least 64).
 */
bool hg_http_is_suspicious(const char *path, const char *payload,
                           char *scratch, size_t scratch_size);

/*
 * Overwrite ordinary-looking password values with '*' in place (length is
 * preserved). A value containing quotes, spaces or shell/SQL punctuation is
 * left alone: it is an attack string, not a credential, and the backend
 * needs it to classify the request.
 */
void hg_http_redact_passwords(char *payload);

struct sockaddr;

/*
 * Write a peer address as text. esp_http_server listens on an IPv6 socket,
 * so IPv4 clients arrive as IPv4-mapped IPv6 (::ffff:a.b.c.d); those are
 * written in plain IPv4 form. Other IPv6 addresses are written in full, so
 * out should hold at least 46 bytes. On failure writes "0.0.0.0" and
 * returns false.
 */
bool hg_http_peer_to_text(const struct sockaddr *peer, char *out,
                          size_t out_size);
